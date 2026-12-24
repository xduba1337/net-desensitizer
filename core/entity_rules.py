"""Pass 3: Network and general entity desensitization rules."""

from __future__ import annotations

import ipaddress
import re

from core.mapper import ProjectMapper
from core.models import RuleMatch, SpanTracker
from core.whitelist import IPV4_CANDIDATE_RE, parse_ipv4_octets

# MAC address styles
MAC_HUAWEI_RE = re.compile(
    r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}(?![0-9A-Fa-f])"
)
MAC_CISCO_RE = re.compile(
    r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}(?![0-9A-Fa-f])"
)
MAC_COLON_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])"
)
MAC_DASH_RE = re.compile(
    r"(?<![0-9A-Fa-f-])(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f-])"
)

# IPv6 candidate (validated via ipaddress.IPv6Address)
IPV6_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?=[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:)[0-9A-Fa-f:]{3,39}(?![0-9A-Fa-f:])"
)

# BGP ASN (context-triggered only)
BGP_ASN_RE = re.compile(
    r"(?i)\b(?:router\s+bgp|bgp|as-number|remote-as|local-as)\s+(\d{1,10})\b"
)

# Hardware SN & broadband/circuit IDs (context-triggered; require separator so 'snmp-agent' never matches)
SN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(?:SN|ESN|Serial(?:\s*Number)?|BarCode)(?:\s*[:：=]\s*|\s+)([A-Za-z0-9_-]{6,32})"
)
CIRCUIT_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_-])LOID|宽带账号|电路号|专线号|电路编号)(?:\s*[:：=]\s*|\s+)([A-Za-z0-9_-]{6,32})"
)

# PII
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![A-Za-z0-9.-])"
)
IDCARD_RE = re.compile(
    r"(?<!\d)[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\d)"
)
PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")

# Internal domains
INTERNAL_DOMAIN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:corp|local|lan|intra|internal|localdomain)(?![A-Za-z0-9.-])"
)
DOMAIN_CONTEXT_RE = re.compile(
    r"(?im)\b(?:domain-name|dns\s+domain|ip\s+domain(?:\s+name|-name))\s+"
    r"([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)"
)


def _is_trivial_mac(mac_str: str) -> bool:
    hex_only = re.sub(r"[^0-9a-fA-F]", "", mac_str).lower()
    return hex_only in ("000000000000", "ffffffffffff")


def _apply_mac_rules(text: str, tracker: SpanTracker, mapper: ProjectMapper) -> None:
    specs = (
        (MAC_HUAWEI_RE, "huawei_dash", "mac_huawei"),
        (MAC_CISCO_RE, "cisco_dot", "mac_cisco"),
        (MAC_COLON_RE, "colon", "mac_colon"),
        (MAC_DASH_RE, "dash", "mac_dash"),
    )
    for rx, style, rule_name in specs:
        for m in rx.finditer(text):
            if tracker.is_overlapping(m.start(), m.end()):
                continue
            orig = m.group(0)
            if _is_trivial_mac(orig):
                continue
            masked = mapper.map_mac(orig, style)
            tracker.add_match(
                RuleMatch(
                    start=m.start(),
                    end=m.end(),
                    original=orig,
                    masked=masked,
                    category="MAC",
                    rule=rule_name,
                )
            )


def _apply_ipv4_rules(
    text: str, tracker: SpanTracker, mapper: ProjectMapper, ip_mode: str
) -> None:
    for m in IPV4_CANDIDATE_RE.finditer(text):
        if tracker.is_overlapping(m.start(), m.end()):
            continue
        orig = m.group(0)
        if parse_ipv4_octets(orig) is None:
            continue
        masked = mapper.map_ipv4(orig, mode=ip_mode)
        tracker.add_match(
            RuleMatch(
                start=m.start(),
                end=m.end(),
                original=orig,
                masked=masked,
                category="IPV4",
                rule=f"ipv4_{ip_mode}",
            )
        )


def _apply_ipv6_rules(
    text: str, tracker: SpanTracker, mapper: ProjectMapper, ip_mode: str
) -> None:
    for m in IPV6_CANDIDATE_RE.finditer(text):
        start, end = m.start(), m.end()
        if tracker.is_overlapping(start, end):
            continue
        orig = m.group(0)
        if orig.count(":") < 2:
            continue
        try:
            addr = ipaddress.IPv6Address(orig)
        except ValueError:
            continue
        if addr.is_unspecified or addr.is_loopback or addr.is_multicast:
            continue
        masked = mapper.map_ipv6(orig, mode=ip_mode)
        tracker.add_match(
            RuleMatch(
                start=start,
                end=end,
                original=orig,
                masked=masked,
                category="IPV6",
                rule=f"ipv6_{ip_mode}",
            )
        )


def _apply_asn_rules(text: str, tracker: SpanTracker, mapper: ProjectMapper) -> None:
    for m in BGP_ASN_RE.finditer(text):
        gs, ge = m.span(1)
        if tracker.is_overlapping(gs, ge):
            continue
        orig = m.group(1)
        asn_val = int(orig)
        if asn_val < 1 or asn_val > 4294967294:
            continue
        masked = mapper.map_asn(orig)
        tracker.add_match(
            RuleMatch(
                start=gs,
                end=ge,
                original=orig,
                masked=masked,
                category="ASN",
                rule="bgp_asn",
            )
        )


def _apply_asset_and_pii_rules(
    text: str, tracker: SpanTracker, mapper: ProjectMapper
) -> None:
    for m in SN_RE.finditer(text):
        gs, ge = m.span(1)
        if tracker.is_overlapping(gs, ge):
            continue
        orig = m.group(1)
        masked = mapper.map_placeholder(orig, "SN")
        tracker.add_match(
            RuleMatch(
                start=gs,
                end=ge,
                original=orig,
                masked=masked,
                category="SN",
                rule="hardware_sn",
            )
        )

    for m in CIRCUIT_RE.finditer(text):
        gs, ge = m.span(1)
        if tracker.is_overlapping(gs, ge):
            continue
        orig = m.group(1)
        masked = mapper.map_placeholder(orig, "CIRCUIT")
        tracker.add_match(
            RuleMatch(
                start=gs,
                end=ge,
                original=orig,
                masked=masked,
                category="CIRCUIT",
                rule="circuit_id",
            )
        )

    for m in EMAIL_RE.finditer(text):
        if tracker.is_overlapping(m.start(), m.end()):
            continue
        orig = m.group(0)
        masked = mapper.map_placeholder(orig, "EMAIL")
        tracker.add_match(
            RuleMatch(
                start=m.start(),
                end=m.end(),
                original=orig,
                masked=masked,
                category="EMAIL",
                rule="email",
            )
        )

    for m in IDCARD_RE.finditer(text):
        if tracker.is_overlapping(m.start(), m.end()):
            continue
        orig = m.group(0)
        masked = mapper.map_placeholder(orig, "IDCARD")
        tracker.add_match(
            RuleMatch(
                start=m.start(),
                end=m.end(),
                original=orig,
                masked=masked,
                category="IDCARD",
                rule="idcard",
            )
        )

    for m in PHONE_RE.finditer(text):
        if tracker.is_overlapping(m.start(), m.end()):
            continue
        orig = m.group(0)
        masked = mapper.map_placeholder(orig, "PHONE")
        tracker.add_match(
            RuleMatch(
                start=m.start(),
                end=m.end(),
                original=orig,
                masked=masked,
                category="PHONE",
                rule="phone_cn",
            )
        )

    for m in DOMAIN_CONTEXT_RE.finditer(text):
        gs, ge = m.span(1)
        if tracker.is_overlapping(gs, ge):
            continue
        orig = m.group(1)
        masked = mapper.map_domain(orig)
        tracker.add_match(
            RuleMatch(
                start=gs,
                end=ge,
                original=orig,
                masked=masked,
                category="DOMAIN",
                rule="domain_context",
            )
        )

    for m in INTERNAL_DOMAIN_RE.finditer(text):
        if tracker.is_overlapping(m.start(), m.end()):
            continue
        orig = m.group(0)
        masked = mapper.map_domain(orig)
        tracker.add_match(
            RuleMatch(
                start=m.start(),
                end=m.end(),
                original=orig,
                masked=masked,
                category="DOMAIN",
                rule="internal_domain",
            )
        )


def apply_entity_rules(
    text: str,
    tracker: SpanTracker,
    mapper: ProjectMapper,
    ip_mode: str = "subnet_preserve",
) -> None:
    """Apply Pass 3 rules with collision pre-registration."""
    mapper.register_occupied_ipv4_prefixes(text, tracker)
    if ip_mode == "subnet_preserve":
        mapper.register_supernets(text, tracker)
    mapper.register_occupied_asns(text)

    _apply_mac_rules(text, tracker, mapper)
    _apply_ipv4_rules(text, tracker, mapper, ip_mode=ip_mode)
    _apply_ipv6_rules(text, tracker, mapper, ip_mode=ip_mode)
    _apply_asn_rules(text, tracker, mapper)
    _apply_asset_and_pii_rules(text, tracker, mapper)
