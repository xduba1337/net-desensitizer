"""Pass 2: Vendor-specific context rules (Huawei VRP, H3C Comware, Cisco IOS/NX-OS)."""

from __future__ import annotations

import re

from core.mapper import ProjectMapper
from core.models import RuleMatch, SpanTracker
from core.whitelist import DEFAULT_SYSTEM_USERS

# Common high-risk blocks
PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----"
)
URL_PASSWORD_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)"
)

# Hostname extraction
SYSNAME_RE = re.compile(r"(?im)^\s*sysname\s+(\S+)")
CISCO_HOSTNAME_RE = re.compile(r"(?im)^\s*hostname\s+(\S+)")

# Description line (strict mode)
DESCRIPTION_LINE_RE = re.compile(r"(?im)^(\s*description\s+)(.+?)\s*$")

# Huawei VRP patterns
HW_LOCAL_USER_PWD_RE = re.compile(
    r"(?im)^\s*local-user\s+(\S+)\s+password\s+(?:irreversible-cipher|cipher|simple)\s+(\S+)"
)
HW_SET_AUTH_PWD_RE = re.compile(
    r"(?im)\bset\s+authentication\s+password\s+(?:cipher|simple)\s+(\S+)"
)
HW_SUPER_PWD_RE = re.compile(
    r"(?im)\bsuper\s+password\s+(?:(?:\d+|level\s+\d+)\s+)?(?:cipher|simple)\s+(\S+)"
)
HW_SNMP_COMMUNITY_RE = re.compile(
    r"(?im)\bsnmp-agent\s+community\s+(?:read|write)\s+(?:(?:cipher|simple)\s+)?(\S+)"
)
HW_SNMP_USM_LINE_RE = re.compile(r"(?im)^\s*snmp-agent\s+usm-user\b.*$")
HW_SNMP_USM_SECRET_RE = re.compile(
    r"(?i)(?:auth(?:entication)?-mode|privacy-mode)\s+\S+\s+(?:(?:cipher|simple|plain)\s+)?(\S+)"
)
HW_PSK_RE = re.compile(
    r"(?im)\bpre-shared-key\s+(?:(?:cipher|simple)\s+)?(\S+)"
)
HW_AAA_SHARED_KEY_RE = re.compile(
    r"(?im)\b(?:radius-server|hwtacacs-server)\s+shared-key\s+(?:(?:cipher|simple)\s+)?(\S+)"
)
HW_AUTH_MODE_RE = re.compile(
    r"(?im)\bauthentication-mode\s+(?:md5|hmac-sha256|sha256|simple)\s+(?:\d+\s+)?(?:(?:cipher|plain|simple)\s+)?(\S+)"
)
HW_PPP_PAP_RE = re.compile(
    r"(?im)\bppp\s+pap\s+local-user\s+(\S+)\s+password\s+(?:cipher|simple)\s+(\S+)"
)
HW_PPP_CHAP_USER_RE = re.compile(r"(?im)\bppp\s+chap\s+user\s+(\S+)")
HW_PPP_CHAP_PWD_RE = re.compile(
    r"(?im)\bppp\s+chap\s+password\s+(?:cipher|simple)\s+(\S+)"
)
HW_GENERIC_PWD_RE = re.compile(
    r"(?im)\bpassword\s+(?:irreversible-cipher|cipher|simple)\s+(\S+)"
)

# H3C Comware (V5/V7) patterns
H3C_LOCAL_USER_RE = re.compile(r"(?im)^\s*local-user\s+(\S+)")
H3C_PWD_RE = re.compile(r"(?im)\bpassword\s+(?:hash|cipher|simple)\s+(\S+)")
H3C_SUPER_PWD_RE = re.compile(
    r"(?im)\bsuper\s+password\s+(?:(?:level\s+\d+|role\s+\S+)\s+)?(?:hash|cipher|simple)\s+(\S+)"
)
H3C_SNMP_COMMUNITY_RE = re.compile(
    r"(?im)\bsnmp-agent\s+community\s+(?:read|write)\s+(?:(?:cipher|simple)\s+)?(\S+)"
)
H3C_AAA_KEY_RE = re.compile(
    r"(?im)\bkey\s+(?:authentication|accounting)\s+(?:(?:cipher|simple)\s+)?(\S+)"
)
H3C_KEY_MODE_RE = re.compile(r"(?im)\bkey\s+(?:cipher|simple)\s+(\S+)")
H3C_PSK_RE = re.compile(
    r"(?im)\bpre-shared-key\s+(?:(?:address|hostname)\s+\S+\s+)?key\s+(?:(?:cipher|simple)\s+)?(\S+)"
)
H3C_PPP_PAP_RE = re.compile(
    r"(?im)\bppp\s+pap\s+local-user\s+(\S+)\s+password\s+(?:cipher|simple)\s+(\S+)"
)
H3C_PPP_CHAP_USER_RE = re.compile(r"(?im)\bppp\s+chap\s+user\s+(\S+)")
H3C_PPP_CHAP_PWD_RE = re.compile(
    r"(?im)\bppp\s+chap\s+password\s+(?:cipher|simple)\s+(\S+)"
)
H3C_ROUTING_AUTH_RE = re.compile(
    r"(?im)\b(?:ospf|vrrp|bgp)\b[^\n]*?\bauthentication-mode\b[^\n]*?\b(?:cipher|simple|plain)\s+(\S+)"
)

# Cisco IOS / NX-OS patterns (only active when "cisco" in vendors)
CISCO_ENABLE_RE = re.compile(
    r"(?im)\benable\s+(?:secret|password)\s+(?:[05789]\s+)?(\S+)"
)
CISCO_USERNAME_RE = re.compile(
    r"(?im)^\s*username\s+(\S+)\s+[^\n]*?(?:secret|password)\s+(?:[05789]\s+)?(\S+)"
)
CISCO_SNMP_COMMUNITY_RE = re.compile(
    r"(?im)\bsnmp-server\s+community\s+(\S+)\s+(?:RO|RW)\b"
)
CISCO_ISAKMP_KEY_RE = re.compile(
    r"(?im)\bcrypto\s+isakmp\s+key\s+(?:[06]\s+)?(\S+)"
)
CISCO_PSK_RE = re.compile(
    r"(?im)\bpre-shared-key\s+(?:(?:local|remote)\s+)?(?:[06]\s+)?(\S+)"
)
CISCO_AAA_KEY_RE = re.compile(
    r"(?im)\b(?:tacacs-server|radius-server)\s+key\s+(?:[07]\s+)?(\S+)"
)
CISCO_KEY_STRING_RE = re.compile(r"(?im)\bkey-string\s+(?:[07]\s+)?(\S+)")
CISCO_OSPF_AUTH_RE = re.compile(
    r"(?im)\bip\s+ospf\s+(?:message-digest-key\s+\d+\s+md5|authentication-key)\s+(?:[07]\s+)?(\S+)"
)
CISCO_BGP_PWD_RE = re.compile(
    r"(?im)\bneighbor\s+\S+\s+password\s+(?:[07]\s+)?(\S+)"
)


def _add_secret_group(
    text: str,
    match: re.Match[str],
    group_idx: int,
    tracker: SpanTracker,
    mapper: ProjectMapper,
    rule_name: str,
    one_way_secrets: bool,
) -> None:
    start, end = match.span(group_idx)
    if start == -1 or end == -1 or tracker.is_overlapping(start, end):
        return
    orig = text[start:end]
    masked = mapper.map_placeholder(orig, "SECRET", one_way=one_way_secrets)
    tracker.add_match(
        RuleMatch(
            start=start,
            end=end,
            original=orig,
            masked=masked,
            category="SECRET",
            rule=rule_name,
            one_way=one_way_secrets,
        )
    )


def _add_user_group(
    text: str,
    match: re.Match[str],
    group_idx: int,
    tracker: SpanTracker,
    mapper: ProjectMapper,
    rule_name: str,
) -> None:
    start, end = match.span(group_idx)
    if start == -1 or end == -1 or tracker.is_overlapping(start, end):
        return
    orig = text[start:end]
    if orig.lower() in DEFAULT_SYSTEM_USERS:
        return
    masked = mapper.map_placeholder(orig, "USER", one_way=False)
    tracker.add_match(
        RuleMatch(
            start=start,
            end=end,
            original=orig,
            masked=masked,
            category="USER",
            rule=rule_name,
        )
    )


def _apply_hostnames(
    text: str,
    vendors: set[str],
    tracker: SpanTracker,
    mapper: ProjectMapper,
) -> None:
    extracted: list[str] = []
    seen: set[str] = set()

    patterns: list[re.Pattern[str]] = []
    if "huawei" in vendors or "h3c" in vendors:
        patterns.append(SYSNAME_RE)
    if "cisco" in vendors:
        patterns.append(CISCO_HOSTNAME_RE)

    for rx in patterns:
        for m in rx.finditer(text):
            hs, he = m.span(1)
            if tracker.is_overlapping(hs, he):
                continue
            name = m.group(1).strip()
            if name and name not in seen:
                seen.add(name)
                extracted.append(name)

    # Map newly discovered hostnames in discovery order so DEV_01 matches the first declared device
    device_map: dict[str, str] = {}
    for name in extracted:
        device_map[name] = mapper.map_device(name)

    # Include previously known DEV hostnames from this project for cross-document consistency
    for orig, rec in mapper.entries_by_orig.items():
        if rec.get("category") == "DEV" and orig not in device_map:
            device_map[orig] = rec["masked"]

    if not device_map:
        return

    # Replace longest names first across prompts, descriptions, and references
    for name in sorted(device_map.keys(), key=len, reverse=True):
        masked = device_map[name]
        name_re = re.compile(rf"(?<![A-Za-z0-9]){re.escape(name)}(?![A-Za-z0-9])")
        for m in name_re.finditer(text):
            if tracker.is_overlapping(m.start(), m.end()):
                continue
            tracker.add_match(
                RuleMatch(
                    start=m.start(),
                    end=m.end(),
                    original=m.group(0),
                    masked=masked,
                    category="DEV",
                    rule="hostname_linkage",
                )
            )


def apply_vendor_rules(
    text: str,
    vendors: list[str],
    tracker: SpanTracker,
    mapper: ProjectMapper,
    mask_description: bool = False,
    one_way_secrets: bool = False,
) -> None:
    """Apply Pass 2 rules in strict vendor-scoped order."""
    vendor_set = {v.strip().lower() for v in vendors if v.strip()}

    # Pass 2.0: PEM blocks & URL-embedded passwords
    for m in PEM_BLOCK_RE.finditer(text):
        if tracker.is_overlapping(m.start(), m.end()):
            continue
        orig = m.group(0)
        masked = mapper.map_placeholder(orig, "PEM_BLOCK", one_way=one_way_secrets)
        tracker.add_match(
            RuleMatch(
                start=m.start(),
                end=m.end(),
                original=orig,
                masked=masked,
                category="PEM_BLOCK",
                rule="pem_block",
                one_way=one_way_secrets,
            )
        )

    for m in URL_PASSWORD_RE.finditer(text):
        _add_secret_group(text, m, 2, tracker, mapper, "url_password", one_way_secrets)

    # Pass 2.1: Device hostname auto-extraction & global linkage
    _apply_hostnames(text, vendor_set, tracker, mapper)

    # Pass 2.2: Huawei VRP
    if "huawei" in vendor_set:
        for m in HW_LOCAL_USER_PWD_RE.finditer(text):
            _add_user_group(text, m, 1, tracker, mapper, "hw_local_user")
            _add_secret_group(text, m, 2, tracker, mapper, "hw_local_user_password", one_way_secrets)
        for m in HW_SET_AUTH_PWD_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "hw_set_auth_password", one_way_secrets)
        for m in HW_SUPER_PWD_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "hw_super_password", one_way_secrets)
        for m in HW_SNMP_COMMUNITY_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "hw_snmp_community", one_way_secrets)
        for lm in HW_SNMP_USM_LINE_RE.finditer(text):
            line_start = lm.start()
            line_text = lm.group(0)
            for sm in HW_SNMP_USM_SECRET_RE.finditer(line_text):
                gs, ge = line_start + sm.start(1), line_start + sm.end(1)
                if tracker.is_overlapping(gs, ge):
                    continue
                orig = text[gs:ge]
                masked = mapper.map_placeholder(orig, "SECRET", one_way=one_way_secrets)
                tracker.add_match(
                    RuleMatch(
                        start=gs,
                        end=ge,
                        original=orig,
                        masked=masked,
                        category="SECRET",
                        rule="hw_snmp_usm",
                        one_way=one_way_secrets,
                    )
                )
        for m in HW_PSK_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "hw_psk", one_way_secrets)
        for m in HW_AAA_SHARED_KEY_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "hw_aaa_shared_key", one_way_secrets)
        for m in HW_AUTH_MODE_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "hw_auth_mode", one_way_secrets)
        for m in HW_PPP_PAP_RE.finditer(text):
            _add_user_group(text, m, 1, tracker, mapper, "hw_ppp_pap_user")
            _add_secret_group(text, m, 2, tracker, mapper, "hw_ppp_pap_password", one_way_secrets)
        for m in HW_PPP_CHAP_USER_RE.finditer(text):
            _add_user_group(text, m, 1, tracker, mapper, "hw_ppp_chap_user")
        for m in HW_PPP_CHAP_PWD_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "hw_ppp_chap_password", one_way_secrets)
        for m in HW_GENERIC_PWD_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "hw_generic_password", one_way_secrets)

    # Pass 2.3: H3C Comware
    if "h3c" in vendor_set:
        for m in H3C_LOCAL_USER_RE.finditer(text):
            _add_user_group(text, m, 1, tracker, mapper, "h3c_local_user")
        for m in H3C_SUPER_PWD_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "h3c_super_password", one_way_secrets)
        for m in H3C_PWD_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "h3c_password", one_way_secrets)
        for m in H3C_SNMP_COMMUNITY_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "h3c_snmp_community", one_way_secrets)
        for m in H3C_AAA_KEY_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "h3c_aaa_key", one_way_secrets)
        for m in H3C_PSK_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "h3c_psk", one_way_secrets)
        for m in H3C_KEY_MODE_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "h3c_key_mode", one_way_secrets)
        for m in H3C_PPP_PAP_RE.finditer(text):
            _add_user_group(text, m, 1, tracker, mapper, "h3c_ppp_pap_user")
            _add_secret_group(text, m, 2, tracker, mapper, "h3c_ppp_pap_password", one_way_secrets)
        for m in H3C_PPP_CHAP_USER_RE.finditer(text):
            _add_user_group(text, m, 1, tracker, mapper, "h3c_ppp_chap_user")
        for m in H3C_PPP_CHAP_PWD_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "h3c_ppp_chap_password", one_way_secrets)
        for m in H3C_ROUTING_AUTH_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "h3c_routing_auth", one_way_secrets)

    # Pass 2.4: Cisco IOS / NX-OS (optional switch)
    if "cisco" in vendor_set:
        for m in CISCO_ENABLE_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "cisco_enable_secret", one_way_secrets)
        for m in CISCO_USERNAME_RE.finditer(text):
            _add_user_group(text, m, 1, tracker, mapper, "cisco_username")
            _add_secret_group(text, m, 2, tracker, mapper, "cisco_username_secret", one_way_secrets)
        for m in CISCO_SNMP_COMMUNITY_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "cisco_snmp_community", one_way_secrets)
        for m in CISCO_ISAKMP_KEY_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "cisco_isakmp_key", one_way_secrets)
        for m in CISCO_PSK_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "cisco_psk", one_way_secrets)
        for m in CISCO_AAA_KEY_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "cisco_aaa_key", one_way_secrets)
        for m in CISCO_KEY_STRING_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "cisco_key_string", one_way_secrets)
        for m in CISCO_OSPF_AUTH_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "cisco_ospf_auth", one_way_secrets)
        for m in CISCO_BGP_PWD_RE.finditer(text):
            _add_secret_group(text, m, 1, tracker, mapper, "cisco_bgp_password", one_way_secrets)

    # Pass 2.5: Strict full-line description masking
    if mask_description:
        for m in DESCRIPTION_LINE_RE.finditer(text):
            ds, de = m.span(2)
            if ds >= de or tracker.is_protected(ds, de):
                continue
            orig = text[ds:de]
            masked = mapper.map_placeholder(orig, "DESC", one_way=False)
            tracker.replace_overlapping_matches(
                RuleMatch(
                    start=ds,
                    end=de,
                    original=orig,
                    masked=masked,
                    category="DESC",
                    rule="mask_description",
                )
            )
