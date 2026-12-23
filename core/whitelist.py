"""Pass 0: Whitelist, subnet mask, wildcard mask, and version protection."""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from core.models import SpanTracker

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
WHITELIST_PATH = RULES_DIR / "whitelist.json"

IPV4_CANDIDATE_RE = re.compile(
    r"(?<![0-9.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\.\d)(?![0-9])"
)
WILDCARD_CONTEXT_RE = re.compile(
    r"(?i)\b(?:network|rule|acl|permit|deny|area|wildcard|ospf|rip|eigrp|source|destination)\b"
)
LOW_MASK_CONTEXT_RE = re.compile(
    r"(?i)\b(?:ip\s+address|ip\s+route(?:-static)?|route|mask)\b"
)
PRECEDED_BY_IPV4_RE = re.compile(
    r"(?<![0-9.])\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\s+$"
)

_LOW_SUBNET_MASKS = frozenset(
    {
        (128, 0, 0, 0),
        (192, 0, 0, 0),
        (224, 0, 0, 0),
        (240, 0, 0, 0),
        (248, 0, 0, 0),
        (252, 0, 0, 0),
        (254, 0, 0, 0),
    }
)


def load_whitelist_config(path: Path | None = None) -> dict[str, Any]:
    target = path or WHITELIST_PATH
    with target.open("r", encoding="utf-8") as fh:
        return json.load(fh)


_CONFIG = load_whitelist_config()
RESERVED_IPS: frozenset[str] = frozenset(_CONFIG.get("reserved_ips", []))
PUBLIC_DNS_IPS: frozenset[str] = frozenset(_CONFIG.get("public_dns", []))
MULTICAST_NETWORKS: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.IPv4Network(cidr, strict=False)
    for cidr in _CONFIG.get("multicast_cidrs", ["224.0.0.0/24"])
)
VERSION_REGEXES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pat) for pat in _CONFIG.get("version_patterns", [])
)
DEFAULT_SYSTEM_USERS: frozenset[str] = frozenset(
    str(u).lower() for u in _CONFIG.get("default_system_users", ["admin", "root", "manage"])
)


def parse_ipv4_octets(ip_str: str) -> tuple[int, int, int, int] | None:
    """Validate an IPv4 literal, rejecting leading zeros such as '01'."""
    parts = ip_str.split(".")
    if len(parts) != 4:
        return None
    octets: list[int] = []
    for part in parts:
        if not part or not part.isdigit():
            return None
        if len(part) > 1 and part.startswith("0"):
            return None
        val = int(part)
        if val < 0 or val > 255:
            return None
        octets.append(val)
    return (octets[0], octets[1], octets[2], octets[3])


def _octets_to_u32(octets: tuple[int, int, int, int]) -> int:
    return (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]


def is_subnet_mask(octets: tuple[int, int, int, int]) -> bool:
    """Return True for valid contiguous /8../32 subnet masks (first octet 255)."""
    if octets[0] != 255:
        return False
    u32 = _octets_to_u32(octets)
    inv = (~u32) & 0xFFFFFFFF
    return (inv & (inv + 1)) == 0


def is_wildcard_mask(octets: tuple[int, int, int, int]) -> bool:
    """Return True for valid contiguous wildcard masks (0s followed by 1s)."""
    u32 = _octets_to_u32(octets)
    if u32 == 0:
        return True
    return (u32 & (u32 + 1)) == 0 and octets[0] < 128


def is_reserved_or_whitelisted_ip(
    ip_str: str, extra_ips: set[str] | frozenset[str] = frozenset()
) -> bool:
    if ip_str in RESERVED_IPS or ip_str in PUBLIC_DNS_IPS or ip_str in extra_ips:
        return True
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in MULTICAST_NETWORKS)


def protect_spans(
    text: str,
    tracker: SpanTracker,
    extra_whitelist: list[str] | None = None,
) -> None:
    """Pass 0: Mark protected regions (versions, extra whitelist, masks, reserved/DNS IPs)."""
    # 1. Software / hardware versions
    for rx in VERSION_REGEXES:
        for m in rx.finditer(text):
            tracker.add_protected(m.start(), m.end(), "version")

    # 2. Project extra whitelist literals (longest first)
    extra_ips: set[str] = set()
    clean_extra = sorted(
        {str(item).strip() for item in (extra_whitelist or []) if str(item).strip()},
        key=len,
        reverse=True,
    )
    for item in clean_extra:
        if parse_ipv4_octets(item) is not None:
            extra_ips.add(item)
        for m in re.finditer(re.escape(item), text):
            tracker.add_protected(m.start(), m.end(), "extra_whitelist")

    # 3. IPv4-shaped tokens: reserved, public DNS, multicast, subnet masks, wildcard masks
    for m in IPV4_CANDIDATE_RE.finditer(text):
        start, end = m.start(), m.end()
        if tracker.is_protected(start, end):
            continue
        ip_str = m.group(0)
        octets = parse_ipv4_octets(ip_str)
        if octets is None:
            continue

        if is_reserved_or_whitelisted_ip(ip_str, extra_ips):
            tracker.add_protected(start, end, "reserved_or_whitelist_ip")
            continue

        if is_subnet_mask(octets):
            tracker.add_protected(start, end, "subnet_mask")
            continue

        line_start = text.rfind("\n", 0, start) + 1
        line_end = text.find("\n", end)
        if line_end == -1:
            line_end = len(text)
        line = text[line_start:line_end]
        prefix_on_line = text[line_start:start]

        if is_wildcard_mask(octets):
            if PRECEDED_BY_IPV4_RE.search(prefix_on_line) or WILDCARD_CONTEXT_RE.search(line):
                tracker.add_protected(start, end, "wildcard_mask")
                continue

        if octets in _LOW_SUBNET_MASKS:
            if PRECEDED_BY_IPV4_RE.search(prefix_on_line) and LOW_MASK_CONTEXT_RE.search(line):
                tracker.add_protected(start, end, "subnet_mask")
                continue
