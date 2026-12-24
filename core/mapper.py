"""Consistent entity & topology-preserving IP mapper with reversible restore."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from core.models import RestoreResult, RestoreWarning, SpanTracker
from core.whitelist import (
    IPV4_CANDIDATE_RE,
    is_subnet_mask,
    is_wildcard_mask,
    parse_ipv4_octets,
)

_BGP_ASN_SCAN_RE = re.compile(
    r"(?i)\b(?:router\s+bgp|bgp|as-number|remote-as|local-as)\s+(\d{1,10})\b"
)
_SHORT_IP_TAIL_RE = re.compile(
    r"(?<![0-9.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s*/\s*(\d{1,3})\.(\d{1,3})(?!\.\d)(?![0-9])"
)
_SHORT_MAC_RANGE_RE = re.compile(
    r"(?:[0-9a-fA-F]{4}[.-][0-9a-fA-F]{4}[.-][0-9a-fA-F]{4}|(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})\s*([~～-]\s*[0-9a-fA-F]{4})(?![0-9a-fA-F])"
)
_UNRESTORED_PLACEHOLDER_RE = re.compile(
    r"(?:\[(?:DESC|ORG|PERSON|USER|SECRET|PEM_BLOCK|HOST_PREFIX|SN|CIRCUIT|PHONE|EMAIL|IDCARD|IP_PRIV|IP_PUB|IPV6)_\d+\]|\bDEV_\d{2,}\b)"
)
_IPV4_RAW = r"(?<![0-9.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?!\.\d)(?![0-9])"
_SUPERNET_MASK_RE = re.compile(
    rf"{_IPV4_RAW}\s+(255\.(?:255|254|252|248|240|224|192|128|0)\.(?:255|254|252|248|240|224|192|128|0)\.0)(?!\.\d)(?![0-9])"
)
_SUPERNET_CIDR_RE = re.compile(rf"{_IPV4_RAW}/(\d{{1,2}})(?![0-9])")
_SUPERNET_PREFIX_CMD_RE = re.compile(
    rf"(?i)\b(?:ip\s+address|ip\s+route-static)\s+{_IPV4_RAW}\s+(\d{{1,2}})\b"
)
_SUPERNET_WILDCARD_RE = re.compile(
    rf"{_IPV4_RAW}\s+(0\.0\.(?:1|3|7|15)\.255)(?!\.\d)(?![0-9])"
)


class ProjectMapper:
    """Persistent per-project mapping state supporting mask and single-pass restore."""

    def __init__(self, data: dict[str, Any] | None = None) -> None:
        raw = data or {}
        self.project_id: str = str(raw.get("project_id", "default"))
        self.counters: dict[str, int] = dict(raw.get("counters", {}))
        self.subnet_buckets: dict[str, list[int]] = {
            str(k): [int(x) for x in v]
            for k, v in dict(raw.get("subnet_buckets", {})).items()
            if isinstance(v, list) and len(v) == 3
        }
        self.ipv6_buckets: dict[str, int] = {
            str(k): int(v) for k, v in dict(raw.get("ipv6_buckets", {})).items()
        }
        self.mac_seqs: dict[str, int] = {
            str(k): int(v) for k, v in dict(raw.get("mac_seqs", {})).items()
        }
        self.original_prefixes: set[tuple[int, int, int]] = set()
        for item in raw.get("original_prefixes", []):
            if isinstance(item, list) and len(item) == 3:
                self.original_prefixes.add((int(item[0]), int(item[1]), int(item[2])))
            elif isinstance(item, str):
                parts = item.split(".")
                if len(parts) == 3 and all(p.isdigit() for p in parts):
                    self.original_prefixes.add((int(parts[0]), int(parts[1]), int(parts[2])))

        self.entries_by_orig: dict[str, dict[str, Any]] = {}
        self.entries_by_masked: dict[str, dict[str, Any]] = {}
        self.occupied_asns: set[int] = set()
        for entry in raw.get("entries", []):
            if not isinstance(entry, dict):
                continue
            orig = entry.get("original")
            masked = entry.get("masked")
            if not isinstance(orig, str) or not isinstance(masked, str):
                continue
            rec = {
                "original": orig,
                "masked": masked,
                "category": str(entry.get("category", "ORG")),
                "count": int(entry.get("count", 1)),
            }
            self.entries_by_orig[orig] = rec
            self.entries_by_masked[masked] = rec
            if rec["category"] == "ASN" and orig.isdigit():
                self.occupied_asns.add(int(orig))

        self.allocated_prefixes: set[tuple[int, int, int]] = {
            (v[0], v[1], v[2]) for v in self.subnet_buckets.values()
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_id": self.project_id,
            "counters": dict(self.counters),
            "subnet_buckets": {k: list(v) for k, v in self.subnet_buckets.items()},
            "ipv6_buckets": dict(self.ipv6_buckets),
            "mac_seqs": dict(self.mac_seqs),
            "original_prefixes": [
                f"{a}.{b}.{c}" for a, b, c in sorted(self.original_prefixes)
            ],
            "entries": sorted(
                self.entries_by_orig.values(),
                key=lambda e: (e["category"], e["masked"]),
            ),
        }

    def list_entries(self) -> list[dict[str, Any]]:
        return [
            dict(e)
            for e in sorted(
                self.entries_by_orig.values(),
                key=lambda e: (e["category"], e["masked"]),
            )
        ]

    def _next_seq(self, counter_key: str) -> int:
        val = int(self.counters.get(counter_key, 0)) + 1
        self.counters[counter_key] = val
        return val

    def _record(self, original: str, masked: str, category: str) -> str:
        existing = self.entries_by_orig.get(original)
        if existing is not None:
            existing["count"] = int(existing.get("count", 0)) + 1
            return existing["masked"]
        rec = {
            "original": original,
            "masked": masked,
            "category": category,
            "count": 1,
        }
        self.entries_by_orig[original] = rec
        self.entries_by_masked[masked] = rec
        return masked

    def register_occupied_ipv4_prefixes(self, text: str, tracker: SpanTracker) -> None:
        """Pre-scan all non-protected IPv4 addresses to avoid subnet collisions."""
        for m in IPV4_CANDIDATE_RE.finditer(text):
            if tracker.is_protected(m.start(), m.end()):
                continue
            octets = parse_ipv4_octets(m.group(0))
            if octets is None:
                continue
            self.original_prefixes.add((octets[0], octets[1], octets[2]))

    def register_occupied_asns(self, text: str) -> None:
        """Pre-scan BGP ASNs so allocated private ASNs avoid colliding with originals."""
        for m in _BGP_ASN_SCAN_RE.finditer(text):
            val = int(m.group(1))
            self.occupied_asns.add(val)

    def _ordered_pool_ab(self, a: int, b: int) -> list[tuple[int, int]]:
        if a == 10:
            candidate_bs = [200, 240, 250, 251, 252, 253, 254]
            candidate_bs.extend(x for x in range(201, 255) if x not in candidate_bs)
            candidate_bs.extend(range(1, 200))
            used_orig_b = {p[1] for p in self.original_prefixes if p[0] == 10}
            ordered = [x for x in candidate_bs if x not in used_orig_b] + [
                x for x in candidate_bs if x in used_orig_b
            ]
            return [(10, pb) for pb in ordered]
        if a == 172 and 16 <= b <= 31:
            candidate_bs = list(range(31, 15, -1))
            used_orig_b = {p[1] for p in self.original_prefixes if p[0] == 172}
            ordered = [x for x in candidate_bs if x not in used_orig_b] + [
                x for x in candidate_bs if x in used_orig_b
            ]
            return [(172, pb) for pb in ordered]
        if a == 192 and b == 168:
            return [(192, 168)]
        if a == 100 and 64 <= b <= 127:
            candidate_bs = list(range(127, 63, -1))
            used_orig_b = {p[1] for p in self.original_prefixes if p[0] == 100}
            ordered = [x for x in candidate_bs if x not in used_orig_b] + [
                x for x in candidate_bs if x in used_orig_b
            ]
            return [(100, pb) for pb in ordered]
        return [(198, 18), (198, 19)]

    def register_supernets(self, text: str, tracker: SpanTracker) -> None:
        """Pre-scan /20../23 supernets and allocate natural-boundary contiguous /24 blocks."""
        found: dict[tuple[int, int, int], int] = {}

        def _record_supernet(ip_match: re.Match[str], prefix_len: int) -> None:
            if not (20 <= prefix_len <= 23):
                return
            ip_start, ip_end = ip_match.span(1)
            if tracker.is_protected(ip_start, ip_end):
                return
            octets = parse_ipv4_octets(ip_match.group(1))
            if octets is None:
                return
            a, b, c, _ = octets
            block_size = 1 << (24 - prefix_len)
            orig_base_c = c & ~(block_size - 1)
            for i in range(block_size):
                self.original_prefixes.add((a, b, orig_base_c + i))
            key = (a, b, orig_base_c)
            prev = found.get(key)
            if prev is None or prefix_len < prev:
                found[key] = prefix_len

        for m in _SUPERNET_MASK_RE.finditer(text):
            mo = parse_ipv4_octets(m.group(2))
            if mo is not None and is_subnet_mask(mo):
                plen = bin((mo[0] << 24) | (mo[1] << 16) | (mo[2] << 8) | mo[3]).count("1")
                _record_supernet(m, plen)

        for m in _SUPERNET_CIDR_RE.finditer(text):
            _record_supernet(m, int(m.group(2)))

        for m in _SUPERNET_PREFIX_CMD_RE.finditer(text):
            _record_supernet(m, int(m.group(2)))

        for m in _SUPERNET_WILDCARD_RE.finditer(text):
            wo = parse_ipv4_octets(m.group(2))
            if wo is not None and is_wildcard_mask(wo):
                plen = 32 - bin((wo[0] << 24) | (wo[1] << 16) | (wo[2] << 8) | wo[3]).count("1")
                _record_supernet(m, plen)

        if not found:
            return

        # Widest supernets first (/20 -> /21 -> /22 -> /23)
        ordered_blocks = sorted(found.items(), key=lambda kv: (kv[1], kv[0]))
        for (a, b, orig_base_c), prefix_len in ordered_blocks:
            block_size = 1 << (24 - prefix_len)
            orig_keys = [f"{a}.{b}.{orig_base_c + i}" for i in range(block_size)]
            if any(k in self.subnet_buckets for k in orig_keys):
                continue

            pool_abs = self._ordered_pool_ab(a, b)
            if a == 192 and b == 168:
                c_starts = (
                    [x for x in range(200, 255 - block_size + 1) if x % block_size == 0]
                    + [x for x in range(100, 200) if x % block_size == 0 and x + block_size <= 255]
                    + [x for x in range(block_size, 100, block_size)]
                )
            else:
                c_starts = list(range(block_size, 255 - block_size + 1, block_size))

            chosen: tuple[int, int, int] | None = None
            for ma, mb in pool_abs:
                for m_base_c in c_starts:
                    if all(
                        not self._is_prefix_occupied((ma, mb, m_base_c + i))
                        for i in range(block_size)
                    ):
                        chosen = (ma, mb, m_base_c)
                        break
                if chosen is not None:
                    break

            if chosen is None:
                continue

            ma, mb, m_base_c = chosen
            for i, key in enumerate(orig_keys):
                cand = (ma, mb, m_base_c + i)
                self.subnet_buckets[key] = [cand[0], cand[1], cand[2]]
                self.allocated_prefixes.add(cand)

    def _is_prefix_occupied(self, prefix: tuple[int, int, int]) -> bool:
        return prefix in self.original_prefixes or prefix in self.allocated_prefixes

    def _allocate_ipv4_bucket(self, a: int, b: int, c: int) -> tuple[int, int, int]:
        bucket_key = f"{a}.{b}.{c}"
        if bucket_key in self.subnet_buckets:
            vals = self.subnet_buckets[bucket_key]
            return (vals[0], vals[1], vals[2])

        chosen: tuple[int, int, int] | None = None

        if a == 10:
            candidate_bs = [200, 240, 250, 251, 252, 253, 254]
            candidate_bs.extend(x for x in range(201, 255) if x not in candidate_bs)
            candidate_bs.extend(range(1, 200))
            # Prefer a second octet that does not appear at all in original_prefixes
            used_orig_b = {p[1] for p in self.original_prefixes if p[0] == 10}
            ordered_bs = [x for x in candidate_bs if x not in used_orig_b] + [
                x for x in candidate_bs if x in used_orig_b
            ]
            for pool_b in ordered_bs:
                for seq in range(1, 255):
                    cand = (10, pool_b, seq)
                    if not self._is_prefix_occupied(cand):
                        chosen = cand
                        break
                if chosen is not None:
                    break

        elif a == 172 and 16 <= b <= 31:
            candidate_bs = list(range(31, 15, -1))
            used_orig_b = {p[1] for p in self.original_prefixes if p[0] == 172}
            ordered_bs = [x for x in candidate_bs if x not in used_orig_b] + [
                x for x in candidate_bs if x in used_orig_b
            ]
            for pool_b in ordered_bs:
                for seq in range(1, 255):
                    cand = (172, pool_b, seq)
                    if not self._is_prefix_occupied(cand):
                        chosen = cand
                        break
                if chosen is not None:
                    break

        elif a == 192 and b == 168:
            candidate_cs = list(range(200, 255)) + list(range(100, 200)) + list(range(1, 100))
            for seq in candidate_cs:
                cand = (192, 168, seq)
                if not self._is_prefix_occupied(cand):
                    chosen = cand
                    break

        elif a == 100 and 64 <= b <= 127:
            candidate_bs = list(range(127, 63, -1))
            used_orig_b = {p[1] for p in self.original_prefixes if p[0] == 100}
            ordered_bs = [x for x in candidate_bs if x not in used_orig_b] + [
                x for x in candidate_bs if x in used_orig_b
            ]
            for pool_b in ordered_bs:
                for seq in range(1, 255):
                    cand = (100, pool_b, seq)
                    if not self._is_prefix_occupied(cand):
                        chosen = cand
                        break
                if chosen is not None:
                    break

        else:
            # Public IPv4: prefer RFC 5737 TEST-NET blocks, then RFC 2544 benchmark 198.18.0.0/15
            rfc5737 = [(198, 51, 100), (203, 0, 113), (192, 0, 2)]
            for cand in rfc5737:
                if not self._is_prefix_occupied(cand):
                    chosen = cand
                    break
            if chosen is None:
                for pool_b in (18, 19):
                    for seq in range(1, 255):
                        cand = (198, pool_b, seq)
                        if not self._is_prefix_occupied(cand):
                            chosen = cand
                            break
                    if chosen is not None:
                        break

        if chosen is None:
            raise RuntimeError(f"Exhausted IPv4 mapping pool for prefix {bucket_key}.0/24")

        self.subnet_buckets[bucket_key] = [chosen[0], chosen[1], chosen[2]]
        self.allocated_prefixes.add(chosen)
        return chosen

    @staticmethod
    def _is_private_ipv4(a: int, b: int) -> bool:
        return (
            a == 10
            or (a == 172 and 16 <= b <= 31)
            or (a == 192 and b == 168)
            or (a == 100 and 64 <= b <= 127)
        )

    def map_ipv4(self, ip_str: str, mode: str = "subnet_preserve") -> str:
        existing = self.entries_by_orig.get(ip_str)
        if existing is not None:
            existing_masked = existing["masked"]
            is_placeholder = existing_masked.startswith("[IP_")
            if (mode == "placeholder" and is_placeholder) or (
                mode == "subnet_preserve" and not is_placeholder
            ):
                existing["count"] = int(existing.get("count", 0)) + 1
                return existing_masked

        octets = parse_ipv4_octets(ip_str)
        if octets is None:
            return ip_str
        a, b, c, d = octets

        if mode == "placeholder":
            if self._is_private_ipv4(a, b):
                seq = self._next_seq("IP_PRIV")
                masked = f"[IP_PRIV_{seq:03d}]"
            else:
                seq = self._next_seq("IP_PUB")
                masked = f"[IP_PUB_{seq:03d}]"
        else:
            ma, mb, mc = self._allocate_ipv4_bucket(a, b, c)
            masked = f"{ma}.{mb}.{mc}.{d}"

        return self._record(ip_str, masked, "IPV4")

    def map_ipv6(self, ip6_str: str, mode: str = "subnet_preserve") -> str:
        existing = self.entries_by_orig.get(ip6_str)
        if existing is not None:
            existing["count"] = int(existing.get("count", 0)) + 1
            return existing["masked"]

        if mode == "placeholder":
            seq = self._next_seq("IPV6")
            masked = f"[IPV6_{seq:03d}]"
        else:
            addr = ipaddress.IPv6Address(ip6_str)
            val = int(addr)
            prefix64 = val >> 64
            lower64 = val & ((1 << 64) - 1)
            prefix_key = f"{prefix64:016x}"
            if prefix_key not in self.ipv6_buckets:
                self.ipv6_buckets[prefix_key] = self._next_seq("IPV6_BUCKET")
            bucket_seq = self.ipv6_buckets[prefix_key]
            new_val = (0x20010DB8 << 96) | ((bucket_seq & 0xFFFFFFFF) << 64) | lower64
            masked = str(ipaddress.IPv6Address(new_val))

        return self._record(ip6_str, masked, "IPV6")

    def map_mac(self, mac_str: str, style: str) -> str:
        existing = self.entries_by_orig.get(mac_str)
        if existing is not None:
            existing["count"] = int(existing.get("count", 0)) + 1
            return existing["masked"]

        canonical = re.sub(r"[^0-9a-fA-F]", "", mac_str).lower()
        if canonical not in self.mac_seqs:
            self.mac_seqs[canonical] = self._next_seq("MAC")
        seq = self.mac_seqs[canonical]
        hi = (seq >> 8) & 0xFF
        lo = seq & 0xFF

        if style == "huawei_dash":
            masked = f"0000-5e00-{seq:04x}"
        elif style == "cisco_dot":
            masked = f"0000.5e00.{seq:04x}"
        elif style == "colon":
            masked = f"00:00:5e:00:{hi:02x}:{lo:02x}"
        elif style == "dash":
            masked = f"00-00-5e-00-{hi:02x}-{lo:02x}"
        else:
            masked = f"0000-5e00-{seq:04x}"

        return self._record(mac_str, masked, "MAC")

    def map_asn(self, asn_str: str) -> str:
        existing = self.entries_by_orig.get(asn_str)
        if existing is not None and existing["category"] == "ASN":
            existing["count"] = int(existing.get("count", 0)) + 1
            return existing["masked"]

        base = int(self.counters.get("ASN", 65000))
        candidate = base + 1
        used_masked = {
            int(k)
            for k, e in self.entries_by_masked.items()
            if e["category"] == "ASN" and k.isdigit()
        }
        while candidate in self.occupied_asns or candidate in used_masked:
            candidate += 1
        self.counters["ASN"] = candidate
        masked = str(candidate)
        return self._record(asn_str, masked, "ASN")

    def map_domain(self, domain_str: str) -> str:
        existing = self.entries_by_orig.get(domain_str)
        if existing is not None:
            existing["count"] = int(existing.get("count", 0)) + 1
            return existing["masked"]
        seq = self._next_seq("DOMAIN")
        masked = f"host-{seq:02d}.example.internal"
        return self._record(domain_str, masked, "DOMAIN")

    def map_device(self, hostname: str) -> str:
        existing = self.entries_by_orig.get(hostname)
        if existing is not None:
            existing["count"] = int(existing.get("count", 0)) + 1
            return existing["masked"]
        seq = self._next_seq("DEV")
        masked = f"DEV_{seq:02d}"
        return self._record(hostname, masked, "DEV")

    def map_placeholder(
        self, original: str, category: str, one_way: bool = False
    ) -> str:
        cat = category.strip().upper() or "ORG"
        if one_way:
            return "[PEM_REDACTED]" if cat == "PEM_BLOCK" else "[SECRET_REDACTED]"
        existing = self.entries_by_orig.get(original)
        if existing is not None:
            existing["count"] = int(existing.get("count", 0)) + 1
            return existing["masked"]
        seq = self._next_seq(cat)
        masked = f"[{cat}_{seq:02d}]"
        return self._record(original, masked, cat)

    def _build_inverse_buckets(
        self,
    ) -> tuple[dict[tuple[int, int, int], tuple[int, int, int]], set[tuple[int, int, int]]]:
        masked_prefix_to_orig: dict[tuple[int, int, int], tuple[int, int, int]] = {}
        ambiguous: set[tuple[int, int, int]] = set()
        for orig_str, m_vals in self.subnet_buckets.items():
            parts = orig_str.split(".")
            if len(parts) != 3 or not all(p.isdigit() for p in parts):
                continue
            orig_prefix = (int(parts[0]), int(parts[1]), int(parts[2]))
            masked_prefix = (int(m_vals[0]), int(m_vals[1]), int(m_vals[2]))
            if masked_prefix in ambiguous:
                continue
            existing = masked_prefix_to_orig.get(masked_prefix)
            if existing is not None and existing != orig_prefix:
                ambiguous.add(masked_prefix)
                masked_prefix_to_orig.pop(masked_prefix, None)
            else:
                masked_prefix_to_orig[masked_prefix] = orig_prefix
        return masked_prefix_to_orig, ambiguous

    def scan_restore_residuals(
        self, restored_text: str, location_prefix: str | None = None
    ) -> list[RestoreWarning]:
        """Read-only scan for abbreviated or unrestored residuals after restore."""
        warnings: list[RestoreWarning] = []
        seen: set[tuple[str, str, str]] = set()

        def _add(loc: str, val: str, reason: str, preview: str) -> None:
            key = (loc, val, reason)
            if key in seen:
                return
            seen.add(key)
            warnings.append(
                RestoreWarning(
                    location=loc,
                    value=val,
                    reason=reason,
                    preview=preview.strip()[:160],
                )
            )

        allocated_cs = {p[2] for p in self.allocated_prefixes}
        residual_fake_prefixes = sorted(self.allocated_prefixes - self.original_prefixes)
        fake_prefix_re: re.Pattern[str] | None = None
        if residual_fake_prefixes:
            prefix_branches = [
                rf"{ma}\.{mb}\.{mc}\.(?:\d{{1,3}}|[xX*])"
                for ma, mb, mc in residual_fake_prefixes
            ]
            fake_prefix_re = re.compile(
                rf"(?<![0-9.])(?:{'|'.join(prefix_branches)})(?![A-Za-z0-9.])"
            )

        lines = restored_text.splitlines() if restored_text else []
        for idx, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            loc = location_prefix if location_prefix is not None else f"L{idx}"

            for m in _SHORT_IP_TAIL_RE.finditer(line):
                if parse_ipv4_octets(m.group(1)) is None:
                    continue
                p1, p2 = int(m.group(2)), int(m.group(3))
                if p1 in allocated_cs and 0 <= p2 <= 255:
                    _add(
                        loc,
                        f"{m.group(2)}.{m.group(3)}",
                        "疑似省略前段的伪造 IP 简写，请人工核查",
                        line,
                    )

            for m in _SHORT_MAC_RANGE_RE.finditer(line):
                _add(
                    loc,
                    m.group(1).strip(),
                    "疑似省略前段的 MAC 范围简写，请人工核查",
                    line,
                )

            for m in _UNRESTORED_PLACEHOLDER_RE.finditer(line):
                _add(
                    loc,
                    m.group(0),
                    "疑似未在当前项目映射表中找到对应项的占位符残留",
                    line,
                )

            if fake_prefix_re is not None:
                for m in fake_prefix_re.finditer(line):
                    _add(
                        loc,
                        m.group(0),
                        "疑似未还原的伪造网段前缀残留，请人工核查",
                        line,
                    )

        return warnings

    def restore_text(
        self, text: str, location_prefix: str | None = None
    ) -> RestoreResult:
        masked_prefix_to_orig, _ = self._build_inverse_buckets()
        if not self.entries_by_masked and not masked_prefix_to_orig:
            warnings = self.scan_restore_residuals(text, location_prefix=location_prefix)
            return RestoreResult(
                restored_text=text,
                restored_count=0,
                details=[],
                unmatched_in_input=[],
                bucket_restored_count=0,
                residual_warnings=warnings,
            )

        sorted_keys = sorted(self.entries_by_masked.keys(), key=len, reverse=True)
        branches: list[str] = []
        for key in sorted_keys:
            escaped = re.escape(key)
            if parse_ipv4_octets(key) is not None:
                branches.append(rf"(?<![0-9.]){escaped}(?!\.\d)(?![0-9])")
            elif key.isdigit():
                branches.append(rf"(?<![0-9A-Za-z]){escaped}(?![0-9A-Za-z])")
            elif key.startswith("[") and key.endswith("]"):
                branches.append(escaped)
            else:
                branches.append(rf"(?<![A-Za-z0-9]){escaped}(?![A-Za-z0-9])")

        for ma, mb, mc in sorted(masked_prefix_to_orig.keys()):
            branches.append(
                rf"(?<![0-9.]){ma}\.{mb}\.{mc}\.(?:\d{{1,3}}|[xX*])(?![A-Za-z0-9.])"
            )

        combined_re = re.compile("|".join(branches))
        exact_counts: dict[str, int] = {}
        bucket_counts: dict[tuple[str, str], int] = {}

        def _replace(match: re.Match[str]) -> str:
            token = match.group(0)
            entry = self.entries_by_masked.get(token)
            if entry is not None:
                exact_counts[token] = exact_counts.get(token, 0) + 1
                return entry["original"]

            prefix_str, tail = token.rsplit(".", 1)
            p_parts = prefix_str.split(".")
            m_prefix = (int(p_parts[0]), int(p_parts[1]), int(p_parts[2]))
            orig_prefix = masked_prefix_to_orig.get(m_prefix)
            if orig_prefix is None:
                return token
            if tail.isdigit():
                if (len(tail) > 1 and tail.startswith("0")) or int(tail) > 255:
                    return token
            restored_val = f"{orig_prefix[0]}.{orig_prefix[1]}.{orig_prefix[2]}.{tail}"
            pair = (token, restored_val)
            bucket_counts[pair] = bucket_counts.get(pair, 0) + 1
            return restored_val

        restored = combined_re.sub(_replace, text)
        exact_total = sum(exact_counts.values())
        bucket_total = sum(bucket_counts.values())
        total = exact_total + bucket_total
        details = [
            {
                "masked": key,
                "original": self.entries_by_masked[key]["original"],
                "category": self.entries_by_masked[key]["category"],
                "count": cnt,
            }
            for key, cnt in sorted(exact_counts.items(), key=lambda kv: kv[0])
        ]
        details.extend(
            {
                "masked": masked_tok,
                "original": orig_tok,
                "category": "IPV4_BUCKET",
                "source": "subnet_bucket",
                "count": cnt,
            }
            for (masked_tok, orig_tok), cnt in sorted(bucket_counts.items(), key=lambda kv: kv[0][0])
        )
        unmatched = [key for key in sorted_keys if key not in exact_counts]
        warnings = self.scan_restore_residuals(restored, location_prefix=location_prefix)
        return RestoreResult(
            restored_text=restored,
            restored_count=total,
            details=details,
            unmatched_in_input=unmatched,
            bucket_restored_count=bucket_total,
            residual_warnings=warnings,
        )
