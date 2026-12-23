"""Consistent entity & topology-preserving IP mapper with reversible restore."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from core.models import RestoreResult, SpanTracker
from core.whitelist import IPV4_CANDIDATE_RE, parse_ipv4_octets

_BGP_ASN_SCAN_RE = re.compile(
    r"(?i)\b(?:router\s+bgp|bgp|as-number|remote-as|local-as)\s+(\d{1,10})\b"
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

    def restore_text(self, text: str) -> RestoreResult:
        if not self.entries_by_masked:
            return RestoreResult(
                restored_text=text,
                restored_count=0,
                details=[],
                unmatched_in_input=[],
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

        combined_re = re.compile("|".join(branches))
        counts: dict[str, int] = {}

        def _replace(match: re.Match[str]) -> str:
            token = match.group(0)
            entry = self.entries_by_masked[token]
            counts[token] = counts.get(token, 0) + 1
            return entry["original"]

        restored = combined_re.sub(_replace, text)
        total = sum(counts.values())
        details = [
            {
                "masked": key,
                "original": self.entries_by_masked[key]["original"],
                "category": self.entries_by_masked[key]["category"],
                "count": cnt,
            }
            for key, cnt in sorted(counts.items(), key=lambda kv: kv[0])
        ]
        unmatched = [key for key in sorted_keys if key not in counts]
        return RestoreResult(
            restored_text=restored,
            restored_count=total,
            details=details,
            unmatched_in_input=unmatched,
        )
