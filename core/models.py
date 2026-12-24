"""Data models and span locking helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class RuleMatch:
    start: int
    end: int
    original: str
    masked: str
    category: str
    rule: str
    one_way: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "start": self.start,
            "end": self.end,
            "original": self.original,
            "masked": self.masked,
            "category": self.category,
            "rule": self.rule,
            "one_way": self.one_way,
        }


@dataclass
class Span:
    orig_start: int
    orig_end: int
    masked_start: int
    masked_end: int
    original: str
    masked: str
    category: str
    rule: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "orig_start": self.orig_start,
            "orig_end": self.orig_end,
            "masked_start": self.masked_start,
            "masked_end": self.masked_end,
            "original": self.original,
            "masked": self.masked,
            "category": self.category,
            "rule": self.rule,
        }


@dataclass
class AuditSuspect:
    value: str
    kind: str
    reason: str
    line_no: int
    line_preview: str
    severity: str = "warn"

    def to_dict(self) -> dict[str, Any]:
        return {
            "value": self.value,
            "kind": self.kind,
            "reason": self.reason,
            "line_no": self.line_no,
            "line_preview": self.line_preview,
            "severity": self.severity,
        }


@dataclass
class MaskResult:
    masked_text: str
    spans: list[Span] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)
    suspects: list[AuditSuspect] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "masked_text": self.masked_text,
            "spans": [s.to_dict() for s in self.spans],
            "summary": self.summary,
            "suspects": [s.to_dict() for s in self.suspects],
        }


@dataclass
class RestoreWarning:
    location: str
    value: str
    reason: str
    preview: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "location": self.location,
            "value": self.value,
            "reason": self.reason,
            "preview": self.preview,
        }


@dataclass
class RestoreResult:
    restored_text: str
    restored_count: int
    details: list[dict[str, Any]] = field(default_factory=list)
    unmatched_in_input: list[str] = field(default_factory=list)
    bucket_restored_count: int = 0
    residual_warnings: list[RestoreWarning] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "restored_text": self.restored_text,
            "restored_count": self.restored_count,
            "details": self.details,
            "unmatched_in_input": self.unmatched_in_input,
            "bucket_restored_count": self.bucket_restored_count,
            "residual_warnings": [w.to_dict() for w in self.residual_warnings],
        }


@dataclass
class ProjectConfig:
    id: str
    name: str
    vendors: list[str] = field(default_factory=lambda: ["huawei", "h3c"])
    ip_mode: str = "subnet_preserve"
    mask_description: bool = False
    one_way_secrets: bool = False
    omit_cert_chain: bool = False
    dictionary: list[dict[str, str]] = field(default_factory=list)
    extra_whitelist: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "vendors": list(self.vendors),
            "ip_mode": self.ip_mode,
            "mask_description": bool(self.mask_description),
            "one_way_secrets": bool(self.one_way_secrets),
            "omit_cert_chain": bool(self.omit_cert_chain),
            "dictionary": [
                {"value": str(item["value"]), "category": str(item.get("category", "ORG"))}
                for item in self.dictionary
                if isinstance(item, dict) and str(item.get("value", "")).strip()
            ],
            "extra_whitelist": [
                str(item).strip() for item in self.extra_whitelist if str(item).strip()
            ],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ProjectConfig":
        vendors = data.get("vendors")
        if not isinstance(vendors, list):
            vendors = ["huawei", "h3c"]
        ip_mode = str(data.get("ip_mode", "subnet_preserve"))
        if ip_mode not in ("subnet_preserve", "placeholder"):
            ip_mode = "subnet_preserve"
        raw_dict = data.get("dictionary")
        dictionary: list[dict[str, str]] = []
        if isinstance(raw_dict, list):
            for item in raw_dict:
                if isinstance(item, dict):
                    val = str(item.get("value", "")).strip()
                    cat = str(item.get("category", "ORG")).strip().upper() or "ORG"
                    if val:
                        dictionary.append({"value": val, "category": cat})
        raw_wl = data.get("extra_whitelist")
        extra_wl: list[str] = []
        if isinstance(raw_wl, list):
            for item in raw_wl:
                s = str(item).strip()
                if s:
                    extra_wl.append(s)
        return cls(
            id=str(data.get("id", "default")).strip(),
            name=str(data.get("name", "默认项目")).strip() or "默认项目",
            vendors=[str(v).strip().lower() for v in vendors if str(v).strip()],
            ip_mode=ip_mode,
            mask_description=bool(data.get("mask_description", False)),
            one_way_secrets=bool(data.get("one_way_secrets", False)),
            omit_cert_chain=bool(data.get("omit_cert_chain", False)),
            dictionary=dictionary,
            extra_whitelist=extra_wl,
        )


class SpanTracker:
    """Tracks protected and replaced [start, end) ranges in original text."""

    def __init__(self) -> None:
        self.protected: list[tuple[int, int, str]] = []
        self.matches: list[RuleMatch] = []

    def is_protected(self, start: int, end: int) -> bool:
        for ps, pe, _ in self.protected:
            if start < pe and end > ps:
                return True
        return False

    def is_overlapping(self, start: int, end: int) -> bool:
        if start >= end:
            return True
        if self.is_protected(start, end):
            return True
        for m in self.matches:
            if start < m.end and end > m.start:
                return True
        return False

    def add_protected(self, start: int, end: int, reason: str) -> bool:
        if start >= end:
            return False
        self.protected.append((start, end, reason))
        return True

    def add_match(self, match: RuleMatch) -> bool:
        if self.is_overlapping(match.start, match.end):
            return False
        self.matches.append(match)
        return True

    def replace_overlapping_matches(self, match: RuleMatch) -> bool:
        """Add a match that replaces any existing non-protected matches it overlaps."""
        if match.start >= match.end:
            return False
        self.matches = [
            m for m in self.matches if not (match.start < m.end and match.end > m.start)
        ]
        self.matches.append(match)
        return True

    def sorted_matches(self) -> list[RuleMatch]:
        return sorted(self.matches, key=lambda m: (m.start, m.end))
