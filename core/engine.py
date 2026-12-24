"""Main desensitization pipeline orchestrator (Pass 0 -> Pass 1 -> Pass 2 -> Pass 3 -> Audit)."""

from __future__ import annotations

import re
from collections import Counter

from core.audit import scan_suspects
from core.entity_rules import apply_entity_rules
from core.mapper import ProjectMapper
from core.models import MaskResult, ProjectConfig, RestoreResult, RuleMatch, Span, SpanTracker
from core.vendor_rules import apply_vendor_rules
from core.whitelist import protect_spans


def _apply_dictionary(
    text: str,
    dictionary: list[dict[str, str]],
    tracker: SpanTracker,
    mapper: ProjectMapper,
) -> None:
    """Pass 1: Project custom dictionary with longest-match-first priority."""
    entries = []
    for item in dictionary:
        if not isinstance(item, dict):
            continue
        val = str(item.get("value", "")).strip()
        cat = str(item.get("category", "ORG")).strip().upper() or "ORG"
        if val:
            entries.append((val, cat))

    entries.sort(key=lambda pair: len(pair[0]), reverse=True)
    for val, cat in entries:
        for m in re.finditer(re.escape(val), text):
            start, end = m.start(), m.end()
            if tracker.is_overlapping(start, end):
                continue
            masked = mapper.map_placeholder(val, cat, one_way=False)
            tracker.add_match(
                RuleMatch(
                    start=start,
                    end=end,
                    original=val,
                    masked=masked,
                    category=cat,
                    rule="project_dictionary",
                )
            )


def _assemble(text: str, matches: list[RuleMatch]) -> tuple[str, list[Span]]:
    chunks: list[str] = []
    spans: list[Span] = []
    cursor = 0
    out_len = 0

    for m in matches:
        if m.start < cursor:
            continue
        if m.start > cursor:
            plain = text[cursor : m.start]
            chunks.append(plain)
            out_len += len(plain)
        masked_start = out_len
        chunks.append(m.masked)
        out_len += len(m.masked)
        spans.append(
            Span(
                orig_start=m.start,
                orig_end=m.end,
                masked_start=masked_start,
                masked_end=out_len,
                original=m.original,
                masked=m.masked,
                category=m.category,
                rule=m.rule,
            )
        )
        cursor = m.end

    if cursor < len(text):
        chunks.append(text[cursor:])

    return "".join(chunks), spans


def mask_text(
    text: str,
    project: ProjectConfig,
    mapper: ProjectMapper,
    vendors: list[str] | None = None,
    ip_mode: str | None = None,
    mask_description: bool | None = None,
    one_way_secrets: bool | None = None,
    omit_cert_chain: bool | None = None,
) -> MaskResult:
    """Execute full desensitization pipeline and return masked text, spans, summary, and suspects."""
    active_vendors = list(project.vendors) if vendors is None else list(vendors)
    active_ip_mode = project.ip_mode if ip_mode is None else str(ip_mode)
    if active_ip_mode not in ("subnet_preserve", "placeholder"):
        active_ip_mode = "subnet_preserve"
    active_mask_desc = (
        project.mask_description if mask_description is None else bool(mask_description)
    )
    active_one_way = (
        project.one_way_secrets if one_way_secrets is None else bool(one_way_secrets)
    )
    active_omit_cert_chain = (
        project.omit_cert_chain if omit_cert_chain is None else bool(omit_cert_chain)
    )

    tracker = SpanTracker()

    # Pass 0: Whitelist, subnet/wildcard masks, reserved/DNS IPs, version strings
    protect_spans(text, tracker, extra_whitelist=project.extra_whitelist)

    # Pass 1: Project custom dictionary (longest match first)
    _apply_dictionary(text, project.dictionary, tracker, mapper)

    # Pass 2: Vendor configuration context rules
    apply_vendor_rules(
        text,
        vendors=active_vendors,
        tracker=tracker,
        mapper=mapper,
        mask_description=active_mask_desc,
        one_way_secrets=active_one_way,
        omit_cert_chain=active_omit_cert_chain,
    )

    # Pass 3: Network and general entity rules
    apply_entity_rules(
        text,
        tracker=tracker,
        mapper=mapper,
        ip_mode=active_ip_mode,
    )

    # Assemble masked text with exact original & masked coordinates
    masked_text, spans = _assemble(text, tracker.sorted_matches())

    # Pass 5: Residual leak audit
    suspects = scan_suspects(masked_text)

    by_category = Counter(s.category for s in spans)
    summary = {
        "total_replacements": len(spans),
        "by_category": dict(sorted(by_category.items())),
        "suspect_count": sum(1 for s in suspects if s.severity == "warn"),
        "info_count": sum(1 for s in suspects if s.severity == "info"),
        "vendors": active_vendors,
        "ip_mode": active_ip_mode,
        "mask_description": active_mask_desc,
        "one_way_secrets": active_one_way,
        "omit_cert_chain": active_omit_cert_chain,
    }
    return MaskResult(
        masked_text=masked_text,
        spans=spans,
        summary=summary,
        suspects=suspects,
    )


def restore_text(
    text: str, mapper: ProjectMapper, location_prefix: str | None = None
) -> RestoreResult:
    """Pass 4: Single-pass longest-first reversible restoration."""
    return mapper.restore_text(text, location_prefix=location_prefix)
