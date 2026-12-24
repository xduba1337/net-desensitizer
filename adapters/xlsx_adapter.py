"""Pass-through zero-dependency OOXML (.xlsx) bidirectional mask/restore adapter."""

from __future__ import annotations

import io
import posixpath
import re
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from core.engine import mask_text
from core.mapper import ProjectMapper
from core.models import AuditSuspect, ProjectConfig, RestoreWarning, SpanTracker
from core.whitelist import protect_spans

MAX_XLSX_INPUT_BYTES = 15 * 1024 * 1024
MAX_XLSX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024

NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
NS_PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"

ET.register_namespace("", NS_MAIN)
ET.register_namespace("r", NS_REL)


@dataclass
class XlsxMaskResult:
    output_bytes: bytes
    summary: dict[str, Any] = field(default_factory=dict)
    sheet_stats: list[dict[str, Any]] = field(default_factory=list)
    suspects: list[AuditSuspect] = field(default_factory=list)


@dataclass
class XlsxRestoreResult:
    output_bytes: bytes
    restored_count: int
    bucket_restored_count: int = 0
    sheet_stats: list[dict[str, Any]] = field(default_factory=list)
    details: list[dict[str, Any]] = field(default_factory=list)
    residual_warnings: list[RestoreWarning] = field(default_factory=list)


def _validate_and_open_xlsx(data: bytes) -> zipfile.ZipFile:
    if not data:
        raise ValueError("上传的 .xlsx 文件为空")
    if len(data) > MAX_XLSX_INPUT_BYTES:
        raise ValueError(f".xlsx 文件超过大小限制 ({MAX_XLSX_INPUT_BYTES // (1024 * 1024)} MB)")
    if data[:4] == b"\xd0\xcf\x11\xe0":
        raise ValueError("不支持旧版 .xls 或加密工作簿，请另存为未加密 .xlsx 后重试")

    try:
        zf = zipfile.ZipFile(io.BytesIO(data), "r")
    except zipfile.BadZipFile as exc:
        raise ValueError("无效的 .xlsx 文件（非有效 ZIP/OOXML 包）") from exc

    total_uncompressed = 0
    for info in zf.infolist():
        fname = info.filename
        if fname.startswith(("/", "\\")) or ":" in fname:
            zf.close()
            raise ValueError(f"非法压缩包路径: {fname}")
        norm = posixpath.normpath(fname)
        if norm == ".." or norm.startswith("../") or "/../" in f"/{norm}/":
            zf.close()
            raise ValueError(f"非法路径穿越成员: {fname}")
        total_uncompressed += max(0, int(info.file_size))
        if total_uncompressed > MAX_XLSX_UNCOMPRESSED_BYTES:
            zf.close()
            raise ValueError("解压后体积超过安全上限 (50 MB)，已拒绝处理")

    if "xl/workbook.xml" not in zf.namelist():
        zf.close()
        raise ValueError("无效的 .xlsx 结构：缺少 xl/workbook.xml")
    return zf


def _resolve_sheet_paths(zf: zipfile.ZipFile) -> list[tuple[str, str]]:
    names = set(zf.namelist())
    wb_root = ET.fromstring(zf.read("xl/workbook.xml"))

    rel_map: dict[str, str] = {}
    rels_path = "xl/_rels/workbook.xml.rels"
    if rels_path in names:
        rels_root = ET.fromstring(zf.read(rels_path))
        for rel in rels_root.findall(f"{{{NS_PKG_REL}}}Relationship"):
            rid = rel.get("Id", "")
            target = rel.get("Target", "")
            if rid and target:
                if target.startswith("/"):
                    resolved = target.lstrip("/")
                else:
                    resolved = posixpath.normpath(posixpath.join("xl", target))
                rel_map[rid] = resolved

    sheets: list[tuple[str, str]] = []
    sheets_el = wb_root.find(f"{{{NS_MAIN}}}sheets")
    if sheets_el is not None:
        for idx, sheet_el in enumerate(sheets_el.findall(f"{{{NS_MAIN}}}sheet"), start=1):
            sname = sheet_el.get("name") or f"Sheet{idx}"
            rid = sheet_el.get(f"{{{NS_REL}}}id") or ""
            spath = rel_map.get(rid, f"xl/worksheets/sheet{idx}.xml")
            if spath in names:
                sheets.append((sname, spath))
    return sheets


def _extract_text(elem: ET.Element) -> str:
    return "".join(t.text or "" for t in elem.iter(f"{{{NS_MAIN}}}t"))


def _write_single_t(elem: ET.Element, new_text: str) -> None:
    for child in list(elem):
        elem.remove(child)
    t_el = ET.SubElement(elem, f"{{{NS_MAIN}}}t")
    t_el.text = new_text
    if (
        new_text != new_text.strip()
        or "\n" in new_text
        or "\r" in new_text
        or "\t" in new_text
    ):
        t_el.set(XML_SPACE, "preserve")


def _serialize_xml(root: ET.Element) -> bytes:
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _collect_workbook_strings(
    zf: zipfile.ZipFile, sheets: list[tuple[str, str]]
) -> tuple[
    ET.Element | None,
    dict[int, list[tuple[str, str]]],
    dict[str, ET.Element],
    list[tuple[str, str, str, ET.Element, str]],
    list[tuple[str, str, str, str]],
]:
    names = set(zf.namelist())
    ss_root: ET.Element | None = None
    if "xl/sharedStrings.xml" in names:
        ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))

    shared_idx_to_cells: dict[int, list[tuple[str, str]]] = {}
    sheet_roots: dict[str, ET.Element] = {}
    inline_cells: list[tuple[str, str, str, ET.Element, str]] = []
    formula_cells: list[tuple[str, str, str, str]] = []

    for sname, spath in sheets:
        sroot = ET.fromstring(zf.read(spath))
        sheet_roots[spath] = sroot
        for row_idx, c_el in enumerate(sroot.iter(f"{{{NS_MAIN}}}c"), start=1):
            cell_ref = c_el.get("r") or f"R{row_idx}"
            t_attr = c_el.get("t", "")

            f_el = c_el.find(f"{{{NS_MAIN}}}f")
            v_el = c_el.find(f"{{{NS_MAIN}}}v")
            if f_el is not None:
                f_txt = f_el.text or ""
                v_txt = (v_el.text or "") if (v_el is not None and t_attr == "str") else ""
                formula_cells.append((sname, cell_ref, f_txt, v_txt))

            if t_attr == "s" and v_el is not None and v_el.text and v_el.text.strip().isdigit():
                idx = int(v_el.text.strip())
                shared_idx_to_cells.setdefault(idx, []).append((sname, cell_ref))
            elif t_attr == "inlineStr":
                is_el = c_el.find(f"{{{NS_MAIN}}}is")
                if is_el is not None:
                    full_text = _extract_text(is_el)
                    inline_cells.append((sname, spath, cell_ref, is_el, full_text))

    return ss_root, shared_idx_to_cells, sheet_roots, inline_cells, formula_cells


def _repack_xlsx(zf: zipfile.ZipFile, replacements: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as out_zf:
        for info in zf.infolist():
            content = replacements.get(info.filename)
            if content is None:
                content = zf.read(info.filename)
            out_zf.writestr(info.filename, content)
    return buf.getvalue()


def mask_xlsx_bytes(
    data: bytes,
    project: ProjectConfig,
    mapper: ProjectMapper,
    vendors: list[str] | None = None,
    ip_mode: str | None = None,
    mask_description: bool | None = None,
    one_way_secrets: bool | None = None,
    omit_cert_chain: bool | None = None,
) -> XlsxMaskResult:
    """Mask sharedStrings and inlineStr cells in an .xlsx workbook in-place."""
    with _validate_and_open_xlsx(data) as zf:
        sheets = _resolve_sheet_paths(zf)
        ss_root, shared_idx_to_cells, sheet_roots, inline_cells, _ = (
            _collect_workbook_strings(zf, sheets)
        )

        active_ip_mode = project.ip_mode if ip_mode is None else str(ip_mode)
        if active_ip_mode not in ("subnet_preserve", "placeholder"):
            active_ip_mode = "subnet_preserve"

        si_elements: list[ET.Element] = (
            ss_root.findall(f"{{{NS_MAIN}}}si") if ss_root is not None else []
        )

        # Cross-sheet pre-scan for collision avoidance & supernet alignment
        all_texts = [_extract_text(si) for si in si_elements] + [
            txt for _, _, _, _, txt in inline_cells
        ]
        joined = "\n".join(t for t in all_texts if t)
        if joined:
            pre_tracker = SpanTracker()
            protect_spans(joined, pre_tracker, extra_whitelist=project.extra_whitelist)
            mapper.register_occupied_ipv4_prefixes(joined, pre_tracker)
            if active_ip_mode == "subnet_preserve":
                mapper.register_supernets(joined, pre_tracker)
            mapper.register_occupied_asns(joined)

        sheet_counters: dict[str, dict[str, int]] = {
            sname: {"cells_modified": 0, "replacements": 0} for sname, _ in sheets
        }
        by_category: Counter[str] = Counter()
        total_replacements = 0
        suspects: list[AuditSuspect] = []
        seen_suspects: set[tuple[str, str, str]] = set()
        modified_sheets: set[str] = set()
        ss_modified = False

        def _collect_suspects(loc: str, res_suspects: list[AuditSuspect]) -> None:
            for s in res_suspects:
                key = (loc, s.kind, s.value)
                if key in seen_suspects:
                    continue
                seen_suspects.add(key)
                suspects.append(
                    AuditSuspect(
                        value=s.value,
                        kind=s.kind,
                        reason=s.reason,
                        line_no=s.line_no,
                        line_preview=f"[{loc}] {s.line_preview}"[:160],
                        severity=s.severity,
                    )
                )

        for idx, si in enumerate(si_elements):
            full_text = _extract_text(si)
            if not full_text:
                continue
            res = mask_text(
                full_text,
                project=project,
                mapper=mapper,
                vendors=vendors,
                ip_mode=active_ip_mode,
                mask_description=mask_description,
                one_way_secrets=one_way_secrets,
                omit_cert_chain=omit_cert_chain,
            )
            locs = shared_idx_to_cells.get(idx, [])
            if res.masked_text != full_text:
                _write_single_t(si, res.masked_text)
                ss_modified = True
                rep_n = len(res.spans)
                total_replacements += rep_n
                for sp in res.spans:
                    by_category[sp.category] += 1
                for sname, _ in locs:
                    if sname in sheet_counters:
                        sheet_counters[sname]["cells_modified"] += 1
                        sheet_counters[sname]["replacements"] += rep_n
            if res.suspects:
                loc_str = f"{locs[0][0]}!{locs[0][1]}" if locs else f"sharedStrings[{idx}]"
                _collect_suspects(loc_str, res.suspects)

        for sname, spath, cell_ref, is_el, full_text in inline_cells:
            if not full_text:
                continue
            res = mask_text(
                full_text,
                project=project,
                mapper=mapper,
                vendors=vendors,
                ip_mode=active_ip_mode,
                mask_description=mask_description,
                one_way_secrets=one_way_secrets,
                omit_cert_chain=omit_cert_chain,
            )
            if res.masked_text != full_text:
                _write_single_t(is_el, res.masked_text)
                modified_sheets.add(spath)
                rep_n = len(res.spans)
                total_replacements += rep_n
                for sp in res.spans:
                    by_category[sp.category] += 1
                if sname in sheet_counters:
                    sheet_counters[sname]["cells_modified"] += 1
                    sheet_counters[sname]["replacements"] += rep_n
            if res.suspects:
                _collect_suspects(f"{sname}!{cell_ref}", res.suspects)

        replacements: dict[str, bytes] = {}
        if ss_modified and ss_root is not None:
            replacements["xl/sharedStrings.xml"] = _serialize_xml(ss_root)
        for spath in modified_sheets:
            replacements[spath] = _serialize_xml(sheet_roots[spath])

        output_bytes = _repack_xlsx(zf, replacements)

    sheet_stats = [
        {"sheet": sname, **sheet_counters[sname]} for sname, _ in sheets
    ]
    summary = {
        "total_replacements": total_replacements,
        "by_category": dict(sorted(by_category.items())),
        "suspect_count": sum(1 for s in suspects if s.severity == "warn"),
        "info_count": sum(1 for s in suspects if s.severity == "info"),
        "sheet_count": len(sheets),
    }
    return XlsxMaskResult(
        output_bytes=output_bytes,
        summary=summary,
        sheet_stats=sheet_stats,
        suspects=suspects,
    )


def restore_xlsx_bytes(data: bytes, mapper: ProjectMapper) -> XlsxRestoreResult:
    """Restore masked sharedStrings and inlineStr cells in an .xlsx workbook in-place."""
    with _validate_and_open_xlsx(data) as zf:
        sheets = _resolve_sheet_paths(zf)
        ss_root, shared_idx_to_cells, sheet_roots, inline_cells, formula_cells = (
            _collect_workbook_strings(zf, sheets)
        )

        si_elements: list[ET.Element] = (
            ss_root.findall(f"{{{NS_MAIN}}}si") if ss_root is not None else []
        )

        sheet_counters: dict[str, dict[str, int]] = {
            sname: {"cells_modified": 0, "restored": 0, "bucket_restored": 0}
            for sname, _ in sheets
        }
        total_restored = 0
        total_bucket_restored = 0
        detail_counts: dict[tuple[str, str, str], int] = {}
        residual_warnings: list[RestoreWarning] = []
        seen_warnings: set[tuple[str, str, str]] = set()
        modified_sheets: set[str] = set()
        ss_modified = False

        def _add_warning(w: RestoreWarning) -> None:
            key = (w.location, w.value, w.reason)
            if key in seen_warnings:
                return
            seen_warnings.add(key)
            residual_warnings.append(w)

        for idx, si in enumerate(si_elements):
            full_text = _extract_text(si)
            if not full_text:
                continue
            locs = shared_idx_to_cells.get(idx, [])
            primary_loc = f"{locs[0][0]}!{locs[0][1]}" if locs else f"sharedStrings[{idx}]"
            res = mapper.restore_text(full_text, location_prefix=primary_loc)

            if res.restored_text != full_text:
                _write_single_t(si, res.restored_text)
                ss_modified = True
                total_restored += res.restored_count
                total_bucket_restored += res.bucket_restored_count
                for d in res.details:
                    dk = (d["masked"], d["original"], d["category"])
                    detail_counts[dk] = detail_counts.get(dk, 0) + int(d["count"])
                for sname, _ in locs:
                    if sname in sheet_counters:
                        sheet_counters[sname]["cells_modified"] += 1
                        sheet_counters[sname]["restored"] += res.restored_count
                        sheet_counters[sname]["bucket_restored"] += res.bucket_restored_count

            if res.residual_warnings:
                if locs:
                    for sname, cref in locs:
                        loc = f"{sname}!{cref}"
                        for w in res.residual_warnings:
                            _add_warning(
                                RestoreWarning(
                                    location=loc,
                                    value=w.value,
                                    reason=w.reason,
                                    preview=w.preview,
                                )
                            )
                else:
                    for w in res.residual_warnings:
                        _add_warning(w)

        for sname, spath, cell_ref, is_el, full_text in inline_cells:
            if not full_text:
                continue
            loc = f"{sname}!{cell_ref}"
            res = mapper.restore_text(full_text, location_prefix=loc)
            if res.restored_text != full_text:
                _write_single_t(is_el, res.restored_text)
                modified_sheets.add(spath)
                total_restored += res.restored_count
                total_bucket_restored += res.bucket_restored_count
                for d in res.details:
                    dk = (d["masked"], d["original"], d["category"])
                    detail_counts[dk] = detail_counts.get(dk, 0) + int(d["count"])
                if sname in sheet_counters:
                    sheet_counters[sname]["cells_modified"] += 1
                    sheet_counters[sname]["restored"] += res.restored_count
                    sheet_counters[sname]["bucket_restored"] += res.bucket_restored_count
            for w in res.residual_warnings:
                _add_warning(w)

        # Inspect formula cells without modifying <f>
        for sname, cref, f_txt, v_txt in formula_cells:
            combined = " ".join(part for part in (f_txt, v_txt) if part)
            if not combined:
                continue
            loc = f"{sname}!{cref}"
            f_warnings = mapper.scan_restore_residuals(combined, location_prefix=loc)
            has_exact_hit = any(k in combined for k in mapper.entries_by_masked)
            if f_warnings or has_exact_hit:
                val = f_warnings[0].value if f_warnings else f_txt[:60]
                _add_warning(
                    RestoreWarning(
                        location=loc,
                        value=val,
                        reason="公式单元格包含疑似脱敏引用，未自动修改公式，请在 Excel 中核查重算",
                        preview=f"={f_txt}"[:160],
                    )
                )

        replacements: dict[str, bytes] = {}
        if ss_modified and ss_root is not None:
            replacements["xl/sharedStrings.xml"] = _serialize_xml(ss_root)
        for spath in modified_sheets:
            replacements[spath] = _serialize_xml(sheet_roots[spath])

        output_bytes = _repack_xlsx(zf, replacements)

    sheet_stats = [
        {"sheet": sname, **sheet_counters[sname]} for sname, _ in sheets
    ]
    details = [
        {"masked": m, "original": o, "category": c, "count": cnt}
        for (m, o, c), cnt in sorted(detail_counts.items(), key=lambda kv: kv[0][0])
    ]
    return XlsxRestoreResult(
        output_bytes=output_bytes,
        restored_count=total_restored,
        bucket_restored_count=total_bucket_restored,
        sheet_stats=sheet_stats,
        details=details,
        residual_warnings=residual_warnings,
    )
