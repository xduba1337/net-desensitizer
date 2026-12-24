"""Unit tests for zero-dependency .xlsx adapter, formatting preservation, security, API, and CLI."""

import base64
import http.client
import io
import json
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from adapters.xlsx_adapter import (
    MAX_XLSX_UNCOMPRESSED_BYTES,
    NS_MAIN,
    mask_xlsx_bytes,
    restore_xlsx_bytes,
)
from core.engine import mask_text
from core.mapper import ProjectMapper
from core.models import ProjectConfig
from core.storage import LocalStorage
from run import run_cli
from server.app import create_server


def _build_test_xlsx() -> bytes:
    """Build a realistic 4-sheet .xlsx in memory with styles, merges, freezePanes, autoFilter, rich text, inlineStr, and formula."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
            '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>'
            "</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            "</Relationships>",
        )
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            "<sheets>"
            '<sheet name="端口汇总表" sheetId="1" r:id="rId1"/>'
            '<sheet name="网段与VLAN汇总表" sheetId="2" r:id="rId2"/>'
            '<sheet name="外部IP与引用网段" sheetId="3" r:id="rId3"/>'
            '<sheet name="设备概览与核查清单" sheetId="4" r:id="rId4"/>'
            "</sheets>"
            "</workbook>",
        )
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'
            '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet3.xml"/>'
            '<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet4.xml"/>'
            '<Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
            '<Relationship Id="rId6" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>'
            "</Relationships>",
        )
        zf.writestr("xl/styles.xml", '<?xml version="1.0"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><fills count="1"/></styleSheet>')

        # sharedStrings:
        # 0: rich-text split "[DESC_" + "22]"
        # 1: "DEV_01 — 端口汇总表"
        # 2: "10.200.2.0/23 (10.200.2.1 ~ 10.200.3.254)"
        # 3: "10.200.5.69 / 6.69"
        # 4: "0000.5e00.0001~0004"
        zf.writestr(
            "xl/sharedStrings.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="5" uniqueCount="5">'
            "<si><r><rPr><b/></rPr><t>[DESC_</t></r><r><t>22]</t></r></si>"
            "<si><t>DEV_01 — 端口汇总表</t></si>"
            "<si><t>10.200.2.0/23 (10.200.2.1 ~ 10.200.3.254)</t></si>"
            "<si><t>10.200.5.69 / 6.69</t></si>"
            "<si><t>0000.5e00.0001~0004</t></si>"
            "</sst>",
        )

        # Sheet 1: mergeCells + freezePanes + autoFilter + richText s=0 + title s=1 + inlineStr
        zf.writestr(
            "xl/worksheets/sheet1.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<sheetViews><sheetView workbookViewId="0"><pane ySplit="2" state="frozen"/></sheetView></sheetViews>'
            "<sheetData>"
            '<row r="1"><c r="A1" t="s" s="1"><v>1</v></c></row>'
            '<row r="3"><c r="C3" t="s"><v>0</v></c><c r="D3" t="inlineStr"><is><t>10.200.5.x</t></is></c></row>'
            "</sheetData>"
            '<autoFilter ref="A2:H38"/>'
            '<mergeCells count="1"><mergeCell ref="A1:H1"/></mergeCells>'
            "</worksheet>",
        )
        # Sheet 2: derived /23 CIDR
        zf.writestr(
            "xl/worksheets/sheet2.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>"
            '<row r="4"><c r="E4" t="s"><v>2</v></c></row>'
            "</sheetData>"
            "</worksheet>",
        )
        # Sheet 3: formula referencing masked prefix + cached value
        zf.writestr(
            "xl/worksheets/sheet3.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>"
            '<row r="5"><c r="A5" t="str"><f>"10.200.5."&amp;69</f><v>10.200.5.69</v></c></row>'
            "</sheetData>"
            "</worksheet>",
        )
        # Sheet 4: abbreviated residuals 6.69 and ~0004
        zf.writestr(
            "xl/worksheets/sheet4.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            "<sheetData>"
            '<row r="9"><c r="D9" t="s"><v>3</v></c><c r="E9" t="s"><v>4</v></c></row>'
            "</sheetData>"
            "</worksheet>",
        )
    return buf.getvalue()


class TestXlsxAdapter(unittest.TestCase):
    def _build_seeded_mapper(self) -> ProjectMapper:
        cfg = (
            "hostname Core-SW01\n"
            "interface Po10\n"
            " description To_WLC_Primary\n"
            "interface Vlan100\n"
            " ip address 10.88.68.4 255.255.254.0\n"
            " ip helper-address 10.88.5.69\n"
            " mac-address aabb.ccdd.eeff\n"
        )
        mapper = ProjectMapper(
            {
                "project_id": "xlsx_p",
                "counters": {"DESC": 21},
                "entries": [],
            }
        )
        proj = ProjectConfig(id="xlsx_p", name="XLSX", vendors=["cisco"], mask_description=True)
        mask_text(cfg, proj, mapper)
        # Ensure bucket indices align with test fixture (10.200.2/3 and 10.200.5)
        mapper.subnet_buckets["10.88.68"] = [10, 200, 2]
        mapper.subnet_buckets["10.88.69"] = [10, 200, 3]
        mapper.subnet_buckets["10.88.5"] = [10, 200, 5]
        mapper.subnet_buckets["10.88.6"] = [10, 200, 6]
        mapper.allocated_prefixes = {(10, 200, 2), (10, 200, 3), (10, 200, 5), (10, 200, 6)}
        return mapper

    def test_restore_xlsx_preserves_styles_merges_formulas_and_reports_locations(self) -> None:
        mapper = self._build_seeded_mapper()
        raw_xlsx = _build_test_xlsx()
        res = restore_xlsx_bytes(raw_xlsx, mapper)

        self.assertGreaterEqual(res.restored_count, 5)
        self.assertGreaterEqual(res.bucket_restored_count, 4)

        with zipfile.ZipFile(io.BytesIO(res.output_bytes), "r") as zf:
            # Must not add extra sheet
            wb = ET.fromstring(zf.read("xl/workbook.xml"))
            sheets = wb.findall(f".//{{{NS_MAIN}}}sheet")
            self.assertEqual(len(sheets), 4)

            # Styles & sheet1 merges/freeze/autoFilter preserved
            self.assertIn("fills count=\"1\"", zf.read("xl/styles.xml").decode("utf-8"))
            s1 = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
            self.assertIn('mergeCell ref="A1:H1"', s1)
            self.assertIn('autoFilter ref="A2:H38"', s1)
            self.assertIn('state="frozen"', s1)
            self.assertIn("10.88.5.x", s1)

            # Rich-text split [DESC_ + 22] restored cleanly
            ss_text = zf.read("xl/sharedStrings.xml").decode("utf-8")
            self.assertIn("To_WLC_Primary", ss_text)
            self.assertIn("Core-SW01 — 端口汇总表", ss_text)
            self.assertIn("10.88.68.0/23 (10.88.68.1 ~ 10.88.69.254)", ss_text)
            self.assertIn("10.88.5.69 / 6.69", ss_text)
            self.assertIn("aabb.ccdd.eeff~0004", ss_text)

            # Formula <f> must NOT be modified
            s3 = zf.read("xl/worksheets/sheet3.xml").decode("utf-8")
            self.assertIn('<f>"10.200.5."&amp;69</f>', s3)

        warn_locs = {(w.location, w.value) for w in res.residual_warnings}
        self.assertIn(("设备概览与核查清单!D9", "6.69"), warn_locs)
        self.assertIn(("设备概览与核查清单!E9", "~0004"), warn_locs)
        self.assertTrue(
            any(w.location == "外部IP与引用网段!A5" and "公式" in w.reason for w in res.residual_warnings)
        )

    def test_mask_xlsx_bidirectional_roundtrip(self) -> None:
        # Mask a real-valued workbook and restore it back
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(
                "xl/workbook.xml",
                '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<sheets><sheet name="资产表" sheetId="1" r:id="rId1"/></sheets></workbook>',
            )
            zf.writestr(
                "xl/_rels/workbook.xml.rels",
                '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
                "</Relationships>",
            )
            zf.writestr(
                "xl/worksheets/sheet1.xml",
                '<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                '<sheetData><row r="1">'
                '<c r="A1" t="inlineStr"><is><t>10.88.68.4 255.255.254.0</t></is></c>'
                '<c r="B1" t="inlineStr"><is><t>10.88.71.4 255.255.255.0</t></is></c>'
                "</row></sheetData></worksheet>",
            )
        proj = ProjectConfig(id="m_xlsx", name="Mask XLSX", vendors=["cisco"])
        mapper = ProjectMapper()
        m_res = mask_xlsx_bytes(buf.getvalue(), proj, mapper)
        self.assertEqual(m_res.summary["total_replacements"], 2)

        r_res = restore_xlsx_bytes(m_res.output_bytes, mapper)
        with zipfile.ZipFile(io.BytesIO(r_res.output_bytes), "r") as zf:
            s1 = zf.read("xl/worksheets/sheet1.xml").decode("utf-8")
            self.assertIn("10.88.68.4 255.255.254.0", s1)
            self.assertIn("10.88.71.4 255.255.255.0", s1)

    def test_security_rejects_ole2_bad_zip_traversal_and_zip_bomb(self) -> None:
        mapper = ProjectMapper()
        with self.assertRaises(ValueError):
            restore_xlsx_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64, mapper)
        with self.assertRaises(ValueError):
            restore_xlsx_bytes(b"not-a-zip", mapper)

        # Path traversal
        tbuf = io.BytesIO()
        with zipfile.ZipFile(tbuf, "w") as zf:
            zf.writestr("../evil.txt", "x")
        with self.assertRaises(ValueError):
            restore_xlsx_bytes(tbuf.getvalue(), mapper)

        # Zip bomb > 50 MB uncompressed
        bbuf = io.BytesIO()
        with zipfile.ZipFile(bbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("xl/workbook.xml", "<workbook/>")
            zf.writestr("xl/big.bin", b"A" * (MAX_XLSX_UNCOMPRESSED_BYTES + 1024))
        with self.assertRaises(ValueError):
            restore_xlsx_bytes(bbuf.getvalue(), mapper)

    def test_http_api_and_cli_xlsx_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            storage = LocalStorage(base_dir=tmp_path / "local_data")
            proj = storage.create_project("Xlsx E2E", vendors=["cisco"], project_id="e2e")

            # Seed project mapping via text mask
            mapper = ProjectMapper(storage.load_mapping_data(proj.id))
            mask_text(
                "hostname Core-SW01\ninterface Po10\n description To_WLC_Primary\n"
                "interface Vlan100\n ip address 10.88.68.4 255.255.254.0\n"
                " ip helper-address 10.88.5.69\n mac-address aabb.ccdd.eeff\n",
                ProjectConfig(id=proj.id, name=proj.name, vendors=["cisco"], mask_description=True),
                mapper,
            )
            mapper.subnet_buckets["10.88.68"] = [10, 200, 2]
            mapper.subnet_buckets["10.88.69"] = [10, 200, 3]
            mapper.subnet_buckets["10.88.5"] = [10, 200, 5]
            mapper.allocated_prefixes.update({(10, 200, 2), (10, 200, 3), (10, 200, 5), (10, 200, 6)})
            storage.save_mapping_data(proj.id, mapper.to_dict())

            # Update counter so [DESC_22] exists if needed; _build_test_xlsx uses [DESC_22]
            # Verify HTTP server /api/restore/xlsx and /api/mask/xlsx + security
            server = create_server(port=0, storage=storage)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                raw_xlsx = _build_test_xlsx()
                b64_in = base64.b64encode(raw_xlsx).decode("ascii")

                def _post(path: str, payload: dict, origin: str | None = None) -> tuple[int, dict]:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    headers = {
                        "Host": f"127.0.0.1:{port}",
                        "Content-Type": "application/json",
                    }
                    if origin:
                        headers["Origin"] = origin
                    conn.request("POST", path, body=json.dumps(payload).encode("utf-8"), headers=headers)
                    resp = conn.getresponse()
                    data = json.loads(resp.read().decode("utf-8"))
                    conn.close()
                    return resp.status, data

                code, rdata = _post(
                    "/api/restore/xlsx",
                    {"project_id": proj.id, "filename": "report.xlsx", "content_base64": b64_in},
                )
                self.assertEqual(code, 200)
                self.assertEqual(rdata["filename"], "report_restored.xlsx")
                self.assertGreaterEqual(rdata["bucket_restored_count"], 4)
                self.assertGreaterEqual(len(rdata["residual_warnings"]), 2)

                # Mask endpoint + foreign origin rejection
                code_m, mdata = _post(
                    "/api/mask/xlsx",
                    {
                        "project_id": proj.id,
                        "filename": "asset.xlsx",
                        "content_base64": base64.b64encode(
                            base64.b64decode(rdata["content_base64"])
                        ).decode("ascii"),
                    },
                )
                self.assertEqual(code_m, 200)
                self.assertEqual(mdata["filename"], "asset_masked.xlsx")

                code_403, _ = _post(
                    "/api/restore/xlsx",
                    {"project_id": proj.id, "filename": "report.xlsx", "content_base64": b64_in},
                    origin="https://evil.example.com",
                )
                self.assertEqual(code_403, 403)
            finally:
                server.shutdown()
                server.server_close()

            # CLI batch test (glob + non-overwrite + error exit code)
            in_dir = tmp_path / "batch"
            out_dir = tmp_path / "out"
            in_dir.mkdir()
            f1 = in_dir / "sw01.xlsx"
            f2 = in_dir / "sw02.xlsx"
            f1.write_bytes(_build_test_xlsx())
            f2.write_bytes(_build_test_xlsx())

            rc = run_cli(
                ["restore-xlsx", str(in_dir / "*.xlsx"), "--project", proj.id, "--output-dir", str(out_dir)],
                storage=storage,
            )
            self.assertEqual(rc, 0)
            self.assertTrue((out_dir / "sw01_restored.xlsx").is_file())
            self.assertTrue((out_dir / "sw02_restored.xlsx").is_file())

            rc_mask = run_cli(
                ["mask-xlsx", str(out_dir / "sw01_restored.xlsx"), "--project", proj.id, "--output-dir", str(out_dir)],
                storage=storage,
            )
            self.assertEqual(rc_mask, 0)
            self.assertTrue((out_dir / "sw01_restored_masked.xlsx").is_file())

            bad_file = in_dir / "broken.xlsx"
            bad_file.write_bytes(b"invalid")
            rc_err = run_cli(
                ["restore-xlsx", str(bad_file), str(f1), "--project", proj.id, "--output-dir", str(out_dir)],
                storage=storage,
            )
            self.assertEqual(rc_err, 1)


if __name__ == "__main__":
    unittest.main()
