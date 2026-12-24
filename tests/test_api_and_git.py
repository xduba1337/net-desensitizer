"""End-to-end REST API, security header, audit scanner, and Git isolation tests."""

import http.client
import json
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from core.audit import scan_suspects
from core.storage import LocalStorage
from server.app import create_server

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestApiAndGitIsolation(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.storage = LocalStorage(base_dir=Path(self.tmpdir.name) / "local_data")
        self.server = create_server(port=0, storage=self.storage)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmpdir.cleanup()

    def _req(
        self,
        method: str,
        path: str,
        body: dict | None = None,
        headers: dict | None = None,
    ) -> tuple[int, dict | str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        req_headers = {"Host": f"127.0.0.1:{self.port}"}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        if headers:
            req_headers.update(headers)
        conn.request(method, path, body=payload, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8")
        conn.close()
        ctype = resp.getheader("Content-Type", "")
        if "application/json" in ctype:
            return resp.status, json.loads(raw)
        return resp.status, raw

    def test_full_api_lifecycle_and_security(self) -> None:
        # Static index
        code, html = self._req("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("Net-Desensitizer", html)
        self.assertIn("viewEditBtn", html)
        self.assertIn("viewCompareBtn", html)
        self.assertIn("compareTableBody", html)

        # List default project
        code, data = self._req("GET", "/api/projects")
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(data["projects"]), 1)

        # Create project
        code, data = self._req(
            "POST",
            "/api/projects",
            {"name": "Demo Hospital", "vendors": ["huawei", "h3c"], "ip_mode": "subnet_preserve"},
        )
        self.assertEqual(code, 201)
        pid = data["project"]["id"]

        # Add dictionary entry
        code, data = self._req(
            "POST",
            f"/api/projects/{pid}/dictionary/add",
            {"value": "示例医院", "category": "ORG"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(len(data["project"]["dictionary"]), 1)

        # Mask
        sample = "sysname Demo-SW\ninterface GE0/0/1\n ip address 10.10.20.1 255.255.255.0\n# 示例医院核心机房\n"
        code, masked = self._req("POST", "/api/mask", {"project_id": pid, "text": sample})
        self.assertEqual(code, 200)
        self.assertNotIn("Demo-SW", masked["masked_text"])
        self.assertNotIn("示例医院", masked["masked_text"])
        self.assertIn("[ORG_01]", masked["masked_text"])

        # Mapping table
        code, mdata = self._req("GET", f"/api/projects/{pid}/mapping")
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(mdata["entries"]), 3)

        # Restore
        code, restored = self._req(
            "POST", "/api/restore", {"project_id": pid, "text": masked["masked_text"]}
        )
        self.assertEqual(code, 200)
        self.assertEqual(restored["restored_text"], sample)

        # Delete mapping
        code, ddata = self._req("DELETE", f"/api/projects/{pid}/mapping")
        self.assertEqual(code, 200)
        self.assertTrue(ddata["ok"])

        # Audit log persistence: mask with suspect -> ignore -> unignore -> manual_save -> clear logs
        suspect_sample = "api token AbCdEfGhIjKlMnOpQrSt123456\n"
        code, _ = self._req("POST", "/api/mask", {"project_id": pid, "text": suspect_sample})
        self.assertEqual(code, 200)
        code, audit_data = self._req("GET", f"/api/projects/{pid}/audit")
        self.assertEqual(code, 200)
        self.assertGreaterEqual(len(audit_data["logs"]), 2)

        code, audit_data = self._req(
            "POST",
            f"/api/projects/{pid}/audit/ignore",
            {"kind": "high_entropy", "value": "AbCdEfGhIjKlMnOpQrSt123456", "line_no": 1},
        )
        self.assertEqual(code, 200)
        self.assertEqual(len(audit_data["ignored"]), 1)

        code, audit_data = self._req(
            "POST",
            f"/api/projects/{pid}/audit/log",
            {"suspects": [], "summary": {"suspect_count": 0}, "note": "manual"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(audit_data["logs"][0]["event"], "manual_save")

        code, audit_data = self._req(
            "POST",
            f"/api/projects/{pid}/audit/unignore",
            {"kind": "high_entropy", "value": "AbCdEfGhIjKlMnOpQrSt123456"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(len(audit_data["ignored"]), 0)

        code, audit_data = self._req("DELETE", f"/api/projects/{pid}/audit")
        self.assertEqual(code, 200)
        self.assertEqual(len(audit_data["logs"]), 0)

        # Security: reject foreign Origin and Host
        code, _ = self._req("GET", "/api/projects", headers={"Origin": "https://evil.example.com"})
        self.assertEqual(code, 403)
        code, _ = self._req("GET", "/api/projects", headers={"Host": "evil.example.com"})
        self.assertEqual(code, 403)

    def test_audit_scanner_detects_suspects(self) -> None:
        text = (
            "description 某政务中心核心互联\n"
            "api token AbCdEfGhIjKlMnOpQrSt123456\n"
            "vlan 10\n"
            " name Office_LAN\n"
        )
        suspects = scan_suspects(text)
        kinds = {s.kind for s in suspects}
        self.assertIn("org_suffix", kinds)
        self.assertIn("residual_secret", kinds)
        self.assertIn("high_entropy", kinds)
        self.assertIn("description_hint", kinds)
        self.assertIn("vlan_name_hint", kinds)

    def test_gitignore_isolates_local_data(self) -> None:
        gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as git_dir:
            gpath = Path(git_dir)
            (gpath / ".gitignore").write_text(gitignore, encoding="utf-8")
            (gpath / "local_data" / "projects").mkdir(parents=True)
            (gpath / "local_data" / "mappings").mkdir(parents=True)
            (gpath / "local_data" / "audit").mkdir(parents=True)
            (gpath / "local_data" / "projects" / "real_client.json").write_text("{}", encoding="utf-8")
            (gpath / "local_data" / "mappings" / "real_client.mapping.json").write_text("{}", encoding="utf-8")
            (gpath / "local_data" / "audit" / "real_client.audit.json").write_text("{}", encoding="utf-8")
            subprocess.run(["git", "init"], cwd=gpath, check=True, capture_output=True)
            res = subprocess.run(
                ["git", "-c", f"safe.directory={gpath.as_posix()}", "status", "--porcelain"],
                cwd=gpath,
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            self.assertEqual(res.returncode, 0, f"git status failed: {res.stderr}")
            self.assertNotIn("real_client", res.stdout)
            self.assertNotIn("local_data/projects", res.stdout)
            self.assertNotIn("local_data/mappings", res.stdout)


if __name__ == "__main__":
    unittest.main()
