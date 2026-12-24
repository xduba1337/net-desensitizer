"""ThreadingHTTPServer REST API and offline static asset handler."""

from __future__ import annotations

import base64
import binascii
import json
import mimetypes
import re
import socket
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from adapters.clipboard import read_clipboard, write_clipboard
from adapters.xlsx_adapter import mask_xlsx_bytes, restore_xlsx_bytes
from core.engine import mask_text, restore_text
from core.mapper import ProjectMapper
from core.models import ProjectConfig
from core.storage import LocalStorage, validate_project_id

REPO_ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = REPO_ROOT / "web"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
_SAMPLE_FILES = {
    "huawei": "huawei_vrp_sample.txt",
    "h3c": "h3c_comware_sample.txt",
    "cisco": "cisco_ios_sample.txt",
}

_PROJECT_ROUTE_RE = re.compile(r"^/api/projects/([A-Za-z0-9_-]{1,64})$")
_PROJECT_DICT_ADD_RE = re.compile(r"^/api/projects/([A-Za-z0-9_-]{1,64})/dictionary/add$")
_PROJECT_MAPPING_RE = re.compile(r"^/api/projects/([A-Za-z0-9_-]{1,64})/mapping$")
_PROJECT_AUDIT_RE = re.compile(r"^/api/projects/([A-Za-z0-9_-]{1,64})/audit$")
_PROJECT_AUDIT_IGNORE_RE = re.compile(r"^/api/projects/([A-Za-z0-9_-]{1,64})/audit/ignore$")
_PROJECT_AUDIT_UNIGNORE_RE = re.compile(r"^/api/projects/([A-Za-z0-9_-]{1,64})/audit/unignore$")
_PROJECT_AUDIT_LOG_RE = re.compile(r"^/api/projects/([A-Za-z0-9_-]{1,64})/audit/log$")
_SAMPLE_ROUTE_RE = re.compile(r"^/api/samples/(huawei|h3c|cisco)$")


def _extract_hostname(host_header: str) -> str:
    raw = host_header.strip().lower()
    if raw.startswith("["):
        end = raw.find("]")
        return raw[: end + 1] if end != -1 else raw
    if ":" in raw:
        return raw.rsplit(":", 1)[0]
    return raw


def _is_loopback_host(host_header: str | None) -> bool:
    if not host_header:
        return False
    return _extract_hostname(host_header) in _LOOPBACK_HOSTS


def _is_loopback_origin(origin_header: str | None) -> bool:
    if not origin_header:
        return True
    parsed = urllib.parse.urlparse(origin_header)
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def _safe_xlsx_output_name(filename: str, suffix: str) -> str:
    base = Path(str(filename or "workbook.xlsx")).name
    if base.lower().endswith(".xlsx"):
        stem = base[:-5]
    else:
        stem = base
    stem = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", stem).strip() or "workbook"
    return f"{stem}{suffix}.xlsx"


def find_free_port(preferred_port: int = 18765, max_tries: int = 50) -> int:
    for port in range(preferred_port, preferred_port + max_tries):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError(f"No free port found starting at {preferred_port}")


class DesensitizerHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        storage: LocalStorage | None = None,
    ) -> None:
        super().__init__(server_address, handler_cls)
        self.storage = storage or LocalStorage()
        self.storage.ensure_default_project()


class DesensitizerRequestHandler(BaseHTTPRequestHandler):
    server: DesensitizerHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _check_security(self) -> bool:
        if not _is_loopback_host(self.headers.get("Host")):
            self._send_json({"error": "Forbidden Host header"}, HTTPStatus.FORBIDDEN)
            return False
        if not _is_loopback_origin(self.headers.get("Origin")):
            self._send_json({"error": "Forbidden Origin header"}, HTTPStatus.FORBIDDEN)
            return False
        return True

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_static(self, file_path: Path) -> None:
        if not file_path.is_file():
            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
            return
        content_type, _ = mimetypes.guess_type(str(file_path))
        if not content_type:
            content_type = "application/octet-stream"
        if content_type.startswith(("text/", "application/javascript")):
            content_type = f"{content_type}; charset=utf-8"
        body = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length") from exc
        if length <= 0:
            return {}
        if length > 20 * 1024 * 1024:
            raise ValueError("Request body too large")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def do_GET(self) -> None:  # noqa: N802
        if not self._check_security():
            return
        path = urllib.parse.urlparse(self.path).path

        try:
            if path in ("/", "/index.html"):
                self._send_static(WEB_DIR / "index.html")
                return
            if path in ("/styles.css", "/app.js"):
                self._send_static(WEB_DIR / path.lstrip("/"))
                return
            if path == "/api/projects":
                projects = self.server.storage.list_projects()
                self._send_json({"projects": projects})
                return
            m = _PROJECT_ROUTE_RE.match(path)
            if m:
                project = self.server.storage.get_project(m.group(1))
                self._send_json({"project": project.to_dict()})
                return
            m = _PROJECT_MAPPING_RE.match(path)
            if m:
                pid = validate_project_id(m.group(1))
                self.server.storage.get_project(pid)
                mapper = ProjectMapper(self.server.storage.load_mapping_data(pid))
                self._send_json({"entries": mapper.list_entries()})
                return
            m = _PROJECT_AUDIT_RE.match(path)
            if m:
                pid = validate_project_id(m.group(1))
                self.server.storage.get_project(pid)
                audit_data = self.server.storage.load_audit_data(pid)
                self._send_json(audit_data)
                return
            if path == "/api/clipboard":
                text = read_clipboard()
                self._send_json({"text": text})
                return
            m = _SAMPLE_ROUTE_RE.match(path)
            if m:
                sample_path = FIXTURES_DIR / _SAMPLE_FILES[m.group(1)]
                if not sample_path.is_file():
                    self._send_json({"error": "Sample not found"}, HTTPStatus.NOT_FOUND)
                    return
                self._send_json({"vendor": m.group(1), "text": sample_path.read_text(encoding="utf-8")})
                return

            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
        except FileNotFoundError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.NOT_FOUND)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_POST(self) -> None:  # noqa: N802
        if not self._check_security():
            return
        path = urllib.parse.urlparse(self.path).path

        try:
            body = self._read_json_body()

            if path == "/api/projects":
                name = str(body.get("name", "")).strip()
                if not name:
                    raise ValueError("Project name is required")
                vendors = body.get("vendors")
                if vendors is not None and not isinstance(vendors, list):
                    raise ValueError("vendors must be a list")
                ip_mode = str(body.get("ip_mode", "subnet_preserve"))
                project = self.server.storage.create_project(
                    name=name,
                    vendors=vendors,
                    ip_mode=ip_mode,
                    project_id=body.get("id"),
                )
                self._send_json({"project": project.to_dict()}, HTTPStatus.CREATED)
                return

            m = _PROJECT_DICT_ADD_RE.match(path)
            if m:
                pid = validate_project_id(m.group(1))
                value = str(body.get("value", "")).strip()
                category = str(body.get("category", "ORG")).strip().upper() or "ORG"
                project = self.server.storage.add_dictionary_entry(pid, value, category)
                self.server.storage.append_audit_log(
                    pid,
                    event="dict_add",
                    detail={"value": value, "category": category},
                )
                self._send_json({"project": project.to_dict()})
                return

            m = _PROJECT_AUDIT_IGNORE_RE.match(path)
            if m:
                pid = validate_project_id(m.group(1))
                self.server.storage.get_project(pid)
                audit_data = self.server.storage.ignore_audit_suspect(
                    pid,
                    kind=str(body.get("kind", "")),
                    value=str(body.get("value", "")),
                    reason=str(body.get("reason", "")),
                    line_no=int(body.get("line_no") or 0),
                    line_preview=str(body.get("line_preview", "")),
                )
                self._send_json(audit_data)
                return

            m = _PROJECT_AUDIT_UNIGNORE_RE.match(path)
            if m:
                pid = validate_project_id(m.group(1))
                self.server.storage.get_project(pid)
                audit_data = self.server.storage.unignore_audit_suspect(
                    pid,
                    kind=str(body.get("kind", "")),
                    value=str(body.get("value", "")),
                )
                self._send_json(audit_data)
                return

            m = _PROJECT_AUDIT_LOG_RE.match(path)
            if m:
                pid = validate_project_id(m.group(1))
                self.server.storage.get_project(pid)
                suspects = body.get("suspects")
                if not isinstance(suspects, list):
                    suspects = []
                summary = body.get("summary")
                if not isinstance(summary, dict):
                    summary = {}
                note = str(body.get("note", "")).strip()
                audit_data = self.server.storage.append_audit_log(
                    pid,
                    event="manual_save",
                    suspects=suspects,
                    summary=summary,
                    detail={"note": note} if note else None,
                )
                self._send_json(audit_data)
                return

            if path == "/api/mask":
                pid = validate_project_id(str(body.get("project_id", "default")))
                text = str(body.get("text", ""))
                project = self.server.storage.get_project(pid)
                mapper = ProjectMapper(self.server.storage.load_mapping_data(pid))
                result = mask_text(
                    text=text,
                    project=project,
                    mapper=mapper,
                    vendors=body.get("vendors"),
                    ip_mode=body.get("ip_mode"),
                    mask_description=body.get("mask_description"),
                    one_way_secrets=body.get("one_way_secrets"),
                    omit_cert_chain=body.get("omit_cert_chain"),
                )
                self.server.storage.save_mapping_data(pid, mapper.to_dict())
                if result.suspects:
                    self.server.storage.append_audit_log(
                        pid,
                        event="mask",
                        suspects=[s.to_dict() for s in result.suspects],
                        summary=result.summary,
                    )
                self._send_json(result.to_dict())
                return

            if path == "/api/mask/xlsx":
                pid = validate_project_id(str(body.get("project_id", "default")))
                filename = str(body.get("filename", "workbook.xlsx"))
                b64 = str(body.get("content_base64", ""))
                try:
                    raw_bytes = base64.b64decode(b64, validate=True)
                except (binascii.Error, ValueError) as exc:
                    raise ValueError("Invalid content_base64") from exc
                project = self.server.storage.get_project(pid)
                mapper = ProjectMapper(self.server.storage.load_mapping_data(pid))
                result = mask_xlsx_bytes(
                    data=raw_bytes,
                    project=project,
                    mapper=mapper,
                    vendors=body.get("vendors"),
                    ip_mode=body.get("ip_mode"),
                    mask_description=body.get("mask_description"),
                    one_way_secrets=body.get("one_way_secrets"),
                    omit_cert_chain=body.get("omit_cert_chain"),
                )
                self.server.storage.save_mapping_data(pid, mapper.to_dict())
                out_name = _safe_xlsx_output_name(filename, "_masked")
                if result.suspects:
                    self.server.storage.append_audit_log(
                        pid,
                        event="mask_xlsx",
                        suspects=[s.to_dict() for s in result.suspects],
                        summary=result.summary,
                        detail={"filename": out_name},
                    )
                self._send_json(
                    {
                        "filename": out_name,
                        "content_base64": base64.b64encode(result.output_bytes).decode("ascii"),
                        "summary": result.summary,
                        "sheet_stats": result.sheet_stats,
                        "suspects": [s.to_dict() for s in result.suspects],
                    }
                )
                return

            if path == "/api/restore":
                pid = validate_project_id(str(body.get("project_id", "default")))
                text = str(body.get("text", ""))
                self.server.storage.get_project(pid)
                mapper = ProjectMapper(self.server.storage.load_mapping_data(pid))
                result = restore_text(text=text, mapper=mapper)
                self._send_json(result.to_dict())
                return

            if path == "/api/restore/xlsx":
                pid = validate_project_id(str(body.get("project_id", "default")))
                filename = str(body.get("filename", "workbook.xlsx"))
                b64 = str(body.get("content_base64", ""))
                try:
                    raw_bytes = base64.b64decode(b64, validate=True)
                except (binascii.Error, ValueError) as exc:
                    raise ValueError("Invalid content_base64") from exc
                self.server.storage.get_project(pid)
                mapper = ProjectMapper(self.server.storage.load_mapping_data(pid))
                result = restore_xlsx_bytes(data=raw_bytes, mapper=mapper)
                out_name = _safe_xlsx_output_name(filename, "_restored")
                if result.residual_warnings:
                    self.server.storage.append_audit_log(
                        pid,
                        event="restore_xlsx",
                        detail={
                            "filename": out_name,
                            "residual_count": len(result.residual_warnings),
                        },
                    )
                self._send_json(
                    {
                        "filename": out_name,
                        "content_base64": base64.b64encode(result.output_bytes).decode("ascii"),
                        "restored_count": result.restored_count,
                        "bucket_restored_count": result.bucket_restored_count,
                        "sheet_stats": result.sheet_stats,
                        "residual_warnings": [w.to_dict() for w in result.residual_warnings],
                    }
                )
                return

            if path == "/api/clipboard":
                text = str(body.get("text", ""))
                write_clipboard(text)
                self._send_json({"ok": True})
                return

            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
        except FileNotFoundError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.NOT_FOUND)
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_PUT(self) -> None:  # noqa: N802
        if not self._check_security():
            return
        path = urllib.parse.urlparse(self.path).path

        try:
            body = self._read_json_body()
            m = _PROJECT_ROUTE_RE.match(path)
            if m:
                pid = validate_project_id(m.group(1))
                self.server.storage.get_project(pid)
                raw_proj = body.get("project", body)
                if not isinstance(raw_proj, dict):
                    raise ValueError("project payload must be an object")
                raw_proj = dict(raw_proj)
                raw_proj["id"] = pid
                project = ProjectConfig.from_dict(raw_proj)
                saved = self.server.storage.save_project(project)
                self._send_json({"project": saved.to_dict()})
                return
            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
        except FileNotFoundError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.NOT_FOUND)
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_DELETE(self) -> None:  # noqa: N802
        if not self._check_security():
            return
        path = urllib.parse.urlparse(self.path).path

        try:
            m = _PROJECT_MAPPING_RE.match(path)
            if m:
                pid = validate_project_id(m.group(1))
                self.server.storage.get_project(pid)
                self.server.storage.clear_mapping(pid)
                self._send_json({"ok": True})
                return
            m = _PROJECT_AUDIT_RE.match(path)
            if m:
                pid = validate_project_id(m.group(1))
                self.server.storage.get_project(pid)
                audit_data = self.server.storage.clear_audit_logs(pid)
                self._send_json(audit_data)
                return
            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
        except FileNotFoundError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.NOT_FOUND)
        except ValueError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)


def create_server(
    port: int = 18765,
    storage: LocalStorage | None = None,
) -> DesensitizerHTTPServer:
    return DesensitizerHTTPServer(("127.0.0.1", port), DesensitizerRequestHandler, storage=storage)
