"""Local JSON persistence for projects and mapping tables."""

from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

from core.models import ProjectConfig

PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LOCAL_DATA_DIR = REPO_ROOT / "local_data"


def validate_project_id(project_id: str) -> str:
    pid = str(project_id or "").strip()
    if not PROJECT_ID_RE.match(pid):
        raise ValueError(f"Invalid project id: {project_id!r}")
    return pid


def _atomic_write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def _slugify_id(name: str, existing_ids: set[str]) -> str:
    ascii_part = re.sub(r"[^A-Za-z0-9_-]+", "_", name.strip()).strip("_").lower()
    base = ascii_part[:40] if ascii_part else "project"
    if not PROJECT_ID_RE.match(base):
        base = "project"
    candidate = base
    idx = 2
    while candidate in existing_ids:
        candidate = f"{base}_{idx}"
        idx += 1
    return candidate


class LocalStorage:
    """Manages local_data/projects/, mappings/, and audit/ with atomic writes."""

    def __init__(self, base_dir: Path | str | None = None) -> None:
        self.base_dir = Path(base_dir) if base_dir is not None else DEFAULT_LOCAL_DATA_DIR
        self.projects_dir = self.base_dir / "projects"
        self.mappings_dir = self.base_dir / "mappings"
        self.audit_dir = self.base_dir / "audit"

    def ensure_dirs(self) -> None:
        self.projects_dir.mkdir(parents=True, exist_ok=True)
        self.mappings_dir.mkdir(parents=True, exist_ok=True)
        self.audit_dir.mkdir(parents=True, exist_ok=True)

    def _project_path(self, project_id: str) -> Path:
        pid = validate_project_id(project_id)
        return self.projects_dir / f"{pid}.json"

    def _mapping_path(self, project_id: str) -> Path:
        pid = validate_project_id(project_id)
        return self.mappings_dir / f"{pid}.mapping.json"

    def _audit_path(self, project_id: str) -> Path:
        pid = validate_project_id(project_id)
        return self.audit_dir / f"{pid}.audit.json"

    def ensure_default_project(self) -> ProjectConfig:
        self.ensure_dirs()
        existing = sorted(self.projects_dir.glob("*.json"))
        if existing:
            return self.get_project(existing[0].stem)
        default_proj = ProjectConfig(
            id="default",
            name="默认项目",
            vendors=["huawei", "h3c"],
            ip_mode="subnet_preserve",
            mask_description=False,
            one_way_secrets=False,
            dictionary=[],
            extra_whitelist=[],
        )
        self.save_project(default_proj)
        return default_proj

    def list_projects(self) -> list[dict[str, Any]]:
        self.ensure_default_project()
        items: list[dict[str, Any]] = []
        for path in sorted(self.projects_dir.glob("*.json")):
            pid = path.stem
            if not PROJECT_ID_RE.match(pid):
                continue
            try:
                proj = self.get_project(pid)
                mapping_data = self.load_mapping_data(pid)
                mapping_count = len(mapping_data.get("entries", []))
                items.append(
                    {
                        "id": proj.id,
                        "name": proj.name,
                        "vendors": proj.vendors,
                        "ip_mode": proj.ip_mode,
                        "mask_description": proj.mask_description,
                        "one_way_secrets": proj.one_way_secrets,
                        "dictionary_count": len(proj.dictionary),
                        "mapping_count": mapping_count,
                    }
                )
            except (OSError, ValueError, json.JSONDecodeError):
                continue
        return items

    def get_project(self, project_id: str) -> ProjectConfig:
        path = self._project_path(project_id)
        if not path.is_file():
            raise FileNotFoundError(f"Project not found: {project_id}")
        with path.open("r", encoding="utf-8") as fh:
            raw = json.load(fh)
        raw["id"] = validate_project_id(project_id)
        return ProjectConfig.from_dict(raw)

    def save_project(self, project: ProjectConfig) -> ProjectConfig:
        pid = validate_project_id(project.id)
        project.id = pid
        path = self._project_path(pid)
        _atomic_write_json(path, project.to_dict())
        return project

    def create_project(
        self,
        name: str,
        vendors: list[str] | None = None,
        ip_mode: str = "subnet_preserve",
        project_id: str | None = None,
    ) -> ProjectConfig:
        self.ensure_dirs()
        existing_ids = {p.stem for p in self.projects_dir.glob("*.json")}
        if project_id:
            pid = validate_project_id(project_id)
            if pid in existing_ids:
                raise ValueError(f"Project already exists: {pid}")
        else:
            pid = _slugify_id(name, existing_ids)
        clean_vendors = [str(v).strip().lower() for v in (vendors or ["huawei", "h3c"]) if str(v).strip()]
        if ip_mode not in ("subnet_preserve", "placeholder"):
            ip_mode = "subnet_preserve"
        project = ProjectConfig(
            id=pid,
            name=name.strip() or pid,
            vendors=clean_vendors,
            ip_mode=ip_mode,
        )
        return self.save_project(project)

    def add_dictionary_entry(
        self, project_id: str, value: str, category: str = "ORG"
    ) -> ProjectConfig:
        project = self.get_project(project_id)
        val = str(value).strip()
        cat = str(category).strip().upper() or "ORG"
        if not val:
            raise ValueError("Dictionary value cannot be empty")
        for item in project.dictionary:
            if item["value"] == val:
                item["category"] = cat
                return self.save_project(project)
        project.dictionary.append({"value": val, "category": cat})
        return self.save_project(project)

    def load_mapping_data(self, project_id: str) -> dict[str, Any]:
        path = self._mapping_path(project_id)
        if not path.is_file():
            return {
                "project_id": validate_project_id(project_id),
                "counters": {},
                "subnet_buckets": {},
                "ipv6_buckets": {},
                "mac_seqs": {},
                "original_prefixes": [],
                "entries": [],
            }
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        data.setdefault("project_id", validate_project_id(project_id))
        data.setdefault("counters", {})
        data.setdefault("subnet_buckets", {})
        data.setdefault("ipv6_buckets", {})
        data.setdefault("mac_seqs", {})
        data.setdefault("original_prefixes", [])
        data.setdefault("entries", [])
        return data

    def save_mapping_data(self, project_id: str, data: dict[str, Any]) -> None:
        path = self._mapping_path(project_id)
        payload = dict(data)
        payload["project_id"] = validate_project_id(project_id)
        _atomic_write_json(path, payload)

    def clear_mapping(self, project_id: str) -> None:
        path = self._mapping_path(project_id)
        if path.is_file():
            path.unlink()

    @staticmethod
    def _now_iso() -> str:
        return datetime.now().astimezone().isoformat(timespec="seconds")

    def load_audit_data(self, project_id: str) -> dict[str, Any]:
        pid = validate_project_id(project_id)
        path = self._audit_path(pid)
        if not path.is_file():
            return {"project_id": pid, "ignored": [], "logs": []}
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        data.setdefault("project_id", pid)
        data.setdefault("ignored", [])
        data.setdefault("logs", [])
        return data

    def save_audit_data(self, project_id: str, data: dict[str, Any]) -> dict[str, Any]:
        pid = validate_project_id(project_id)
        payload = {
            "project_id": pid,
            "ignored": list(data.get("ignored", [])),
            "logs": list(data.get("logs", [])),
        }
        _atomic_write_json(self._audit_path(pid), payload)
        return payload

    def append_audit_log(
        self,
        project_id: str,
        event: str,
        suspects: list[dict[str, Any]] | None = None,
        summary: dict[str, Any] | None = None,
        detail: dict[str, Any] | None = None,
        max_logs: int = 100,
    ) -> dict[str, Any]:
        data = self.load_audit_data(project_id)
        entry: dict[str, Any] = {
            "id": f"log_{len(data['logs']) + 1}_{int(datetime.now().timestamp() * 1000)}",
            "timestamp": self._now_iso(),
            "event": str(event),
            "suspects": list(suspects or []),
            "summary": dict(summary or {}),
        }
        if detail:
            entry["detail"] = dict(detail)
        logs = [entry] + list(data.get("logs", []))
        data["logs"] = logs[:max_logs]
        return self.save_audit_data(project_id, data)

    def ignore_audit_suspect(
        self,
        project_id: str,
        kind: str,
        value: str,
        reason: str = "",
        line_no: int = 0,
        line_preview: str = "",
    ) -> dict[str, Any]:
        clean_kind = str(kind).strip()
        clean_val = str(value).strip()
        if not clean_kind or not clean_val:
            raise ValueError("kind and value are required")
        data = self.load_audit_data(project_id)
        ignored = list(data.get("ignored", []))
        if not any(
            item.get("kind") == clean_kind and item.get("value") == clean_val
            for item in ignored
        ):
            ignored.insert(
                0,
                {
                    "kind": clean_kind,
                    "value": clean_val,
                    "reason": str(reason).strip(),
                    "line_no": int(line_no or 0),
                    "line_preview": str(line_preview).strip()[:160],
                    "ignored_at": self._now_iso(),
                },
            )
        data["ignored"] = ignored
        self.save_audit_data(project_id, data)
        return self.append_audit_log(
            project_id,
            event="ignore",
            detail={
                "kind": clean_kind,
                "value": clean_val,
                "reason": str(reason).strip(),
                "line_no": int(line_no or 0),
            },
        )

    def unignore_audit_suspect(
        self, project_id: str, kind: str, value: str
    ) -> dict[str, Any]:
        clean_kind = str(kind).strip()
        clean_val = str(value).strip()
        data = self.load_audit_data(project_id)
        data["ignored"] = [
            item
            for item in data.get("ignored", [])
            if not (item.get("kind") == clean_kind and item.get("value") == clean_val)
        ]
        self.save_audit_data(project_id, data)
        return self.append_audit_log(
            project_id,
            event="unignore",
            detail={"kind": clean_kind, "value": clean_val},
        )

    def clear_audit_logs(self, project_id: str) -> dict[str, Any]:
        data = self.load_audit_data(project_id)
        data["logs"] = []
        return self.save_audit_data(project_id, data)
