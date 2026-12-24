"""Net-Desensitizer local launcher and CLI batch processor."""

from __future__ import annotations

import argparse
import glob
import sys
import threading
import webbrowser
from pathlib import Path

from adapters.xlsx_adapter import mask_xlsx_bytes, restore_xlsx_bytes
from core.mapper import ProjectMapper
from core.storage import LocalStorage
from server.app import create_server, find_free_port


def _expand_input_files(patterns: list[str]) -> list[Path]:
    paths: list[Path] = []
    seen: set[Path] = set()
    for pat in patterns:
        matched = sorted(glob.glob(pat))
        candidates = [Path(m) for m in matched] if matched else [Path(pat)]
        for p in candidates:
            resolved = p.resolve()
            if resolved not in seen:
                seen.add(resolved)
                paths.append(p)
    return paths


def _build_output_path(src: Path, suffix: str, output_dir: str | None) -> Path:
    stem = src.stem or "workbook"
    target_dir = Path(output_dir) if output_dir else src.parent
    target_dir.mkdir(parents=True, exist_ok=True)
    return target_dir / f"{stem}{suffix}.xlsx"


def _run_xlsx_cli(
    args: argparse.Namespace, storage: LocalStorage | None = None
) -> int:
    store = storage or LocalStorage()
    project = store.get_project(args.project)
    mapper = ProjectMapper(store.load_mapping_data(project.id))
    files = _expand_input_files(args.files)
    if not files:
        print("No input files specified.", file=sys.stderr)
        return 1

    had_error = False
    is_mask = args.command == "mask-xlsx"
    vendors = (
        [v.strip().lower() for v in args.vendors.split(",") if v.strip()]
        if getattr(args, "vendors", None)
        else None
    )

    for src in files:
        try:
            if not src.is_file():
                raise FileNotFoundError(f"File not found: {src}")
            raw = src.read_bytes()
            if is_mask:
                res = mask_xlsx_bytes(
                    data=raw,
                    project=project,
                    mapper=mapper,
                    vendors=vendors,
                    ip_mode=args.ip_mode,
                    mask_description=True if args.mask_description else None,
                    one_way_secrets=True if args.one_way_secrets else None,
                    omit_cert_chain=True if args.omit_cert_chain else None,
                )
                out_path = _build_output_path(src, "_masked", args.output_dir)
                out_path.write_bytes(res.output_bytes)
                store.save_mapping_data(project.id, mapper.to_dict())
                print(
                    f"[MASK] {src.name} -> {out_path} "
                    f"(replacements={res.summary.get('total_replacements', 0)}, "
                    f"suspects={res.summary.get('suspect_count', 0)})"
                )
                for st in res.sheet_stats:
                    print(f"  - {st['sheet']}: cells={st['cells_modified']}, replacements={st['replacements']}")
                for s in res.suspects:
                    print(f"  [WARN] {s.value}: {s.reason} | {s.line_preview}")
            else:
                res = restore_xlsx_bytes(data=raw, mapper=mapper)
                out_path = _build_output_path(src, "_restored", args.output_dir)
                out_path.write_bytes(res.output_bytes)
                print(
                    f"[RESTORE] {src.name} -> {out_path} "
                    f"(restored={res.restored_count}, bucket={res.bucket_restored_count}, "
                    f"residuals={len(res.residual_warnings)})"
                )
                for st in res.sheet_stats:
                    print(
                        f"  - {st['sheet']}: cells={st['cells_modified']}, "
                        f"restored={st['restored']}, bucket={st['bucket_restored']}"
                    )
                for w in res.residual_warnings:
                    print(f"  [RESIDUAL] {w.location} · {w.value} — {w.reason}")
        except Exception as exc:
            had_error = True
            print(f"[ERROR] {src}: {exc}", file=sys.stderr)

    return 1 if had_error else 0


def run_cli(argv: list[str] | None = None, storage: LocalStorage | None = None) -> int:
    if sys.version_info < (3, 10):
        print("Python 3.10+ is required.", file=sys.stderr)
        return 1

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] in ("mask-xlsx", "restore-xlsx"):
        parser = argparse.ArgumentParser(description="Net-Desensitizer CLI")
        sub = parser.add_subparsers(dest="command", required=True)

        p_mask = sub.add_parser("mask-xlsx", help="Mask one or more .xlsx files")
        p_mask.add_argument("files", nargs="+", help="Input .xlsx files or glob patterns")
        p_mask.add_argument("--project", default="default", help="Project ID (default: default)")
        p_mask.add_argument("--output-dir", default=None, help="Output directory")
        p_mask.add_argument("--vendors", default=None, help="Comma-separated vendors (huawei,h3c,cisco)")
        p_mask.add_argument("--ip-mode", choices=["subnet_preserve", "placeholder"], default=None)
        p_mask.add_argument("--mask-description", action="store_true")
        p_mask.add_argument("--one-way-secrets", action="store_true")
        p_mask.add_argument("--omit-cert-chain", action="store_true")

        p_rest = sub.add_parser("restore-xlsx", help="Restore one or more .xlsx files")
        p_rest.add_argument("files", nargs="+", help="Input .xlsx files or glob patterns")
        p_rest.add_argument("--project", default="default", help="Project ID (default: default)")
        p_rest.add_argument("--output-dir", default=None, help="Output directory")

        args = parser.parse_args(raw_argv)
        return _run_xlsx_cli(args, storage=storage)

    parser = argparse.ArgumentParser(description="Net-Desensitizer local web tool")
    parser.add_argument("--port", type=int, default=18765, help="Preferred port (default: 18765)")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")
    args = parser.parse_args(raw_argv)

    port = find_free_port(args.port)
    server = create_server(port=port, storage=storage)
    url = f"http://127.0.0.1:{port}"
    print(f"Net-Desensitizer listening on {url} (127.0.0.1 only, Ctrl+C to stop)")

    if not args.no_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping Net-Desensitizer...")
    finally:
        server.server_close()
    return 0


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
