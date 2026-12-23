"""Net-Desensitizer local launcher."""

from __future__ import annotations

import argparse
import sys
import threading
import webbrowser

from server.app import create_server, find_free_port


def main() -> int:
    parser = argparse.ArgumentParser(description="Net-Desensitizer local web tool")
    parser.add_argument("--port", type=int, default=18765, help="Preferred port (default: 18765)")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open browser")
    args = parser.parse_args()

    if sys.version_info < (3, 10):
        print("Python 3.10+ is required.", file=sys.stderr)
        return 1

    port = find_free_port(args.port)
    server = create_server(port=port)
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


if __name__ == "__main__":
    raise SystemExit(main())
