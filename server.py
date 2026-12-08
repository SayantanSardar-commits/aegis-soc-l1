#!/usr/bin/env python3
"""AegisSOC-L1 HTTP Server & REST API (zero external dependencies)."""

from __future__ import annotations

import argparse
import json
import mimetypes
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from soc.app import AegisSOCApp

BASE_DIR = Path(__file__).resolve().parent
UI_DIR = BASE_DIR / "ui"


MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MB
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}


class BadRequest(Exception):
    """Raised for client errors that should become HTTP 400."""


class SOCHandler(BaseHTTPRequestHandler):
    app: AegisSOCApp
    enforce_loopback_host: bool = True  # blocks DNS-rebinding when bound to localhost

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, text: str, content_type: str = "text/plain; charset=utf-8", status: int = HTTPStatus.OK, filename: str | None = None) -> None:
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise BadRequest("Invalid Content-Length")
        if length <= 0:
            return {}
        if length > MAX_BODY_BYTES:
            raise BadRequest("Request body too large")
        try:
            obj = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BadRequest(f"Invalid JSON: {exc}")
        if not isinstance(obj, dict):
            raise BadRequest("Request body must be a JSON object")
        return obj

    def _check_request_origin(self, is_write: bool) -> None:
        """CSRF / DNS-rebinding protection for a tool that has no login."""
        host_header = self.headers.get("Host", "")
        hostname = host_header.rsplit(":", 1)[0] if not host_header.startswith("[") else host_header.split("]")[0] + "]"
        if self.enforce_loopback_host and hostname not in LOOPBACK_HOSTS:
            raise PermissionError("Host header not allowed")
        origin = self.headers.get("Origin")
        if origin and urlparse(origin).netloc != host_header:
            raise PermissionError("Cross-origin requests are not allowed")
        if is_write and "application/json" not in self.headers.get("Content-Type", "").lower():
            raise BadRequest("Content-Type must be application/json")

    def _guarded(self, handler: Any, is_write: bool) -> None:
        try:
            self._check_request_origin(is_write)
            handler()
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.FORBIDDEN)
        except (BadRequest, ValueError) as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except Exception:  # never drop the connection without a response
            self._send_json({"error": "Internal server error"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_GET(self) -> None:
        self._guarded(self._handle_get, is_write=False)

    def do_POST(self) -> None:
        self._guarded(self._handle_post, is_write=True)

    def do_PATCH(self) -> None:
        self._guarded(self._handle_patch, is_write=True)

    def _serve_static(self, rel_path: str) -> None:
        clean = "index.html" if rel_path in ("", "/") else rel_path.lstrip("/")
        target = (UI_DIR / clean).resolve()
        if not target.is_relative_to(UI_DIR.resolve()) or not target.is_file():
            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
            return
        mime, _ = mimetypes.guess_type(str(target))
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{mime or 'application/octet-stream'}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle_get(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/api/health":
            self._send_json({"status": "ok"})
            return

        if path == "/api/metrics":
            self._send_json(self.app.storage.get_metrics())
            return

        if path == "/api/alerts":
            include_suppressed = qs.get("include_suppressed", ["false"])[0].lower() == "true"
            self._send_json({"alerts": self.app.storage.list_alerts(include_suppressed=include_suppressed)})
            return

        if path.startswith("/api/alerts/") and path.endswith("/report"):
            alert_uid = path.split("/")[3]
            md = self.app.storage.export_incident_markdown(alert_uid)
            if md is None:
                self._send_json({"error": "Alert not found"}, HTTPStatus.NOT_FOUND)
                return
            self._send_text(md, "text/markdown; charset=utf-8", filename=f"{alert_uid}_incident_report.md")
            return

        if path.startswith("/api/alerts/"):
            alert_uid = path.split("/")[3]
            alert = self.app.storage.get_alert(alert_uid)
            if not alert:
                self._send_json({"error": "Alert not found"}, HTTPStatus.NOT_FOUND)
                return
            self._send_json(alert)
            return

        if path == "/api/events":
            try:
                limit = min(1000, max(1, int(qs.get("limit", ["250"])[0])))
            except ValueError:
                raise BadRequest("limit must be an integer")
            search = qs.get("search", [""])[0]
            logsource = qs.get("logsource", [""])[0]
            self._send_json({"events": self.app.storage.get_all_events(limit=limit, search=search, logsource=logsource)})
            return

        if path == "/api/rules":
            self._send_json({"rules": self.app.get_rules()})
            return

        if path == "/api/allowlists":
            self._send_json({"allowlists": self.app.get_allowlists()})
            return

        if path == "/api/audit":
            self._send_json({"audit": self.app.storage.list_audit_log()})
            return

        self._serve_static(path)

    def _handle_post(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_json_body()

        if path == "/api/simulate":
            res = self.app.run_simulation(reset=bool(body.get("reset", True)))
            self._send_json(res)
            return

        if path == "/api/ingest":
            raw_logs = body.get("raw_logs", "")
            if not isinstance(raw_logs, str) or not raw_logs.strip():
                self._send_json({"error": "raw_logs string is required"}, HTTPStatus.BAD_REQUEST)
                return
            res = self.app.ingest_raw_logs(raw_logs)
            self._send_json(res)
            return

        if path == "/api/allowlists":
            if not body.get("value"):
                self._send_json({"error": "value is required"}, HTTPStatus.BAD_REQUEST)
                return
            res = self.app.add_allowlist(body)
            self._send_json(res, HTTPStatus.CREATED)
            return

        if path.startswith("/api/allowlists/") and path.endswith("/toggle"):
            al_id = path.split("/")[3]
            enabled = bool(body.get("enabled", True))
            res = self.app.toggle_allowlist(al_id, enabled)
            if not res:
                self._send_json({"error": "Allowlist not found"}, HTTPStatus.NOT_FOUND)
                return
            self._send_json(res)
            return

        self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    def _handle_patch(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/alerts/"):
            alert_uid = path.split("/")[3] if len(path.split("/")) > 3 else ""
            body = self._read_json_body()
            updated = self.app.storage.update_alert_triage(alert_uid, body)
            if not updated:
                self._send_json({"error": "Alert not found"}, HTTPStatus.NOT_FOUND)
                return
            self._send_json(updated)
            return
        self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)


def create_server(host: str = "127.0.0.1", port: int = 8440, base_dir: Path = BASE_DIR) -> ThreadingHTTPServer:
    app = AegisSOCApp(base_dir)
    app.ensure_seeded()

    class BoundHandler(SOCHandler):
        pass

    BoundHandler.enforce_loopback_host = host in ("127.0.0.1", "localhost", "::1")
    if not BoundHandler.enforce_loopback_host:
        print("WARNING: bound to a non-loopback address. This tool has NO authentication; do not expose it.")

    BoundHandler.app = app
    return ThreadingHTTPServer((host, port), BoundHandler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run AegisSOC-L1 Triage Workbench")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8440, help="Bind port (default: 8440)")
    args = parser.parse_args()

    server = create_server(args.host, args.port)
    print(f"AegisSOC-L1 Workbench running at http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down AegisSOC-L1...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
