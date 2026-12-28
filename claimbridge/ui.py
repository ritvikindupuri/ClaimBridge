"""Local HTTP server for the ClaimBridge React dashboard and JSON API."""

from __future__ import annotations

import json
import mimetypes
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from .assistant import ask_assistant
from .models import to_dict
from .workspace import Workspace


WEB_DIR = Path(__file__).resolve().parent / "web"


def create_server(workspace: Workspace, host: str = "127.0.0.1", port: int = 8475) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, data: Any, status: int = 200) -> None:
            body = json.dumps(data, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8")
            return json.loads(raw) if raw.strip() else {}

        def _serve_static(self, req_path: str) -> None:
            rel = req_path.lstrip("/") or "index.html"
            candidate = (WEB_DIR / rel).resolve()
            if not str(candidate).startswith(str(WEB_DIR.resolve())) or not candidate.is_file():
                candidate = WEB_DIR / "index.html"
            if not candidate.is_file():
                self._send_json({"error": "Frontend assets not built"}, status=404)
                return
            mime, _ = mimetypes.guess_type(str(candidate))
            body = candidate.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", mime or "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/api/health":
                self._send_json({"ok": True, "organization": workspace.organization})
                return
            if path == "/api/overview":
                self._send_json(
                    {
                        "summary": workspace.summary(),
                        "clusters": to_dict(workspace.clusters),
                        "oidc_configs": to_dict(workspace.oidc_configs),
                    }
                )
                return
            if path == "/api/paths":
                rows = workspace.access_paths
                cluster = (qs.get("cluster") or [""])[0]
                risk = (qs.get("risk") or [""])[0]
                if cluster:
                    rows = [p for p in rows if p.cluster == cluster]
                if risk:
                    rows = [p for p in rows if p.risk_level == risk]
                self._send_json({"access_paths": to_dict(rows)})
                return
            if path == "/api/findings":
                self._send_json({"findings": to_dict(workspace.findings)})
                return
            if path == "/api/incidents":
                self._send_json({"incidents": to_dict(workspace.incidents)})
                return
            if path == "/api/detections":
                self._send_json({"detections": to_dict(workspace.detections)})
                return
            if path == "/api/audit":
                self._send_json({"verification": workspace.audit.verify(), "entries": workspace.audit.entries()[-50:]})
                return

            self._serve_static(path)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            body = self._read_json()

            if path == "/api/demo/load":
                summary = workspace.load_demo()
                self._send_json({"ok": True, "summary": summary})
                return
            if path == "/api/audit/run":
                window = int(body.get("window_minutes") or workspace.window_minutes)
                summary = workspace.run_full_audit(window_minutes=window)
                self._send_json({"ok": True, "summary": summary})
                return
            if path == "/api/assistant":
                question = str(body.get("question") or "").strip()
                use_llm = bool(body.get("use_llm", True))
                if not question:
                    self._send_json({"error": "question is required"}, status=400)
                    return
                self._send_json(ask_assistant(workspace, question, use_llm=use_llm))
                return
            if path.startswith("/api/incidents/") and path.endswith("/status"):
                parts = path.strip("/").split("/")
                if len(parts) == 4:
                    inc_id = parts[2]
                    status = str(body.get("status") or "")
                    try:
                        updated = workspace.update_incident_status(inc_id, status)
                    except ValueError as exc:
                        self._send_json({"error": str(exc)}, status=400)
                        return
                    if not updated:
                        self._send_json({"error": "Incident not found"}, status=404)
                        return
                    self._send_json({"ok": True, "incident": to_dict(updated)})
                    return

            self._send_json({"error": "Not found"}, status=404)

    return ThreadingHTTPServer((host, port), Handler)


def serve_ui(workspace: Workspace, host: str = "127.0.0.1", port: int = 8475) -> None:
    server = create_server(workspace, host=host, port=port)
    print(f"ClaimBridge dashboard running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
