"""Local HTTP server for the ClaimBridge React dashboard and JSON API."""

from __future__ import annotations

import json
import mimetypes
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from .assistant import ask_assistant
from .models import to_dict
from .workspace import Workspace
from .verification import VerificationSources, verify_fix


WEB_DIR = Path(__file__).resolve().parent / "web"


def discover_workspaces(workspaces_dir: str | Path | None) -> dict[str, Workspace]:
    """Load every <dir>/<name>/state.json as a named dashboard workspace."""
    found: dict[str, Workspace] = {}
    if not workspaces_dir:
        return found
    root = Path(workspaces_dir).expanduser().resolve()
    if not root.is_dir():
        return found
    for child in sorted(root.iterdir()):
        if child.is_dir() and (child / "state.json").is_file():
            found[child.name] = Workspace(child)
    return found


def create_server(
    workspace: Workspace,
    host: str = "127.0.0.1",
    port: int = 8475,
    workspaces: dict[str, Workspace] | None = None,
    default_workspace: str = "",
    verification_sources: VerificationSources | None = None,
) -> ThreadingHTTPServer:
    sources = verification_sources or VerificationSources()
    registry: dict[str, Workspace] = dict(workspaces or {})
    lock = threading.RLock()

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

        def _workspace(self, qs: dict[str, list[str]]) -> Workspace:
            name = (qs.get("workspace") or [""])[0]
            if name and name in registry:
                return registry[name]
            if not name and default_workspace and default_workspace in registry:
                return registry[default_workspace]
            return workspace

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)
            workspace_ = self._workspace(qs)

            if path == "/api/workspaces":
                items = [
                    {
                        "name": name,
                        "organization": w.organization,
                        "live": bool(w.live_meta),
                        "updated_at": w.updated_at,
                    }
                    for name, w in registry.items()
                ]
                self._send_json({"workspaces": items, "default": default_workspace or (items[0]["name"] if items else "")})
                return

            if path == "/api/health":
                self._send_json({"ok": True, "organization": workspace_.organization})
                return
            if path == "/api/overview":
                self._send_json(
                    {
                        "summary": workspace_.summary(),
                        "clusters": to_dict(workspace_.clusters),
                        "oidc_configs": to_dict(workspace_.oidc_configs),
                    }
                )
                return
            if path == "/api/paths":
                rows = workspace_.access_paths
                cluster = (qs.get("cluster") or [""])[0]
                risk = (qs.get("risk") or [""])[0]
                if cluster:
                    rows = [p for p in rows if p.cluster == cluster]
                if risk:
                    rows = [p for p in rows if p.risk_level == risk]
                self._send_json({"access_paths": to_dict(rows)})
                return
            if path == "/api/findings":
                self._send_json({"findings": to_dict(workspace_.findings)})
                return
            if path == "/api/incidents":
                self._send_json({"incidents": to_dict(workspace_.incidents)})
                return
            if path == "/api/detections":
                self._send_json({"detections": to_dict(workspace_.detections)})
                return
            if path == "/api/audit":
                self._send_json({"verification": workspace_.audit.verify(), "entries": workspace_.audit.entries()[-50:]})
                return

            self._serve_static(path)

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path
            body = self._read_json()
            workspace_ = self._workspace(parse_qs(parsed.query))

            if path == "/api/audit/run":
                window = int(body.get("window_minutes") or workspace_.window_minutes)
                summary = workspace_.run_full_audit(window_minutes=window)
                self._send_json({"ok": True, "summary": summary})
                return
            if path == "/api/assistant":
                question = str(body.get("question") or "").strip()
                use_llm = bool(body.get("use_llm", True))
                if not question:
                    self._send_json({"error": "question is required"}, status=400)
                    return
                self._send_json(ask_assistant(workspace_, question, use_llm=use_llm))
                return
            if path.startswith(("/api/incidents/", "/api/findings/")) and path.endswith("/verify"):
                parts = path.strip("/").split("/")
                if len(parts) == 4:
                    kind = "finding" if parts[1] == "findings" else "incident"
                    result = verify_fix(workspace_, kind, unquote(parts[2]), sources)
                    if result is None:
                        self._send_json({"error": f"{kind.title()} not found"}, status=404)
                    else:
                        self._send_json(result)
                    return

            if path.startswith("/api/incidents/") and path.endswith("/status"):
                parts = path.strip("/").split("/")
                if len(parts) == 4:
                    inc_id = parts[2]
                    status = str(body.get("status") or "")
                    try:
                        updated = workspace_.update_incident_status(inc_id, status)
                    except ValueError as exc:
                        self._send_json({"error": str(exc)}, status=400)
                        return
                    if not updated:
                        self._send_json({"error": "Incident not found"}, status=404)
                        return
                    self._send_json({"ok": True, "incident": to_dict(updated)})
                    return

            self._send_json({"error": "Not found"}, status=404)

    def locked(method: Any) -> Any:
        def wrapper(self: Any) -> None:
            with lock:
                method(self)
        return wrapper

    Handler.do_GET = locked(Handler.do_GET)  # type: ignore[method-assign]
    Handler.do_POST = locked(Handler.do_POST)  # type: ignore[method-assign]
    return ThreadingHTTPServer((host, port), Handler)


def serve_ui(
    workspace: Workspace,
    host: str = "127.0.0.1",
    port: int = 8475,
    workspaces_dir: str | Path | None = None,
    default_workspace: str = "",
    verification_sources: VerificationSources | None = None,
) -> None:
    registry = discover_workspaces(workspaces_dir)
    server = create_server(
        workspace,
        host=host,
        port=port,
        workspaces=registry,
        default_workspace=default_workspace,
        verification_sources=verification_sources,
    )
    if registry:
        print("Dashboard workspaces: " + ", ".join(f"{n} ({w.organization})" for n, w in registry.items()))
    print(f"ClaimBridge dashboard running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
