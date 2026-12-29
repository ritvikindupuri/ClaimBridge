"""Tests for the live Okta pull path, impersonated Kubernetes audit events, and dashboard workspaces.

All Okta responses come from a local stub server; no real token or tenant is used.
"""

from __future__ import annotations

import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from claimbridge.cli import main as cli_main
from claimbridge.detections import evaluate_workspace_sigma_hits
from claimbridge.k8s_connector import load_k8s_audit_logs, parse_k8s_audit_event
from claimbridge.models import K8sAuditEvent, OktaLogEvent
from claimbridge.okta_connector import OktaClient, normalize_okta_snapshot
from claimbridge.ui import create_server, discover_workspaces
from claimbridge.workspace import Workspace


class StubOkta(BaseHTTPRequestHandler):
    calls: list[str] = []

    def log_message(self, format, *args):
        return

    def do_GET(self):
        assert self.headers.get("Authorization") == "SSWS stub-token"
        StubOkta.calls.append(self.path)
        host = f"http://127.0.0.1:{self.server.server_port}"
        p = self.path
        if p.startswith("/api/v1/users?limit=200&filter="):
            if "DEPROVISIONED" in p:
                self._json([{"id": "u3", "status": "DEPROVISIONED", "profile": {"email": "gone@lab.example", "login": "gone@lab.example"}}])
            else:
                self._json([{"id": "u2", "status": "SUSPENDED", "profile": {"email": "sus@lab.example", "login": "sus@lab.example"}}])
        elif p.startswith("/api/v1/users?limit=200"):
            self._json([
                {"id": "u1", "status": "ACTIVE", "profile": {"email": "adm@lab.example", "login": "adm@lab.example", "firstName": "Ad", "lastName": "Min"}},
                {"id": "u2", "status": "SUSPENDED", "profile": {"email": "sus@lab.example", "login": "sus@lab.example"}},
            ])
        elif p.startswith("/api/v1/groups?limit=200"):
            self._json([{"id": "g1", "type": "OKTA_GROUP", "profile": {"name": "k8s-cluster-admins"}}])
        elif p.startswith("/api/v1/groups/g1/users"):
            self._json([{"id": "u1", "profile": {"email": "adm@lab.example"}}, {"id": "u2", "profile": {"email": "sus@lab.example"}}])
        elif p.startswith("/api/v1/users/u1/roles"):
            self._json([{"type": "SUPER_ADMIN", "status": "ACTIVE"}])
        elif p.endswith("/roles"):
            self._json([])
        elif "/factors" in p:
            self._json([])
        elif p.startswith("/api/v1/apps?"):
            self._json([
                {"id": "a0", "name": "saasure", "label": "Okta Admin Console", "signOnMode": "OPENID_CONNECT"},
                {"id": "a1", "name": "oidc_client", "label": "Kubernetes OIDC", "signOnMode": "OPENID_CONNECT",
                 "credentials": {"oauthClient": {"client_id": "a1"}}},
            ])
        elif p.startswith("/api/v1/apps/"):
            self._json([{"id": "g1"}])
        elif p == "/api/v1/authorizationServers":
            self._json([{"id": "aus1", "name": "default", "issuer": f"{host}/oauth2/default"}])
        elif p.endswith("/claims"):
            self._json([
                {"id": "c1", "name": "email", "claimType": "IDENTITY", "valueType": "SYSTEM"},
                {"id": "c2", "name": "groups", "claimType": "RESOURCE", "valueType": "GROUPS", "value": ".*", "group_filter_type": "REGEX", "status": "ACTIVE"},
                {"id": "c3", "name": "groups", "claimType": "IDENTITY", "valueType": "GROUPS", "value": ".*", "group_filter_type": "REGEX", "status": "ACTIVE"},
            ])
        elif p.endswith("/policies"):
            self._json([])
        elif p.startswith("/api/v1/logs"):
            # System Log always returns a polling rel=next link; the follow-up page is empty.
            if "after=" in p:
                self._json([], link=f'<{host}/api/v1/logs?after=zzz>; rel="next"')
            else:
                self._json(
                    [{"uuid": "l1", "published": "2026-12-29T16:25:05Z", "eventType": "user.account.privilege.grant",
                      "actor": {"alternateId": "adm@lab.example"},
                      "target": [{"type": "User", "alternateId": "sus@lab.example"}],
                      "outcome": {"result": "SUCCESS"}}],
                    link=f'<{host}/api/v1/logs?after=l1>; rel="next"',
                )
        else:
            self._json([], status=404)

    def _json(self, payload, status=200, link=None):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if link:
            self.send_header("Link", link)
        self.end_headers()
        self.wfile.write(data)


def _serve():
    srv = HTTPServer(("127.0.0.1", 0), StubOkta)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_live_pull_collects_apps_claims_roles_and_stops_log_polling(tmp_path: Path, monkeypatch) -> None:
    srv = _serve()
    StubOkta.calls = []
    try:
        url = f"http://127.0.0.1:{srv.server_port}"
        monkeypatch.setenv("OKTA_ORG_URL", url)
        monkeypatch.setenv("OKTA_API_TOKEN", "stub-token")
        snap_path = tmp_path / "snap.json"
        rc = cli_main(["--workspace", str(tmp_path / "ws"), "okta", "pull", "--since", "2026-12-29T16:00:00Z", "--save-snapshot", str(snap_path)])
        assert rc == 0
        snap = json.loads(snap_path.read_text())
        assert "stub-token" not in snap_path.read_text()
        assert snap["api_calls"] == len(StubOkta.calls)
        assert sum(1 for c in StubOkta.calls if c.startswith("/api/v1/logs")) == 2
        assert len(snap["raw_logs"]) == 1
        users, groups, _, oidc, logs = normalize_okta_snapshot(snap)
        assert {u.email for u in users} == {"adm@lab.example", "sus@lab.example", "gone@lab.example"}
        assert next(u for u in users if u.id == "u1").is_okta_admin is True
        assert len(oidc) == 1
        assert oidc[0].app_name == "Kubernetes OIDC"
        assert oidc[0].groups_claim_filter_value == ".*"
        assert logs[0].event_type == "user.account.privilege.grant"
        state = json.loads((tmp_path / "ws" / "state.json").read_text())
        assert state["organization"].startswith("Live: ")
        assert state["live_meta"]["api_calls"] == snap["api_calls"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_audit_live_flag_pulls_then_audits(tmp_path: Path, monkeypatch, capsys) -> None:
    srv = _serve()
    try:
        monkeypatch.setenv("OKTA_ORG_URL", f"http://127.0.0.1:{srv.server_port}")
        monkeypatch.setenv("OKTA_API_TOKEN", "stub-token")
        rc = cli_main(["--workspace", str(tmp_path / "ws"), "audit", "--live", "--json"])
        assert rc == 0
        out = json.loads(capsys.readouterr().out)
        assert out["live_pull"]["users"] == 3
        assert out["counts"]["users"] == 3
        assert len(out["sigma_hits"]) == 8
    finally:
        srv.shutdown()
        srv.server_close()


def test_impersonated_audit_events_use_effective_identity(tmp_path: Path) -> None:
    started = {
        "auditID": "x1", "stage": "ResponseStarted", "verb": "get",
        "user": {"username": "kubernetes-admin", "groups": ["system:authenticated"]},
        "impersonatedUser": {"username": "oidc:casey@lab.example", "groups": ["oidc:k8s-cluster-admins"]},
        "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "payments", "name": "api"},
        "responseStatus": {"code": 101}, "requestReceivedTimestamp": "2026-12-29T16:30:00Z",
    }
    complete = dict(started, stage="ResponseComplete")
    secret = {
        "auditID": "x2", "stage": "ResponseComplete", "verb": "list",
        "user": {"username": "kubernetes-admin"},
        "impersonatedUser": {"username": "oidc:casey@lab.example"},
        "objectRef": {"resource": "secrets", "namespace": "payments"},
        "responseStatus": {"code": 200}, "requestReceivedTimestamp": "2026-12-29T16:30:01Z",
    }
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(json.dumps(e) for e in (started, complete, secret)) + "\n")
    events = load_k8s_audit_logs(path, default_cluster="kind")
    assert len(events) == 2
    assert all(e.username == "oidc:casey@lab.example" for e in events)
    assert events[0].groups == ["oidc:k8s-cluster-admins"]
    plain = parse_k8s_audit_event({"auditID": "x3", "user": {"username": "oidc:a@b"}, "verb": "get"})
    assert plain.username == "oidc:a@b"


def test_sigma_hits_on_loaded_events() -> None:
    okta = [OktaLogEvent(uuid="1", published="2026-12-29T16:24:45Z", event_type="group.user_membership.add",
                         actor_email="adm@lab.example", target_email="casey@lab.example", target_group="k8s-cluster-admins",
                         raw={"outcome": {"result": "SUCCESS"}})]
    k8s = [K8sAuditEvent(audit_id="k", timestamp="2026-12-29T16:30:00Z", cluster="kind", username="oidc:casey@lab.example",
                         verb="list", resource="secrets")]
    hits = {h["id"]: h["matches"] for h in evaluate_workspace_sigma_hits(okta, k8s)}
    assert hits["CB-SIG-002"] == 1
    assert hits["CB-SIG-006"] == 1
    assert hits["CB-SIG-001"] == 0


def test_dashboard_workspace_switcher(tmp_path: Path) -> None:
    root = tmp_path / "workspaces"
    demo = Workspace(root / "demo")
    demo.load_demo()
    live = Workspace(root / "live")
    live.organization = "Live: integrator-0000000"
    live.save()
    registry = discover_workspaces(root)
    assert set(registry) == {"demo", "live"}
    server = create_server(demo, port=0, workspaces=registry, default_workspace="live")
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        listing = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/workspaces").read())
        assert listing["default"] == "live"
        default = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/overview").read())
        assert default["summary"]["organization"] == "Live: integrator-0000000"
        demo_view = json.loads(urllib.request.urlopen(f"http://127.0.0.1:{port}/api/overview?workspace=demo").read())
        assert demo_view["summary"]["organization"] == "Meridian Cloud"
    finally:
        server.shutdown()
        server.server_close()
