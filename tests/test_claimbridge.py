"""Comprehensive tests for ClaimBridge."""

from __future__ import annotations

import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from claimbridge.assistant import ask_assistant
from claimbridge.audit import AuditTrail
from claimbridge.cli import main as cli_main
from claimbridge.correlator import correlate_logs, normalize_k8s_username
from claimbridge.detections import build_and_validate_detections, evaluate_sigma_yaml
from claimbridge.graph import (
    classify_role_capabilities,
    is_overly_broad_filter,
    matches_oidc_group_filter,
)
from claimbridge.k8s_connector import (
    load_k8s_audit_logs,
    load_k8s_manifests,
    parse_apiserver_oidc_flags,
    parse_k8s_audit_event,
)
from claimbridge.models import K8sPolicyRule
from claimbridge.okta_connector import OktaClient, normalize_okta_snapshot, parse_okta_log_event
from claimbridge.ui import create_server
from claimbridge.workspace import Workspace


def test_oidc_group_filter_matching() -> None:
    assert matches_oidc_group_filter("k8s-prod-admins", "REGEX", "^k8s-")
    assert not matches_oidc_group_filter("engineering-all", "REGEX", "^k8s-")
    assert matches_oidc_group_filter("engineering-all", "REGEX", ".*")
    assert matches_oidc_group_filter("k8s-dev", "STARTS_WITH", "k8s-")
    assert matches_oidc_group_filter("k8s-dev", "EQUALS", "k8s-dev")
    assert matches_oidc_group_filter("team-k8s-ops", "CONTAINS", "k8s")
    assert not matches_oidc_group_filter("k8s-dev", "REGEX", "[unclosed")
    assert is_overly_broad_filter("REGEX", ".*")
    assert is_overly_broad_filter("REGEX", "^.*$")
    assert not is_overly_broad_filter("REGEX", "^k8s-")


def test_capability_classification() -> None:
    assert "cluster-admin" in classify_role_capabilities("cluster-admin", [], True)
    rules = [
        K8sPolicyRule(api_groups=[""], resources=["pods/exec"], verbs=["create"]),
        K8sPolicyRule(api_groups=[""], resources=["secrets"], verbs=["get", "list"]),
        K8sPolicyRule(api_groups=["rbac.authorization.k8s.io"], resources=["clusterrolebindings"], verbs=["patch"]),
        K8sPolicyRule(api_groups=[""], resources=["users"], verbs=["impersonate"]),
    ]
    caps = classify_role_capabilities("custom-ops", rules, True)
    assert {"pods/exec", "secrets:read", "rbac-escalate", "impersonate"} <= set(caps)

    ro = classify_role_capabilities(
        "viewer",
        [K8sPolicyRule(api_groups=[""], resources=["configmaps", "services"], verbs=["get", "list"])],
        False,
    )
    assert ro == ["read-only"]


def test_parse_apiserver_oidc_flags() -> None:
    cfg = parse_apiserver_oidc_flags(
        [
            "kube-apiserver",
            "--oidc-issuer-url=https://acme.okta.com/oauth2/default",
            "--oidc-client-id=0oa1234",
            "--oidc-username-claim=email",
            "--oidc-username-prefix=okta:",
            "--oidc-groups-claim=groups",
            "--oidc-groups-prefix=okta:",
        ],
        cluster_name="eks-prod",
        environment="production",
    )
    assert cfg.issuer_url == "https://acme.okta.com/oauth2/default"
    assert cfg.username_prefix == "okta:"
    assert cfg.groups_prefix == "okta:"
    assert normalize_k8s_username("okta:Alice@Acme.io", [cfg.username_prefix]) == "alice@acme.io"


def test_k8s_yaml_manifests_and_audit_v1(tmp_path: Path) -> None:
    manifest = tmp_path / "rbac.yaml"
    manifest.write_text(
        """apiVersion: v1
kind: Pod
metadata:
  name: kube-apiserver-node1
  namespace: kube-system
spec:
  containers:
  - name: kube-apiserver
    command:
    - kube-apiserver
    - --oidc-issuer-url=https://corp.okta.com/oauth2/aus1
    - --oidc-groups-prefix=oidc:
    - --oidc-username-prefix=oidc:
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: exec-and-secrets
rules:
- apiGroups: [""]
  resources: ["pods/exec"]
  verbs: ["create"]
- apiGroups: [""]
  resources: ["secrets"]
  verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: okta-exec-binding
subjects:
- kind: Group
  name: oidc:k8s-debuggers
  apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: ClusterRole
  name: exec-and-secrets
  apiGroup: rbac.authorization.k8s.io
""",
        encoding="utf-8",
    )
    clusters, roles, bindings = load_k8s_manifests(manifest, cluster="c1")
    assert len(clusters) == 1
    assert clusters[0].issuer_url == "https://corp.okta.com/oauth2/aus1"
    assert len(roles) == 1
    assert len(bindings) == 1

    audit_file = tmp_path / "audit.jsonl"
    raw_event = {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "auditID": "aud-999",
        "stageTimestamp": "2026-12-27T18:00:00Z",
        "verb": "create",
        "user": {"username": "oidc:bob@corp.io", "groups": ["oidc:k8s-debuggers"]},
        "sourceIPs": ["198.51.100.5"],
        "userAgent": "kubectl/v1.31.0",
        "objectRef": {"resource": "pods", "subresource": "exec", "namespace": "prod", "name": "api-0"},
        "responseStatus": {"code": 101},
    }
    audit_file.write_text(json.dumps(raw_event) + "\n", encoding="utf-8")
    events = load_k8s_audit_logs(audit_file, default_cluster="c1")
    assert len(events) == 1
    assert events[0].subresource == "exec"
    assert events[0].username == "oidc:bob@corp.io"


def test_parse_official_okta_system_log() -> None:
    raw = {
        "uuid": "evt-123",
        "published": "2026-12-27T15:00:00Z",
        "eventType": "group.user_membership.add",
        "displayMessage": "Add user to group membership",
        "actor": {"alternateId": "admin@corp.io", "displayName": "Admin User"},
        "target": [
            {"type": "User", "alternateId": "bob@corp.io", "displayName": "Bob"},
            {"type": "UserGroup", "displayName": "k8s-prod-admins"},
        ],
        "client": {"ipAddress": "203.0.113.10", "geographicalContext": {"city": "Chicago", "country": "United States"}},
        "outcome": {"result": "SUCCESS"},
    }
    ev = parse_okta_log_event(raw)
    assert ev.event_type == "group.user_membership.add"
    assert ev.actor_email == "admin@corp.io"
    assert ev.target_email == "bob@corp.io"
    assert ev.target_group == "k8s-prod-admins"
    assert ev.city == "Chicago"


def test_live_okta_client_against_stub_server() -> None:
    calls: list[str] = []

    class StubOkta(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            assert self.headers.get("Authorization") == "SSWS test-secret-token"
            calls.append(self.path)
            host = f"http://127.0.0.1:{self.server.server_port}"
            if self.path.startswith("/api/v1/users?limit=200"):
                self._json(
                    [{"id": "u1", "status": "ACTIVE", "profile": {"email": "a@ex.io", "login": "a@ex.io", "firstName": "A", "lastName": "One"}}],
                    link=f'<{host}/api/v1/users?after=u1>; rel="next"',
                )
            elif self.path.startswith("/api/v1/users?after=u1"):
                self._json(
                    [{"id": "u2", "status": "SUSPENDED", "profile": {"email": "b@ex.io", "login": "b@ex.io", "firstName": "B", "lastName": "Two"}}]
                )
            elif self.path.startswith("/api/v1/groups?limit=200"):
                self._json([{"id": "g1", "type": "OKTA_GROUP", "profile": {"name": "k8s-admins"}}])
            elif self.path.startswith("/api/v1/groups/g1/users"):
                self._json([{"id": "u1", "profile": {"email": "a@ex.io"}}])
            elif self.path.startswith("/api/v1/groups/rules"):
                self._json([])
            elif self.path.startswith("/api/v1/users/u1/factors"):
                self._json([{"factorType": "webauthn", "provider": "FIDO", "status": "ACTIVE"}])
            elif self.path.startswith("/api/v1/users/u2/factors"):
                self._json([])
            elif self.path.startswith("/api/v1/authorizationServers"):
                self._json([{"id": "default", "name": "default", "issuer": f"{host}/oauth2/default"}])
            elif self.path.startswith("/api/v1/logs"):
                self._json([{"uuid": "l1", "published": "2026-12-27T12:00:00Z", "eventType": "user.session.start", "actor": {"alternateId": "a@ex.io"}, "outcome": {"result": "SUCCESS"}}])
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

    srv = HTTPServer(("127.0.0.1", 0), StubOkta)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        client = OktaClient(org_url=f"http://127.0.0.1:{srv.server_port}", api_token="test-secret-token")
        snap = client.fetch_snapshot()
        users, groups, _, auth_srvs, logs = normalize_okta_snapshot(snap)
        assert len(users) == 2
        assert users[0].has_phishing_resistant_mfa is True
        assert users[1].status == "SUSPENDED"
        assert groups[0].name == "k8s-admins"
        assert len(auth_srvs) == 1
        assert len(logs) == 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_demo_workspace_audit_and_correlation(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    summary = ws.load_demo()
    c = summary["counts"]
    assert c["users"] == 10
    assert c["clusters"] == 2
    assert c["access_paths"] >= 15
    assert c["privileged_users_without_fido2"] >= 4
    assert c["findings"] >= 8
    assert c["incidents"] == 4
    assert c["detections_validated"] == c["detections_total"] == 8
    assert summary["audit_chain"]["valid"] is True

    rule_ids = {i.rule_id for i in ws.incidents}
    assert {"CB-CORR-001", "CB-CORR-003", "CB-CORR-004", "CB-CORR-005"} <= rule_ids

    # Export bundle
    out_dir = tmp_path / "export"
    exp = ws.export_bundle(out_dir)
    assert exp["validated_rules_exported"] == 8
    assert exp["remediations_exported"] >= 5
    assert (out_dir / "detections" / "CB-SIG-001.kql").exists()
    assert (out_dir / "detections" / "CB-SIG-001.spl").exists()

    # Incident status update
    inc_id = ws.incidents[0].id
    updated = ws.update_incident_status(inc_id, "acknowledged")
    assert updated is not None and updated.status == "acknowledged"


def test_correlation_window_enforced(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "ws")
    ws.load_demo()
    # Shrink window to 1 minute -> MFA fatigue (14:58 -> 15:04 = 6 min) should not match
    incidents = correlate_logs(ws.okta_logs, ws.k8s_logs, ws.users, ws.clusters, window_minutes=1)
    assert not any(i.rule_id == "CB-CORR-001" for i in incidents)


def test_sigma_validation_and_zero_false_positives() -> None:
    rules = build_and_validate_detections()
    assert len(rules) == 8
    for r in rules:
        assert r.validated is True
        assert r.attack_passed == r.attack_total
        assert r.benign_passed == r.benign_total
        assert r.sentinel_kql.strip()
        assert r.splunk_spl.strip()


def test_audit_trail_tamper_detection(tmp_path: Path) -> None:
    trail = AuditTrail(tmp_path / "audit.jsonl")
    trail.append("step.one", {"ok": True})
    trail.append("step.two", {"count": 5})
    assert trail.verify()["valid"] is True

    # Tamper with second line
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    obj = json.loads(lines[1])
    obj["details"]["count"] = 999
    lines[1] = json.dumps(obj)
    (tmp_path / "audit.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    res = trail.verify()
    assert res["valid"] is False
    assert "tamper" in res["error"].lower()


def test_offline_assistant_and_cli_and_http_api(tmp_path: Path) -> None:
    ws_dir = tmp_path / "cli_ws"
    assert cli_main(["--workspace", str(ws_dir), "demo"]) == 0
    assert cli_main(["--workspace", str(ws_dir), "audit", "--json"]) == 0
    assert cli_main(["--workspace", str(ws_dir), "verify-audit"]) == 0
    assert cli_main(["--workspace", str(ws_dir), "agent", "Which users lack MFA?", "--offline"]) == 0

    ws = Workspace(ws_dir)
    ans = ask_assistant(ws, "Summarize correlated incidents", use_llm=False)
    assert ans["provider"] == "offline"
    assert "INC-" in ans["answer"]

    srv = create_server(ws, host="127.0.0.1", port=0)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        base = f"http://127.0.0.1:{srv.server_port}"
        with urllib.request.urlopen(f"{base}/api/overview") as resp:
            ov = json.loads(resp.read().decode("utf-8"))
        assert ov["summary"]["organization"] == "Meridian Cloud"
        with urllib.request.urlopen(f"{base}/api/incidents") as resp:
            incs = json.loads(resp.read().decode("utf-8"))
        assert len(incs["incidents"]) == 4
    finally:
        srv.shutdown()
        srv.server_close()
