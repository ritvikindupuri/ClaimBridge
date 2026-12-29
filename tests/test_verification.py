"""End-to-end verification of remediation using local copies and stubbed read-only sources."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from claimbridge import verification
from claimbridge.detections import evaluate_workspace_sigma_hits
from claimbridge.models import K8sAuditEvent, OktaLogEvent
from claimbridge.ui import create_server
from claimbridge.verification import VerificationSources
from claimbridge.workspace import Workspace

DATA = Path(__file__).resolve().parents[1] / "examples" / "live-okta-integrator"


@pytest.fixture
def lab(tmp_path: Path, monkeypatch):
    root = tmp_path / "ws"
    root.mkdir()
    shutil.copy(DATA / "live-workspace-state.json", root / "state.json")
    ws = Workspace(root)
    snap = json.loads((DATA / "okta-live-snapshot.json").read_text())
    original = json.loads((DATA / "live-workspace-state.json").read_text())

    items = []
    for role in original["kubernetes"]["roles"]:
        items.append({
            "kind": role["kind"],
            "metadata": {"name": role["name"], "namespace": role["namespace"]},
            "rules": [
                {"apiGroups": r["api_groups"], "resources": r["resources"], "verbs": r["verbs"], "resourceNames": r["resource_names"]}
                for r in role["rules"]
            ],
        })
    for b in original["kubernetes"]["bindings"]:
        items.append({
            "kind": b["kind"],
            "metadata": {"name": b["name"], "namespace": b["namespace"]},
            "roleRef": {"kind": b["role_ref_kind"], "name": b["role_ref_name"]},
            "subjects": b["subjects"],
        })

    state = {"snap": snap, "items": items, "requests": [], "kubectl": [], "fail": ""}

    class Okta(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            state["requests"].append(("GET", self.path))
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            q = urllib.parse.parse_qs(parsed.query)
            s = state["snap"]
            parts = path.strip("/").split("/")
            status = 200
            data = None
            if state["fail"] == "okta" and path.endswith("/claims"):
                status = 403
                data = {}
            elif path == "/api/v1/users":
                if "filter" in q:
                    wanted = q["filter"][0].split('"')[1]
                    data = [u for u in s["raw_users"] if u.get("status") == wanted]
                else:
                    data = s["raw_users"]
            elif path == "/api/v1/groups":
                data = s["raw_groups"]
            elif path == "/api/v1/groups/rules":
                data = s["raw_rules"]
            elif len(parts) == 5 and parts[2] == "groups" and parts[4] == "users":
                data = [{"profile": {"email": m}} for m in s["group_members"].get(parts[3], [])]
            elif len(parts) == 5 and parts[2] == "users" and parts[4] == "factors":
                data = s["user_factors"].get(parts[3], [])
            elif len(parts) == 5 and parts[2] == "users" and parts[4] == "roles":
                data = s["user_roles"].get(parts[3], [])
            elif path == "/api/v1/apps":
                data = s["raw_apps"]
            elif len(parts) == 5 and parts[2] == "apps" and parts[4] == "groups":
                data = [{"id": g} for g in s["app_groups"].get(parts[3], [])]
            elif path == "/api/v1/authorizationServers":
                data = s["raw_auth_servers"]
            elif len(parts) == 5 and parts[2] == "authorizationServers" and parts[4] == "claims":
                data = s["auth_server_claims"].get(parts[3], [])
            elif len(parts) == 5 and parts[2] == "authorizationServers" and parts[4] == "policies":
                data = s["auth_server_policies"].get(parts[3], [])
            elif len(parts) == 7 and parts[2] == "authorizationServers" and parts[6] == "rules":
                policies = s["auth_server_policies"].get(parts[3], [])
                data = next((p.get("_rules", []) for p in policies if p.get("id") == parts[5]), [])
            else:
                status, data = 404, {}
            body = json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            state["requests"].append(("POST", self.path))
            self.send_error(405)

    okta = ThreadingHTTPServer(("127.0.0.1", 0), Okta)
    threading.Thread(target=okta.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{okta.server_address[1]}"
    ws.live_meta["org_url"] = url
    ws.save()
    monkeypatch.setenv("OKTA_ORG_URL", url)
    monkeypatch.setenv("OKTA_API_TOKEN", "stub-token")

    def fake_kubectl(cmd, **kwargs):
        state["kubectl"].append(list(cmd))
        if "config" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "kind-claimbridge-live\nunrelated\n", "")
        assert "--context=kind-claimbridge-live" in cmd or cmd[cmd.index("--context") + 1] == "kind-claimbridge-live"
        assert "get" in cmd
        if state["fail"] == "k8s":
            return subprocess.CompletedProcess(cmd, 1, "", "connection refused")
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"kind": "List", "items": state["items"]}), "")

    monkeypatch.setattr(verification.subprocess, "run", fake_kubectl)
    server = create_server(ws, port=0, verification_sources=VerificationSources(kube_contexts={"claimbridge-live": "kind-claimbridge-live"}))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def request(path, post=False, body=None):
        req = urllib.request.Request(base + path, data=json.dumps(body or {}).encode() if post else None,
                                     headers={"Content-Type": "application/json"}, method="POST" if post else "GET")
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    state.update(ws=ws, root=root, request=request)
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
        okta.shutdown()
        okta.server_close()
        assert all(method == "GET" for method, _ in state["requests"])


def finding(lab, category, text):
    return next(f for f in lab["ws"].findings if f.category == category and text in json.dumps({"title": f.title, "evidence": f.evidence}))


def test_kubernetes_fix_requires_fresh_read_and_persists(lab):
    req = lab["request"]
    f = finding(lab, "stale_access", "devon-brooks-direct-payments")
    before = req("/api/overview")[1]["summary"]["counts"]

    code, result = req(f"/api/findings/{f.id}/verify", post=True)
    assert code == 200 and result["result"] == "still_present"
    assert result["item"]["status"] == "open"

    lab["items"][:] = [i for i in lab["items"] if not (i["kind"] == "RoleBinding" and i["metadata"]["name"] == "devon-brooks-direct-payments")]
    # The other stale-access finding is independent and must remain open.
    code, result = req(f"/api/findings/{f.id}/verify", post=True)
    assert code == 200 and result["result"] == "fixed"
    assert result["item"]["status"] == "resolved"
    ev = result["verification"]
    assert ev["checked_at"] and {c["source"] for c in ev["checked"]} == {"Okta", "Kubernetes"}

    reloaded = Workspace(lab["root"])
    saved = next(x for x in reloaded.findings if x.id == f.id)
    assert saved.status == "resolved" and saved.verification == ev
    assert len(reloaded.access_paths) == 12
    assert any(x.category == "stale_access" and x.status == "open" for x in reloaded.findings)
    after = req("/api/overview")[1]["summary"]["counts"]
    assert after["unresolved_findings"] == before["unresolved_findings"] - 1

    entry = reloaded.audit.entries()[-1]
    assert entry["action"] == "finding.verify_fix"
    assert entry["details"]["id"] == f.id
    assert entry["details"]["result"] == "fixed"
    assert reloaded.audit.verify()["valid"]

    reloaded.run_full_audit(30)
    assert next(x for x in reloaded.findings if x.id == f.id).status == "resolved"

    # Restoring the binding reintroduces the risk.
    original = json.loads((DATA / "live-workspace-state.json").read_text())
    b = next(b for b in original["kubernetes"]["bindings"] if b["name"] == "devon-brooks-direct-payments")
    lab["items"].append({"kind": b["kind"], "metadata": {"name": b["name"], "namespace": b["namespace"]},
                         "roleRef": {"kind": b["role_ref_kind"], "name": b["role_ref_name"]}, "subjects": b["subjects"]})
    # Reload server workspace to reflect the separate audit above.
    lab["ws"].load()
    code, result = req(f"/api/findings/{f.id}/verify", post=True)
    assert result["result"] == "still_present" and result["item"]["status"] == "open"
    assert Workspace(lab["root"]).audit.verify()["valid"]


def test_okta_membership_fix_resolves_incident_and_mfa_finding(lab):
    req, ws = lab["request"], lab["ws"]
    inc = next(i for i in ws.incidents if i.rule_id == "CB-CORR-002" and i.target_email.startswith("maya.chen@"))
    f = next(f for f in ws.findings if f.category == "mfa_gap" and f.subject.startswith("maya.chen@"))
    before = req("/api/overview")[1]["summary"]["counts"]["unresolved_incidents"]

    code, _ = req(f"/api/incidents/{inc.id}/status", post=True, body={"status": "resolved"})
    assert code == 400
    assert req(f"/api/incidents/{inc.id}/verify", post=True)[1]["result"] == "still_present"

    snap = lab["snap"]
    gid = next(g["id"] for g in snap["raw_groups"] if g["profile"]["name"] == "k8s-cluster-admins")
    snap["group_members"][gid] = [m for m in snap["group_members"][gid] if not m.startswith("maya.chen@")]

    result = req(f"/api/incidents/{inc.id}/verify", post=True)[1]
    assert result["result"] == "fixed"
    assert result["item"]["status"] == "resolved"
    assert req(f"/api/findings/{f.id}/verify", post=True)[1]["result"] == "fixed"

    reloaded = Workspace(lab["root"])
    assert next(i for i in reloaded.incidents if i.id == inc.id).status == "resolved"
    assert reloaded.summary()["counts"]["unresolved_incidents"] == before - 1
    assert any(e["action"] == "incident.verify_fix" and e["details"]["result"] == "fixed" for e in reloaded.audit.entries())
    reloaded.run_full_audit(30)
    assert next(i for i in reloaded.incidents if i.id == inc.id).status == "resolved"
    assert reloaded.audit.verify()["valid"]


def test_claim_fix_checks_both_token_types(lab):
    req = lab["request"]
    f = finding(lab, "broad_oidc_claim", "Kubernetes OIDC")
    claims = next(iter(lab["snap"]["auth_server_claims"].values()))
    groups = [c for c in claims if c.get("valueType") == "GROUPS"]
    assert len(groups) == 2
    groups[0]["value"] = "^k8s-.*"
    assert req(f"/api/findings/{f.id}/verify", post=True)[1]["result"] == "still_present"
    groups[1]["value"] = "^k8s-.*"
    assert req(f"/api/findings/{f.id}/verify", post=True)[1]["result"] == "fixed"


@pytest.mark.parametrize("failure", ["okta", "k8s", "offline", "wrong_org"])
def test_verification_fails_closed(lab, monkeypatch, failure):
    ws = lab["ws"]
    f = finding(lab, "stale_access", "devon-brooks-direct-payments")
    lab["items"][:] = [i for i in lab["items"] if i["metadata"]["name"] != "devon-brooks-direct-payments"]
    if failure == "offline":
        ws.live_meta = {}
    elif failure == "wrong_org":
        monkeypatch.setenv("OKTA_ORG_URL", "https://other.okta.example")
    else:
        lab["fail"] = failure
    paths = copy.deepcopy(ws.access_paths)
    code, result = lab["request"](f"/api/findings/{f.id}/verify", post=True)
    assert code == 200 and result["result"] == "error"
    saved = Workspace(lab["root"])
    assert next(x for x in saved.findings if x.id == f.id).status == "open"
    assert saved.access_paths == paths
    assert saved.audit.entries()[-1]["details"]["result"] == "error"
    assert saved.audit.verify()["valid"]


def test_dashboard_has_no_demo_reset_endpoint(lab, tmp_path):
    ws = lab["ws"]
    code, _ = lab["request"]("/api/demo/load", post=True)
    assert code == 404
    assert len(Workspace(lab["root"]).users) == 9
    inc = ws.incidents[0]
    code, data = lab["request"](f"/api/incidents/{inc.id}/status", post=True, body={"status": "acknowledged"})
    assert code == 200 and data["incident"]["status"] == "acknowledged"
    ws.run_full_audit(30)
    assert next(i for i in ws.incidents if i.id == inc.id).status == "acknowledged"


def test_live_detection_forms():
    k8s = [
        K8sAuditEvent(audit_id="1", timestamp="2026-12-29T16:30:00Z", cluster="kind", username="oidc:casey@lab.example",
                      verb="get", resource="pods", subresource="exec"),
        K8sAuditEvent(audit_id="2", timestamp="2026-12-29T16:30:01Z", cluster="kind", username="oidc:casey@lab.example",
                      verb="get", resource="pods"),
    ]
    okta = [
        OktaLogEvent(uuid=str(n), published="2026-12-29T16:24:45Z", event_type=t, actor_email="adm@lab.example")
        for n, t in enumerate(["oauth2.claim.created", "oauth2.claim.updated", "policy.evaluate_sign_on"])
    ]
    hits = {h["id"]: h["matches"] for h in evaluate_workspace_sigma_hits(okta, k8s)}
    assert hits["CB-SIG-005"] == 1
    assert hits["CB-SIG-004"] == 2
