"""Tests for ClaimBridge near-real-time background poller and sync status."""

from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path

from claimbridge.models import (
    to_dict,
    K8sOidcClusterConfig,
    K8sPolicyRule,
    K8sRole,
    K8sRoleBinding,
    K8sSubject,
    OktaGroup,
    OktaOidcConfig,
    OktaUser,
)
from claimbridge.poller import BackgroundPoller, RateLimitError
from claimbridge.ui import create_server
from claimbridge.verification import VerificationError, VerificationSources
from claimbridge.workspace import Workspace


def _okta_snap(ws: Workspace) -> dict:
    return {
        "users": to_dict(ws.users),
        "groups": to_dict(ws.groups),
        "group_rules": to_dict(ws.group_rules),
        "oidc_configs": to_dict(ws.oidc_configs),
        "logs": [],
    }


def _make_live_workspace(tmp_path: Path) -> Workspace:
    ws = Workspace(tmp_path / "live")
    ws.organization = "Live: test-org"
    ws.live_meta = {
        "source": "okta_live_api",
        "org_url": "https://test-org.okta.com",
        "pulled_at": "2026-12-29T16:00:00+00:00",
    }
    ws.users = [
        OktaUser(
            id="u1",
            email="devon@example.com",
            login="devon@example.com",
            display_name="Devon Brooks",
            status="SUSPENDED",
            groups=["Everyone"],
        ),
        OktaUser(
            id="u2",
            email="alex@example.com",
            login="alex@example.com",
            display_name="Alex Rivera",
            status="ACTIVE",
            groups=["Everyone", "k8s-admins"],
        ),
    ]
    ws.groups = [
        OktaGroup(id="g1", name="k8s-admins", members=["alex@example.com"]),
    ]
    ws.oidc_configs = [
        OktaOidcConfig(
            app_name="Kubernetes OIDC",
            issuer_url="https://test-org.okta.com/oauth2/default",
            groups_claim_name="groups",
            groups_claim_filter_type="REGEX",
            groups_claim_filter_value="^k8s-",
            id_token_lifetime_minutes=60,
            cluster_targets=["prod"],
        )
    ]
    ws.clusters = [
        K8sOidcClusterConfig(
            cluster_name="prod",
            environment="production",
            issuer_url="https://test-org.okta.com/oauth2/default",
            username_prefix="oidc:",
            groups_prefix="okta:",
        )
    ]
    ws.roles = [
        K8sRole(
            cluster="prod",
            kind="ClusterRole",
            name="cluster-admin",
            rules=[K8sPolicyRule(api_groups=["*"], resources=["*"], verbs=["*"])],
        ),
        K8sRole(
            cluster="prod",
            kind="ClusterRole",
            name="edit",
            rules=[K8sPolicyRule(api_groups=[""], resources=["secrets", "pods"], verbs=["get", "list", "create"])],
        ),
    ]
    ws.bindings = [
        K8sRoleBinding(
            cluster="prod",
            kind="ClusterRoleBinding",
            name="admins-binding",
            role_ref_kind="ClusterRole",
            role_ref_name="cluster-admin",
            subjects=[K8sSubject(kind="Group", name="okta:k8s-admins")],
        ),
        K8sRoleBinding(
            cluster="prod",
            kind="RoleBinding",
            name="devon-direct",
            namespace="payments",
            role_ref_kind="ClusterRole",
            role_ref_name="edit",
            subjects=[K8sSubject(kind="User", name="oidc:devon@example.com")],
        ),
    ]
    ws.run_full_audit()
    return ws


def test_offline_workspace_is_noop(tmp_path: Path) -> None:
    ws = Workspace(tmp_path / "demo")
    ws.load_demo()
    before_entries = len(ws.audit.entries())
    poller = BackgroundPoller({"demo": ws}, VerificationSources(), threading.RLock(), poll_interval=20)
    res = poller.poll_once("demo")
    assert res == {"mode": "offline", "changed": False}
    assert len(ws.audit.entries()) == before_entries
    st = poller.status_for("demo", ws)
    assert st["mode"] == "offline"
    assert st["overall"] == "offline"
    assert st["label"] == "Offline sample data"


def test_noop_poll_does_not_spam_audit(tmp_path: Path) -> None:
    ws = _make_live_workspace(tmp_path)
    before_entries = len(ws.audit.entries())
    now = [1_700_000_000.0]

    poller = BackgroundPoller(
        {"live": ws},
        VerificationSources(),
        threading.RLock(),
        poll_interval=20,
        okta_full_interval=180,
        okta_logs_fetcher=lambda _w, _s, _since: [],
        okta_directory_fetcher=lambda w, _s: _okta_snap(w),
        k8s_fetcher=lambda _s, _c: (list(ws.roles), list(ws.bindings), "kind-prod"),
        clock=lambda: now[0],
    )
    res = poller.poll_once("live", force_full_okta=False)
    assert res["changed"] is False
    assert res["okta_ok"] is True
    assert res["k8s_ok"] is True
    assert len(ws.audit.entries()) == before_entries
    st = poller.status_for("live", ws)
    assert st["overall"] == "live"
    assert st["label"] == "Live"
    assert st["sources"]["okta"]["status"] == "ok"
    assert st["sources"]["kubernetes"]["status"] == "ok"


def test_change_detection_and_auto_resolve(tmp_path: Path) -> None:
    ws = _make_live_workspace(tmp_path)
    stale_before = [f for f in ws.findings if f.category == "stale_access" and f.status == "open"]
    assert len(stale_before) == 1
    stale_id = stale_before[0].id
    before_entries = len(ws.audit.entries())

    # Simulate deleting Devon's direct RoleBinding in Kubernetes
    remaining_bindings = [b for b in ws.bindings if b.name != "devon-direct"]
    poller = BackgroundPoller(
        {"live": ws},
        VerificationSources(),
        threading.RLock(),
        poll_interval=20,
        okta_logs_fetcher=lambda _w, _s, _since: [],
        okta_directory_fetcher=lambda w, _s: _okta_snap(w),
        k8s_fetcher=lambda _s, _c: (list(ws.roles), remaining_bindings, "kind-prod"),
    )
    res = poller.poll_once("live", force_full_okta=False)
    assert res["changed"] is True
    assert stale_id in res["auto_resolved"]
    resolved_f = next(f for f in ws.findings if f.id == stale_id)
    assert resolved_f.status == "resolved"
    assert resolved_f.verification.get("result") == "fixed"
    assert len(ws.audit.entries()) == before_entries + 1
    assert ws.audit.entries()[-1]["action"] == "sync.changed"
    assert ws.audit.verify()["valid"] is True
    assert poller.status_for("live", ws)["version"] == 1


def test_okta_rate_limit_backoff_and_delayed_status(tmp_path: Path) -> None:
    ws = _make_live_workspace(tmp_path)
    now = [1_700_000_000.0]
    calls = {"okta": 0}

    def okta_logs(_w, _s, _since):
        calls["okta"] += 1
        raise RateLimitError("Okta rate limit reached (HTTP 429)", retry_after=60.0)

    poller = BackgroundPoller(
        {"live": ws},
        VerificationSources(),
        threading.RLock(),
        poll_interval=20,
        okta_logs_fetcher=okta_logs,
        k8s_fetcher=lambda _s, _c: (list(ws.roles), list(ws.bindings), "kind-prod"),
        clock=lambda: now[0],
    )
    poller.poll_once("live", force_full_okta=False)
    assert calls["okta"] == 1
    st = poller.status_for("live", ws)
    assert st["overall"] == "delayed"
    assert st["label"] == "Delayed"
    assert st["sources"]["okta"]["rate_limited"] is True

    # Polling again 10s later should NOT hit Okta because backoff is active
    now[0] += 10.0
    poller.poll_once("live", force_full_okta=False)
    assert calls["okta"] == 1

    # After 65s backoff expires, Okta is called again
    now[0] += 55.0
    poller.poll_once("live", force_full_okta=False)
    assert calls["okta"] == 2


def test_error_state_and_stale_delayed_state(tmp_path: Path) -> None:
    ws = _make_live_workspace(tmp_path)
    now = [1_700_000_000.0]

    def failing_k8s(_s, _c):
        raise VerificationError("No Kubernetes context is mapped to cluster 'prod'")

    poller = BackgroundPoller(
        {"live": ws},
        VerificationSources(),
        threading.RLock(),
        poll_interval=20,
        okta_logs_fetcher=lambda _w, _s, _since: [],
        okta_directory_fetcher=lambda w, _s: _okta_snap(w),
        k8s_fetcher=failing_k8s,
        clock=lambda: now[0],
    )
    poller.poll_once("live", force_full_okta=False)
    st = poller.status_for("live", ws)
    assert st["overall"] == "error"
    assert st["label"] == "Not synced"
    assert st["sources"]["kubernetes"]["status"] == "error"
    assert "No Kubernetes context" in st["sources"]["kubernetes"]["error"]
    assert st["sources"]["okta"]["status"] == "ok"

    # Now test stale -> delayed when time advances without new sync
    now[0] += 120.0
    st2 = poller.status_for("live", ws)
    assert st2["sources"]["okta"]["status"] == "delayed"


def test_sync_status_endpoint(tmp_path: Path) -> None:
    ws = _make_live_workspace(tmp_path)
    demo = Workspace(tmp_path / "demo")
    demo.load_demo()
    server = create_server(ws, host="127.0.0.1", port=0, workspaces={"live": ws, "demo": demo}, default_workspace="live")
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/sync/status?workspace=demo", timeout=5) as r:
            demo_st = json.loads(r.read().decode())
        assert demo_st["overall"] == "offline"
        assert demo_st["label"] == "Offline sample data"

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/sync/status?workspace=live", timeout=5) as r:
            live_st = json.loads(r.read().decode())
        assert live_st["mode"] == "live"
        assert "sources" in live_st
    finally:
        server.shutdown()
        server.server_close()
