"""Cross-Layer Okta System Log <-> Kubernetes Audit Log Correlator."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from .models import (
    CorrelatedIncident,
    K8sAuditEvent,
    K8sOidcClusterConfig,
    OktaLogEvent,
    OktaUser,
)


SENSITIVE_K8S_ACTIONS = {
    ("pods", "exec", "create"),
    ("pods", "exec", "get"),
    ("pods", "attach", "create"),
    ("pods", "attach", "get"),
    ("secrets", "", "get"),
    ("secrets", "", "list"),
    ("secrets", "", "watch"),
    ("clusterrolebindings", "", "create"),
    ("clusterrolebindings", "", "patch"),
    ("clusterrolebindings", "", "update"),
    ("rolebindings", "", "create"),
    ("rolebindings", "", "patch"),
}


def parse_ts(ts: str) -> datetime:
    cleaned = ts.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    dt = datetime.fromisoformat(cleaned)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def normalize_k8s_username(username: str, prefixes: list[str]) -> str:
    raw = username.strip()
    for p in prefixes:
        if p and raw.startswith(p):
            raw = raw[len(p) :]
            break
    if raw.startswith("oidc:"):
        raw = raw[5:]
    return raw.lower()


def is_sensitive_k8s_event(ev: K8sAuditEvent) -> bool:
    if (ev.resource, ev.subresource, ev.verb) in SENSITIVE_K8S_ACTIONS:
        return True
    if ev.resource == "pods" and ev.verb == "create":
        if ev.request_object_summary.get("privileged") or ev.request_object_summary.get("hostPID"):
            return True
    return False


def _inc_id(rule_id: str, subject: str, cluster: str, first_seen: str) -> str:
    h = hashlib.sha256(f"{rule_id}|{subject}|{cluster}|{first_seen}".encode("utf-8")).hexdigest()[:8]
    return f"INC-{h.upper()}"


def _okta_timeline_item(ev: OktaLogEvent) -> dict[str, Any]:
    return {
        "layer": "okta",
        "timestamp": ev.published,
        "event_type": ev.event_type,
        "actor": ev.actor_email,
        "target": ev.target_email or ev.target_group or ev.target_app,
        "outcome": ev.outcome,
        "ip": ev.client_ip,
        "summary": ev.display_message or ev.event_type,
    }


def _k8s_timeline_item(ev: K8sAuditEvent) -> dict[str, Any]:
    res = f"{ev.resource}/{ev.subresource}" if ev.subresource else ev.resource
    target = f"{ev.namespace}/{ev.object_name}" if ev.namespace else ev.object_name
    return {
        "layer": "kubernetes",
        "timestamp": ev.timestamp,
        "event_type": f"{ev.verb} {res}",
        "actor": ev.username,
        "target": target or res,
        "outcome": f"HTTP {ev.response_code}",
        "ip": ev.source_ip,
        "summary": f"{ev.cluster}: {ev.verb} {res} ({target or 'cluster'}) -> {ev.response_code}",
    }


def correlate_logs(
    okta_logs: list[OktaLogEvent],
    k8s_logs: list[K8sAuditEvent],
    users: list[OktaUser],
    clusters: list[K8sOidcClusterConfig],
    window_minutes: int = 30,
) -> list[CorrelatedIncident]:
    """Correlate Okta System Log events with Kubernetes Audit Log events."""
    window_sec = window_minutes * 60
    prefixes = sorted({c.username_prefix for c in clusters if c.username_prefix}, key=len, reverse=True)
    user_by_email = {u.email.lower(): u for u in users}

    okta_sorted = sorted(okta_logs, key=lambda e: e.published)
    k8s_sorted = sorted(k8s_logs, key=lambda e: e.timestamp)

    incidents: list[CorrelatedIncident] = []
    seen_keys: set[tuple[str, str, str]] = set()

    # Pre-index sensitive K8s events by normalized email
    k8s_by_user: dict[str, list[tuple[datetime, K8sAuditEvent]]] = {}
    for kev in k8s_sorted:
        norm = normalize_k8s_username(kev.username, prefixes)
        try:
            kts = parse_ts(kev.timestamp)
        except ValueError:
            continue
        k8s_by_user.setdefault(norm, []).append((kts, kev))

    # Rule CB-CORR-001: MFA Fatigue + Group/Privilege Grant -> K8s Sensitive Action
    push_events_by_user: dict[str, list[tuple[datetime, OktaLogEvent]]] = {}
    grant_events_by_user: dict[str, list[tuple[datetime, OktaLogEvent]]] = {}
    factor_events_by_user: dict[str, list[tuple[datetime, OktaLogEvent]]] = {}
    suspend_events_by_user: dict[str, list[tuple[datetime, OktaLogEvent]]] = {}
    policy_events: list[tuple[datetime, OktaLogEvent]] = []

    for oev in okta_sorted:
        try:
            ots = parse_ts(oev.published)
        except ValueError:
            continue
        subj = (oev.target_email or oev.actor_email).lower()
        if oev.event_type in {
            "system.push.send_factor_verify_push",
            "user.mfa.okta_verify.deny_push",
            "user.authentication.auth_via_mfa",
        }:
            push_events_by_user.setdefault(subj, []).append((ots, oev))
        if oev.event_type in {"group.user_membership.add", "user.account.privilege.grant"}:
            grant_events_by_user.setdefault(subj, []).append((ots, oev))
        if oev.event_type == "user.mfa.factor.activate":
            factor_events_by_user.setdefault(subj, []).append((ots, oev))
        if oev.event_type in {"user.lifecycle.suspend", "user.lifecycle.deactivate"}:
            suspend_events_by_user.setdefault(subj, []).append((ots, oev))
        if oev.event_type in {"oauth2.as.claim.update", "application.policy.sign_on.update"}:
            policy_events.append((ots, oev))

    # Evaluate CB-CORR-001 (MFA fatigue -> K8s sensitive action, optionally with group add)
    for subj, pushes in push_events_by_user.items():
        deny_or_push = [
            (ts, ev)
            for ts, ev in pushes
            if ev.event_type in {"system.push.send_factor_verify_push", "user.mfa.okta_verify.deny_push"}
        ]
        if len(deny_or_push) < 3:
            continue
        first_push_ts = deny_or_push[0][0]
        last_push_ts = deny_or_push[-1][0]
        matching_k8s = [
            (kts, kev)
            for kts, kev in k8s_by_user.get(subj, [])
            if is_sensitive_k8s_event(kev) and 0 <= (kts - first_push_ts).total_seconds() <= window_sec
        ]
        if not matching_k8s:
            continue
        matching_grants = [
            (gts, gev)
            for gts, gev in grant_events_by_user.get(subj, [])
            if -300 <= (gts - first_push_ts).total_seconds() <= window_sec
        ]
        cluster = matching_k8s[0][1].cluster
        key = ("CB-CORR-001", subj, cluster)
        if key in seen_keys:
            continue
        seen_keys.add(key)

        timeline_pairs: list[tuple[datetime, dict[str, Any]]] = []
        for ts, ev in deny_or_push:
            timeline_pairs.append((ts, _okta_timeline_item(ev)))
        for ts, ev in matching_grants:
            timeline_pairs.append((ts, _okta_timeline_item(ev)))
        for ts, ev in matching_k8s:
            timeline_pairs.append((ts, _k8s_timeline_item(ev)))
        timeline_pairs.sort(key=lambda x: x[0])

        first_seen = timeline_pairs[0][1]["timestamp"]
        last_seen = timeline_pairs[-1][1]["timestamp"]
        span = int((timeline_pairs[-1][0] - timeline_pairs[0][0]).total_seconds())
        incidents.append(
            CorrelatedIncident(
                id=_inc_id("CB-CORR-001", subj, cluster, first_seen),
                rule_id="CB-CORR-001",
                title=f"MFA fatigue attack followed by Kubernetes container access ({subj})",
                severity="critical",
                actor_email=matching_grants[0][1].actor_email if matching_grants else subj,
                target_email=subj,
                cluster=cluster,
                first_seen=first_seen,
                last_seen=last_seen,
                window_seconds=span,
                mitre_techniques=["T1621", "T1098", "T1609", "T1552.007"],
                summary=(
                    f"{len(deny_or_push)} Okta MFA push/deny events for {subj}"
                    + (f" and {len(matching_grants)} group/privilege grant(s)" if matching_grants else "")
                    + f" were followed within {max(1, span // 60)} min by {len(matching_k8s)} sensitive Kubernetes API call(s) on {cluster}."
                ),
                timeline=[item for _, item in timeline_pairs],
                recommended_actions=[
                    f"Clear active Okta sessions for {subj} and suspend the account until verified.",
                    f"Rotate Kubernetes secrets read in {cluster} and inspect pods targeted by exec/attach.",
                    "Replace Okta Verify Push with FIDO2/WebAuthn passkeys for all Kubernetes OIDC groups.",
                ],
            )
        )

    # Evaluate CB-CORR-002 (Okta group/privilege grant -> K8s exec/escalation without MFA fatigue already covering it)
    for subj, grants in grant_events_by_user.items():
        for gts, gev in grants:
            matching_k8s = [
                (kts, kev)
                for kts, kev in k8s_by_user.get(subj, [])
                if is_sensitive_k8s_event(kev) and 0 <= (kts - gts).total_seconds() <= window_sec
            ]
            if not matching_k8s:
                continue
            cluster = matching_k8s[0][1].cluster
            if ("CB-CORR-001", subj, cluster) in seen_keys:
                continue
            key = ("CB-CORR-002", subj, cluster)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            timeline_pairs = [(gts, _okta_timeline_item(gev))] + [
                (kts, _k8s_timeline_item(kev)) for kts, kev in matching_k8s
            ]
            timeline_pairs.sort(key=lambda x: x[0])
            first_seen = timeline_pairs[0][1]["timestamp"]
            last_seen = timeline_pairs[-1][1]["timestamp"]
            span = int((timeline_pairs[-1][0] - timeline_pairs[0][0]).total_seconds())
            incidents.append(
                CorrelatedIncident(
                    id=_inc_id("CB-CORR-002", subj, cluster, first_seen),
                    rule_id="CB-CORR-002",
                    title=f"Okta privilege/group grant followed by Kubernetes sensitive action ({subj})",
                    severity="critical",
                    actor_email=gev.actor_email,
                    target_email=subj,
                    cluster=cluster,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    window_seconds=span,
                    mitre_techniques=["T1098", "T1609", "T1611"],
                    summary=(
                        f"{gev.actor_email} triggered {gev.event_type} for {subj} "
                        f"({gev.target_group or 'privileged role'}), followed {max(1, span // 60)} min later by "
                        f"{len(matching_k8s)} sensitive Kubernetes call(s) on {cluster}."
                    ),
                    timeline=[item for _, item in timeline_pairs],
                    recommended_actions=[
                        f"Verify change ticket for {gev.actor_email} adding {subj} to {gev.target_group or 'privileged role'}.",
                        f"Audit pods and RBAC objects modified on {cluster}.",
                    ],
                )
            )

    # Evaluate CB-CORR-003 (New MFA factor enrolled -> immediate sensitive K8s access)
    for subj, factors in factor_events_by_user.items():
        for fts, fev in factors:
            matching_k8s = [
                (kts, kev)
                for kts, kev in k8s_by_user.get(subj, [])
                if is_sensitive_k8s_event(kev) and 0 <= (kts - fts).total_seconds() <= window_sec
            ]
            if not matching_k8s:
                continue
            cluster = matching_k8s[0][1].cluster
            key = ("CB-CORR-003", subj, cluster)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            timeline_pairs = [(fts, _okta_timeline_item(fev))] + [
                (kts, _k8s_timeline_item(kev)) for kts, kev in matching_k8s
            ]
            timeline_pairs.sort(key=lambda x: x[0])
            first_seen = timeline_pairs[0][1]["timestamp"]
            last_seen = timeline_pairs[-1][1]["timestamp"]
            span = int((timeline_pairs[-1][0] - timeline_pairs[0][0]).total_seconds())
            incidents.append(
                CorrelatedIncident(
                    id=_inc_id("CB-CORR-003", subj, cluster, first_seen),
                    rule_id="CB-CORR-003",
                    title=f"New Okta MFA factor activation followed by cluster secret/exec access ({subj})",
                    severity="high",
                    actor_email=fev.actor_email,
                    target_email=subj,
                    cluster=cluster,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    window_seconds=span,
                    mitre_techniques=["T1098.005", "T1552.007"],
                    summary=(
                        f"A new MFA factor was activated for {subj} from {fev.client_ip or 'unknown IP'}, "
                        f"followed {max(1, span // 60)} min later by {len(matching_k8s)} sensitive Kubernetes operation(s) on {cluster}."
                    ),
                    timeline=[item for _, item in timeline_pairs],
                    recommended_actions=[
                        f"Confirm with {subj} out-of-band that the new MFA factor enrollment was legitimate.",
                        "Revoke the newly enrolled factor and rotate accessed Kubernetes secrets if unauthorized.",
                    ],
                )
            )

    # Evaluate CB-CORR-004 (OIDC claim/policy widening -> sensitive K8s activity)
    for pts, pev in policy_events:
        matching_k8s: list[tuple[datetime, K8sAuditEvent]] = []
        for kev_list in k8s_by_user.values():
            for kts, kev in kev_list:
                if is_sensitive_k8s_event(kev) and 0 <= (kts - pts).total_seconds() <= window_sec:
                    matching_k8s.append((kts, kev))
        if not matching_k8s:
            continue
        matching_k8s.sort(key=lambda x: x[0])
        cluster = matching_k8s[0][1].cluster
        key = ("CB-CORR-004", pev.actor_email.lower(), cluster)
        if key in seen_keys:
            continue
        seen_keys.add(key)

        timeline_pairs = [(pts, _okta_timeline_item(pev))] + [
            (kts, _k8s_timeline_item(kev)) for kts, kev in matching_k8s[:5]
        ]
        timeline_pairs.sort(key=lambda x: x[0])
        first_seen = timeline_pairs[0][1]["timestamp"]
        last_seen = timeline_pairs[-1][1]["timestamp"]
        span = int((timeline_pairs[-1][0] - timeline_pairs[0][0]).total_seconds())
        incidents.append(
            CorrelatedIncident(
                id=_inc_id("CB-CORR-004", pev.actor_email, cluster, first_seen),
                rule_id="CB-CORR-004",
                title=f"Okta OIDC claim/policy change followed by privileged cluster activity",
                severity="high",
                actor_email=pev.actor_email,
                target_email=pev.target_app or "Kubernetes OIDC",
                cluster=cluster,
                first_seen=first_seen,
                last_seen=last_seen,
                window_seconds=span,
                mitre_techniques=["T1556", "T1078.004"],
                summary=(
                    f"{pev.actor_email} modified Okta OIDC/sign-on policy ({pev.event_type}), "
                    f"followed within {max(1, span // 60)} min by {len(matching_k8s)} sensitive Kubernetes event(s) on {cluster}."
                ),
                timeline=[item for _, item in timeline_pairs],
                recommended_actions=[
                    "Revert unauthorized OIDC groups claim filter or sign-on policy changes in Okta.",
                    "Require dual-control approval for Okta Authorization Server claim edits.",
                ],
            )
        )

    # Evaluate CB-CORR-005 (Suspended/deprovisioned user still active in K8s audit log)
    for norm_email, kev_list in k8s_by_user.items():
        user = user_by_email.get(norm_email)
        suspends = suspend_events_by_user.get(norm_email, [])
        is_inactive = bool(user and user.status.upper() in {"SUSPENDED", "DEPROVISIONED", "LOCKED_OUT"})
        if not is_inactive and not suspends:
            continue
        post_events = []
        if suspends:
            s_ts = suspends[0][0]
            post_events = [(kts, kev) for kts, kev in kev_list if kts >= s_ts]
        else:
            post_events = list(kev_list)
        if not post_events:
            continue
        cluster = post_events[0][1].cluster
        key = ("CB-CORR-005", norm_email, cluster)
        if key in seen_keys:
            continue
        seen_keys.add(key)

        timeline_pairs = [(ts, _okta_timeline_item(ev)) for ts, ev in suspends] + [
            (kts, _k8s_timeline_item(kev)) for kts, kev in post_events
        ]
        timeline_pairs.sort(key=lambda x: x[0])
        first_seen = timeline_pairs[0][1]["timestamp"]
        last_seen = timeline_pairs[-1][1]["timestamp"]
        span = int((timeline_pairs[-1][0] - timeline_pairs[0][0]).total_seconds())
        incidents.append(
            CorrelatedIncident(
                id=_inc_id("CB-CORR-005", norm_email, cluster, first_seen),
                rule_id="CB-CORR-005",
                title=f"Suspended Okta user retained active Kubernetes session ({norm_email})",
                severity="high",
                actor_email=norm_email,
                target_email=norm_email,
                cluster=cluster,
                first_seen=first_seen,
                last_seen=last_seen,
                window_seconds=span,
                mitre_techniques=["T1078.004", "T1550.001"],
                summary=(
                    f"{norm_email} is {user.status if user else 'SUSPENDED'} in Okta, yet executed "
                    f"{len(post_events)} Kubernetes API request(s) on {cluster} using a lingering OIDC token or binding."
                ),
                timeline=[item for _, item in timeline_pairs],
                recommended_actions=[
                    f"Remove any direct User RoleBindings/ClusterRoleBindings for {norm_email} on {cluster}.",
                    "Shorten Okta OIDC ID token lifetimes to 15-30 minutes so suspended users lose cluster access rapidly.",
                ],
            )
        )

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    incidents.sort(key=lambda i: (sev_rank.get(i.severity, 9), i.first_seen))
    return incidents
