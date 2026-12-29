"""Workspace persistence and orchestration for ClaimBridge."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .audit import AuditTrail
from .correlator import correlate_logs
from .demo_data import build_meridian_demo_payload
from .detections import build_and_validate_detections
from .graph import analyze_access_paths
from .k8s_connector import load_k8s_audit_logs, load_k8s_manifests, parse_k8s_audit_event
from .models import (
    AccessPath,
    CorrelatedIncident,
    DetectionRule,
    K8sAuditEvent,
    K8sOidcClusterConfig,
    K8sPolicyRule,
    K8sRole,
    K8sRoleBinding,
    K8sSubject,
    OktaGroup,
    OktaGroupRule,
    OktaLogEvent,
    OktaOidcConfig,
    OktaUser,
    PostureFinding,
    to_dict,
)
from .okta_connector import OktaClient, load_okta_logs_jsonl, normalize_okta_snapshot


def default_workspace_dir() -> Path:
    env = os.environ.get("CLAIMBRIDGE_WORKSPACE", "").strip()
    if env:
        return Path(env).expanduser().resolve()
    return (Path.home() / ".claimbridge").resolve()


class Workspace:
    def __init__(self, root: Path | str | None = None) -> None:
        self.root = Path(root).expanduser().resolve() if root else default_workspace_dir()
        self.root.mkdir(parents=True, exist_ok=True)
        self.state_path = self.root / "state.json"
        self.audit = AuditTrail(self.root / "audit.jsonl")

        self.organization: str = "Unconfigured Workspace"
        self.updated_at: str = ""
        self.window_minutes: int = 30

        self.users: list[OktaUser] = []
        self.groups: list[OktaGroup] = []
        self.group_rules: list[OktaGroupRule] = []
        self.oidc_configs: list[OktaOidcConfig] = []
        self.okta_logs: list[OktaLogEvent] = []

        self.clusters: list[K8sOidcClusterConfig] = []
        self.roles: list[K8sRole] = []
        self.bindings: list[K8sRoleBinding] = []
        self.k8s_logs: list[K8sAuditEvent] = []

        self.access_paths: list[AccessPath] = []
        self.findings: list[PostureFinding] = []
        self.incidents: list[CorrelatedIncident] = []
        self.detections: list[DetectionRule] = []
        self.live_meta: dict[str, Any] = {}
        self.last_live_snapshot: dict[str, Any] | None = None

        if self.state_path.exists():
            self.load()

    def save(self) -> None:
        self.updated_at = datetime.now(timezone.utc).isoformat()
        payload = {
            "organization": self.organization,
            "updated_at": self.updated_at,
            "window_minutes": self.window_minutes,
            "live_meta": self.live_meta,
            "okta": {
                "users": to_dict(self.users),
                "groups": to_dict(self.groups),
                "group_rules": to_dict(self.group_rules),
                "oidc_configs": to_dict(self.oidc_configs),
                "logs": to_dict(self.okta_logs),
            },
            "kubernetes": {
                "clusters": to_dict(self.clusters),
                "roles": to_dict(self.roles),
                "bindings": to_dict(self.bindings),
                "audit_logs": to_dict(self.k8s_logs),
            },
            "analysis": {
                "access_paths": to_dict(self.access_paths),
                "findings": to_dict(self.findings),
                "incidents": to_dict(self.incidents),
                "detections": to_dict(self.detections),
            },
        }
        tmp = self.state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp.replace(self.state_path)

    def load(self) -> None:
        data = json.loads(self.state_path.read_text(encoding="utf-8"))
        self.organization = str(data.get("organization") or "Workspace")
        self.updated_at = str(data.get("updated_at") or "")
        self.window_minutes = int(data.get("window_minutes") or 30)
        self.live_meta = dict(data.get("live_meta") or {})

        okta = data.get("okta") or {}
        self.users, self.groups, self.group_rules, self.oidc_configs, self.okta_logs = normalize_okta_snapshot(okta)

        k8s = data.get("kubernetes") or {}
        self.clusters = [K8sOidcClusterConfig(**c) for c in (k8s.get("clusters") or [])]
        self.roles = [
            K8sRole(
                cluster=r["cluster"],
                kind=r["kind"],
                name=r["name"],
                namespace=r.get("namespace", ""),
                rules=[K8sPolicyRule(**pr) for pr in (r.get("rules") or [])],
            )
            for r in (k8s.get("roles") or [])
        ]
        self.bindings = [
            K8sRoleBinding(
                cluster=b["cluster"],
                kind=b["kind"],
                name=b["name"],
                namespace=b.get("namespace", ""),
                role_ref_kind=b.get("role_ref_kind", "ClusterRole"),
                role_ref_name=b.get("role_ref_name", ""),
                subjects=[K8sSubject(**s) for s in (b.get("subjects") or [])],
            )
            for b in (k8s.get("bindings") or [])
        ]
        self.k8s_logs = [parse_k8s_audit_event(ev) for ev in (k8s.get("audit_logs") or [])]

        analysis = data.get("analysis") or {}
        self.access_paths = [AccessPath(**p) for p in (analysis.get("access_paths") or [])]
        self.findings = [PostureFinding(**f) for f in (analysis.get("findings") or [])]
        self.incidents = [CorrelatedIncident(**i) for i in (analysis.get("incidents") or [])]
        self.detections = [DetectionRule(**d) for d in (analysis.get("detections") or [])]

    def load_demo(self) -> dict[str, Any]:
        payload = build_meridian_demo_payload()
        self.organization = payload["organization"]
        self.users, self.groups, self.group_rules, self.oidc_configs, self.okta_logs = normalize_okta_snapshot(
            payload["okta"]
        )
        k8s = payload["kubernetes"]
        self.clusters = [K8sOidcClusterConfig(**c) for c in k8s["clusters"]]
        self.roles = [
            K8sRole(
                cluster=r["cluster"],
                kind=r["kind"],
                name=r["name"],
                namespace=r.get("namespace", ""),
                rules=[K8sPolicyRule(**pr) for pr in r.get("rules", [])],
            )
            for r in k8s["roles"]
        ]
        self.bindings = [
            K8sRoleBinding(
                cluster=b["cluster"],
                kind=b["kind"],
                name=b["name"],
                namespace=b.get("namespace", ""),
                role_ref_kind=b["role_ref_kind"],
                role_ref_name=b["role_ref_name"],
                subjects=[K8sSubject(**s) for s in b.get("subjects", [])],
            )
            for b in k8s["bindings"]
        ]
        self.k8s_logs = [parse_k8s_audit_event(ev) for ev in k8s["audit_logs"]]
        self.audit.append(
            "demo.load",
            {"organization": self.organization, "users": len(self.users), "clusters": len(self.clusters)},
        )
        self.incidents = []
        self.findings = []
        return self.run_full_audit()

    def ingest_okta_snapshot(self, path: Path) -> dict[str, Any]:
        raw = json.loads(path.read_text(encoding="utf-8"))
        users, groups, rules, oidc, logs = normalize_okta_snapshot(raw)
        if users:
            self.users = users
        if groups:
            self.groups = groups
        if rules:
            self.group_rules = rules
        if oidc:
            self.oidc_configs = oidc
        if logs:
            self.okta_logs = logs
        self.audit.append(
            "okta.ingest_file",
            {"file": str(path), "users": len(users), "groups": len(groups), "logs": len(logs)},
        )
        self.save()
        return {"users": len(users), "groups": len(groups), "group_rules": len(rules), "oidc_configs": len(oidc), "logs": len(logs)}

    def ingest_okta_logs(self, path: Path) -> int:
        events = load_okta_logs_jsonl(path)
        self.okta_logs.extend(events)
        self.audit.append("okta.ingest_logs", {"file": str(path), "events": len(events)})
        self.save()
        return len(events)

    def ingest_okta_live(self, org_url: str | None = None, api_token: str | None = None, since: str | None = None) -> dict[str, Any]:
        client = OktaClient(org_url=org_url, api_token=api_token)
        snapshot = client.fetch_snapshot(since=since)
        self.last_live_snapshot = snapshot
        users, groups, rules, oidc, logs = normalize_okta_snapshot(snapshot)
        self.users = users
        self.groups = groups
        self.group_rules = rules
        if oidc:
            self.oidc_configs = oidc
        self.okta_logs = logs
        host = client.org_url.split("://", 1)[-1]
        subdomain = host.split(".", 1)[0] if host else "okta"
        self.organization = f"Live: {subdomain}" if subdomain else client.org_url
        self.live_meta = {
            "source": "okta_live_api",
            "org_url": client.org_url,
            "pulled_at": snapshot.get("pulled_at", ""),
            "since": since or "",
            "api_calls": snapshot.get("api_calls", 0),
            "warnings": snapshot.get("warnings", []),
            "users": len(users),
            "groups": len(groups),
            "apps": len(snapshot.get("raw_apps") or []),
            "oidc_apps": len(oidc),
            "logs": len(logs),
        }
        self.audit.append(
            "okta.ingest_live",
            {"org_url": client.org_url, "users": len(users), "groups": len(groups), "logs": len(logs), "api_calls": snapshot.get("api_calls", 0)},
        )
        self.save()
        return {
            "organization": self.organization,
            "org_url": client.org_url,
            "api_calls": snapshot.get("api_calls", 0),
            "users": len(users),
            "groups": len(groups),
            "group_rules": len(rules),
            "apps": len(snapshot.get("raw_apps") or []),
            "oidc_configs": len(oidc),
            "logs": len(logs),
            "warnings": snapshot.get("warnings", []),
        }

    def ingest_k8s_manifests(self, path: Path, cluster: str = "prod-us-east-1", environment: str = "production") -> dict[str, Any]:
        clusters, roles, bindings = load_k8s_manifests(path, cluster=cluster, environment=environment)
        existing_clusters = {c.cluster_name: c for c in self.clusters}
        for c in clusters:
            existing_clusters[c.cluster_name] = c
        if cluster not in existing_clusters:
            existing_clusters[cluster] = K8sOidcClusterConfig(cluster_name=cluster, environment=environment)
        self.clusters = list(existing_clusters.values())
        self.roles.extend(roles)
        self.bindings.extend(bindings)
        self.audit.append(
            "k8s.ingest_manifests",
            {"file": str(path), "cluster": cluster, "roles": len(roles), "bindings": len(bindings)},
        )
        self.save()
        return {"clusters": len(self.clusters), "roles_added": len(roles), "bindings_added": len(bindings)}

    def ingest_k8s_audit(self, path: Path, cluster: str = "prod-us-east-1") -> int:
        events = load_k8s_audit_logs(path, default_cluster=cluster)
        self.k8s_logs.extend(events)
        self.audit.append("k8s.ingest_audit", {"file": str(path), "cluster": cluster, "events": len(events)})
        self.save()
        return len(events)

    def run_full_audit(self, window_minutes: int | None = None) -> dict[str, Any]:
        if window_minutes is not None:
            self.window_minutes = window_minutes
        self.access_paths, findings = analyze_access_paths(
            self.users,
            self.groups,
            self.group_rules,
            self.oidc_configs,
            self.clusters,
            self.roles,
            self.bindings,
        )
        previous_findings = {f.id: f for f in self.findings}
        current_ids = {f.id for f in findings}
        for f in findings:
            old = previous_findings.get(f.id)
            if old is not None:
                if old.status == "resolved":
                    self.audit.append("finding.reopened", {"id": f.id, "reason": "condition_present"})
                else:
                    f.verification = old.verification
        findings.extend(f for f in self.findings if f.id not in current_ids and f.status == "resolved")
        self.findings = findings
        incidents = correlate_logs(
            self.okta_logs,
            self.k8s_logs,
            self.users,
            self.clusters,
            window_minutes=self.window_minutes,
        )
        previous = {i.id: i for i in self.incidents}
        for inc in incidents:
            old = previous.get(inc.id)
            if old is None:
                continue
            old_events = {json.dumps(e, sort_keys=True) for e in old.timeline}
            has_new_events = any(json.dumps(e, sort_keys=True) not in old_events for e in inc.timeline)
            if has_new_events and old.status != "open":
                self.audit.append("incident.status", {"incident_id": inc.id, "previous_status": old.status, "status": "open", "reason": "new_events"})
            elif has_new_events:
                continue
            else:
                # Older workspaces may contain manually resolved incidents without verification.
                inc.status = old.status if old.status != "resolved" or old.verification.get("result") == "fixed" else "open"
                inc.verification = old.verification
        self.incidents = incidents
        self.detections = build_and_validate_detections()
        self.audit.append(
            "audit.run",
            {
                "access_paths": len(self.access_paths),
                "findings": len(self.findings),
                "incidents": len(self.incidents),
                "detections_validated": sum(1 for d in self.detections if d.validated),
            },
        )
        self.save()
        return self.summary()

    def update_incident_status(self, incident_id: str, status: str) -> CorrelatedIncident | None:
        if status == "resolved":
            raise ValueError("Incidents can only be resolved by verifying the fix against live Okta and Kubernetes")
        if status not in {"open", "acknowledged"}:
            raise ValueError("status must be open or acknowledged")
        for inc in self.incidents:
            if inc.id == incident_id:
                if inc.status != status:
                    previous = inc.status
                    inc.status = status
                    inc.verification = {}
                    self.audit.append("incident.status", {"incident_id": incident_id, "previous_status": previous, "status": status})
                    self.save()
                return inc
        return None

    def export_bundle(self, output_dir: Path) -> dict[str, Any]:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "summary.json").write_text(json.dumps(self.summary(), indent=2), encoding="utf-8")
        (output_dir / "access-paths.json").write_text(json.dumps(to_dict(self.access_paths), indent=2), encoding="utf-8")
        (output_dir / "findings.json").write_text(json.dumps(to_dict(self.findings), indent=2), encoding="utf-8")
        (output_dir / "incidents.json").write_text(json.dumps(to_dict(self.incidents), indent=2), encoding="utf-8")

        rules_dir = output_dir / "detections"
        rules_dir.mkdir(exist_ok=True)
        for rule in self.detections:
            if not rule.validated:
                continue
            (rules_dir / f"{rule.id}.sigma.yml").write_text(rule.sigma_yaml, encoding="utf-8")
            (rules_dir / f"{rule.id}.kql").write_text(rule.sentinel_kql + "\n", encoding="utf-8")
            (rules_dir / f"{rule.id}.spl").write_text(rule.splunk_spl + "\n", encoding="utf-8")

        rem_dir = output_dir / "remediations"
        rem_dir.mkdir(exist_ok=True)
        rem_count = 0
        for p in self.access_paths:
            if p.remediation_yaml:
                (rem_dir / f"{p.id}.yaml").write_text(p.remediation_yaml + "\n", encoding="utf-8")
                rem_count += 1

        self.audit.append("export.bundle", {"output_dir": str(output_dir), "remediations": rem_count})
        return {
            "output_dir": str(output_dir),
            "validated_rules_exported": sum(1 for r in self.detections if r.validated),
            "remediations_exported": rem_count,
        }

    def sigma_hits(self) -> list[dict[str, Any]]:
        from .detections import evaluate_workspace_sigma_hits

        return evaluate_workspace_sigma_hits(self.okta_logs, self.k8s_logs)

    def summary(self) -> dict[str, Any]:
        mfa_counts = {"phishing_resistant": 0, "push_or_totp": 0, "weak_sms_or_email": 0, "none": 0}
        for u in self.users:
            mfa_counts[u.mfa_posture] = mfa_counts.get(u.mfa_posture, 0) + 1

        cap_counts: dict[str, int] = {}
        for p in self.access_paths:
            for cap in p.capabilities:
                if cap != "read-only":
                    cap_counts[cap] = cap_counts.get(cap, 0) + 1

        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

        inc_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for i in self.incidents:
            inc_sev[i.severity] = inc_sev.get(i.severity, 0) + 1

        active_incidents = [i for i in self.incidents if i.status != "resolved"]
        active_findings = [f for f in self.findings if f.status != "resolved"]
        active_inc_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        active_find_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for i in active_incidents:
            active_inc_sev[i.severity] = active_inc_sev.get(i.severity, 0) + 1
        for f in active_findings:
            active_find_sev[f.severity] = active_find_sev.get(f.severity, 0) + 1

        cluster_risk: dict[str, dict[str, int]] = {}
        for c in self.clusters:
            cluster_risk[c.cluster_name] = {"paths": 0, "privileged_paths": 0, "findings": 0, "incidents": 0}
        for p in self.access_paths:
            row = cluster_risk.setdefault(p.cluster, {"paths": 0, "privileged_paths": 0, "findings": 0, "incidents": 0})
            row["paths"] += 1
            if p.risk_level in {"critical", "high"}:
                row["privileged_paths"] += 1
        for f in self.findings:
            if f.cluster in cluster_risk:
                cluster_risk[f.cluster]["findings"] += 1
        for i in self.incidents:
            if i.cluster in cluster_risk:
                cluster_risk[i.cluster]["incidents"] += 1
        for row in cluster_risk.values():
            row["unresolved_incidents"] = 0
            row["unresolved_findings"] = 0
        for i in active_incidents:
            if i.cluster in cluster_risk:
                cluster_risk[i.cluster]["unresolved_incidents"] += 1
        for f in active_findings:
            if f.cluster in cluster_risk:
                cluster_risk[f.cluster]["unresolved_findings"] += 1

        priv_users = {p.user_email for p in self.access_paths if p.risk_level in {"critical", "high"}}
        priv_without_fido = {
            p.user_email
            for p in self.access_paths
            if "no_phishing_resistant_mfa" in p.flags
        }

        return {
            "organization": self.organization,
            "updated_at": self.updated_at,
            "window_minutes": self.window_minutes,
            "counts": {
                "users": len(self.users),
                "groups": len(self.groups),
                "clusters": len(self.clusters),
                "okta_logs": len(self.okta_logs),
                "k8s_logs": len(self.k8s_logs),
                "access_paths": len(self.access_paths),
                "privileged_users": len(priv_users),
                "privileged_users_without_fido2": len(priv_without_fido),
                "findings": len(self.findings),
                "incidents": len(self.incidents),
                "unresolved_incidents": len(active_incidents),
                "resolved_incidents": len(self.incidents) - len(active_incidents),
                "unresolved_findings": len(active_findings),
                "resolved_findings": len(self.findings) - len(active_findings),
                "detections_total": len(self.detections),
                "detections_validated": sum(1 for d in self.detections if d.validated),
            },
            "mfa_posture": mfa_counts,
            "capabilities": dict(sorted(cap_counts.items(), key=lambda kv: -kv[1])),
            "findings_by_severity": sev_counts,
            "incidents_by_severity": inc_sev,
            "unresolved_incidents_by_severity": active_inc_sev,
            "unresolved_findings_by_severity": active_find_sev,
            "cluster_risk": cluster_risk,
            "audit_chain": self.audit.verify(),
            "live_meta": self.live_meta,
            "sigma_hits": self.sigma_hits(),
        }
