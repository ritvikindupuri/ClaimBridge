"""Kubernetes RBAC, OIDC apiserver flag, and audit.k8s.io/v1 log parser."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from .models import (
    K8sAuditEvent,
    K8sOidcClusterConfig,
    K8sPolicyRule,
    K8sRole,
    K8sRoleBinding,
    K8sSubject,
)


def parse_apiserver_oidc_flags(
    command_args: list[str],
    cluster_name: str,
    environment: str = "production",
) -> K8sOidcClusterConfig:
    """Extract --oidc-* flags from a kube-apiserver command/args list."""
    flags: dict[str, str] = {}
    for arg in command_args:
        if isinstance(arg, str) and arg.startswith("--oidc-") and "=" in arg:
            k, v = arg.split("=", 1)
            flags[k] = v.strip()

    return K8sOidcClusterConfig(
        cluster_name=cluster_name,
        environment=environment,
        issuer_url=flags.get("--oidc-issuer-url", ""),
        client_id=flags.get("--oidc-client-id", ""),
        username_claim=flags.get("--oidc-username-claim", "sub"),
        username_prefix=flags.get("--oidc-username-prefix", ""),
        groups_claim=flags.get("--oidc-groups-claim", "groups"),
        groups_prefix=flags.get("--oidc-groups-prefix", ""),
    )


def _parse_manifest_doc(
    doc: dict[str, Any],
    cluster: str,
    environment: str,
    clusters: list[K8sOidcClusterConfig],
    roles: list[K8sRole],
    bindings: list[K8sRoleBinding],
) -> None:
    if not isinstance(doc, dict):
        return
    kind = str(doc.get("kind") or "")
    meta = doc.get("metadata") or {}
    name = str(meta.get("name") or "")
    namespace = str(meta.get("namespace") or "")

    if kind == "List":
        for item in doc.get("items") or []:
            _parse_manifest_doc(item, cluster, environment, clusters, roles, bindings)
        return

    if kind in {"ClusterRole", "Role"}:
        rules: list[K8sPolicyRule] = []
        for r in doc.get("rules") or []:
            if not isinstance(r, dict):
                continue
            rules.append(
                K8sPolicyRule(
                    api_groups=[str(x) for x in (r.get("apiGroups") or [])],
                    resources=[str(x) for x in (r.get("resources") or [])],
                    verbs=[str(x) for x in (r.get("verbs") or [])],
                    resource_names=[str(x) for x in (r.get("resourceNames") or [])],
                )
            )
        roles.append(
            K8sRole(
                cluster=cluster,
                kind=kind,
                name=name,
                namespace=namespace if kind == "Role" else "",
                rules=rules,
            )
        )
        return

    if kind in {"ClusterRoleBinding", "RoleBinding"}:
        role_ref = doc.get("roleRef") or {}
        subjects: list[K8sSubject] = []
        for s in doc.get("subjects") or []:
            if not isinstance(s, dict):
                continue
            subjects.append(
                K8sSubject(
                    kind=str(s.get("kind") or ""),
                    name=str(s.get("name") or ""),
                    namespace=str(s.get("namespace") or ""),
                )
            )
        bindings.append(
            K8sRoleBinding(
                cluster=cluster,
                kind=kind,
                name=name,
                namespace=namespace if kind == "RoleBinding" else "",
                role_ref_kind=str(role_ref.get("kind") or "ClusterRole"),
                role_ref_name=str(role_ref.get("name") or ""),
                subjects=subjects,
            )
        )
        return

    # Support kube-apiserver static Pod manifests carrying --oidc-* flags
    if kind == "Pod" and "kube-apiserver" in name:
        containers = (doc.get("spec") or {}).get("containers") or []
        for c in containers:
            args = list(c.get("command") or []) + list(c.get("args") or [])
            if any(isinstance(a, str) and a.startswith("--oidc-") for a in args):
                clusters.append(parse_apiserver_oidc_flags(args, cluster, environment))
                break


def load_k8s_manifests(
    path: Path,
    cluster: str = "prod-us-east-1",
    environment: str = "production",
) -> tuple[list[K8sOidcClusterConfig], list[K8sRole], list[K8sRoleBinding]]:
    """Load Kubernetes RBAC manifests and optional kube-apiserver OIDC config from a file or directory."""
    clusters: list[K8sOidcClusterConfig] = []
    roles: list[K8sRole] = []
    bindings: list[K8sRoleBinding] = []

    files: list[Path]
    if path.is_dir():
        files = sorted(
            p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in {".yaml", ".yml", ".json"}
        )
    else:
        files = [path]

    for fp in files:
        raw_text = fp.read_text(encoding="utf-8")
        if fp.suffix.lower() == ".json":
            parsed = json.loads(raw_text)
            if isinstance(parsed, dict) and ("roles" in parsed or "bindings" in parsed or "clusters" in parsed):
                for c in parsed.get("clusters") or []:
                    clusters.append(K8sOidcClusterConfig(**c))
                for r in parsed.get("roles") or []:
                    rules = [K8sPolicyRule(**pr) for pr in (r.get("rules") or [])]
                    roles.append(
                        K8sRole(
                            cluster=str(r.get("cluster") or cluster),
                            kind=str(r.get("kind") or "ClusterRole"),
                            name=str(r.get("name") or ""),
                            namespace=str(r.get("namespace") or ""),
                            rules=rules,
                        )
                    )
                for b in parsed.get("bindings") or []:
                    subjects = [K8sSubject(**s) for s in (b.get("subjects") or [])]
                    bindings.append(
                        K8sRoleBinding(
                            cluster=str(b.get("cluster") or cluster),
                            kind=str(b.get("kind") or "ClusterRoleBinding"),
                            name=str(b.get("name") or ""),
                            namespace=str(b.get("namespace") or ""),
                            role_ref_kind=str(b.get("role_ref_kind") or "ClusterRole"),
                            role_ref_name=str(b.get("role_ref_name") or ""),
                            subjects=subjects,
                        )
                    )
            elif isinstance(parsed, list):
                for item in parsed:
                    _parse_manifest_doc(item, cluster, environment, clusters, roles, bindings)
            else:
                _parse_manifest_doc(parsed, cluster, environment, clusters, roles, bindings)
        else:
            for doc in yaml.safe_load_all(raw_text):
                if doc:
                    _parse_manifest_doc(doc, cluster, environment, clusters, roles, bindings)

    return clusters, roles, bindings


def parse_k8s_audit_event(raw: dict[str, Any], default_cluster: str = "prod-us-east-1") -> K8sAuditEvent:
    """Parse either an official audit.k8s.io/v1 Event JSON object or a normalized ClaimBridge event."""
    if "auditID" in raw or "objectRef" in raw:
        user = raw.get("user") or {}
        # Impersonated requests (kubectl --as/--as-group, or service-account impersonation)
        # record the impersonator in "user" and the effective identity in "impersonatedUser".
        # Authorization is decided for the effective identity, so attribute the event to it.
        impersonated = raw.get("impersonatedUser")
        if isinstance(impersonated, dict) and impersonated.get("username"):
            user = impersonated
        obj = raw.get("objectRef") or {}
        resp = raw.get("responseStatus") or {}
        source_ips = raw.get("sourceIPs") or []
        req_obj = raw.get("requestObject") or {}

        req_summary: dict[str, Any] = {}
        if isinstance(req_obj, dict):
            req_summary["kind"] = req_obj.get("kind", "")
            spec = req_obj.get("spec") or {}
            if isinstance(spec, dict):
                containers = spec.get("containers") or []
                privileged = any(
                    bool(((c.get("securityContext") or {}).get("privileged")))
                    for c in containers
                    if isinstance(c, dict)
                )
                host_pid = bool(spec.get("hostPID"))
                host_net = bool(spec.get("hostNetwork"))
                if privileged or host_pid or host_net:
                    req_summary["privileged"] = privileged
                    req_summary["hostPID"] = host_pid
                    req_summary["hostNetwork"] = host_net

        return K8sAuditEvent(
            audit_id=str(raw.get("auditID") or ""),
            timestamp=str(raw.get("stageTimestamp") or raw.get("requestReceivedTimestamp") or ""),
            cluster=str(raw.get("cluster") or (raw.get("annotations") or {}).get("cluster") or default_cluster),
            username=str(user.get("username") or ""),
            groups=[str(g) for g in (user.get("groups") or [])],
            verb=str(raw.get("verb") or ""),
            resource=str(obj.get("resource") or ""),
            subresource=str(obj.get("subresource") or ""),
            namespace=str(obj.get("namespace") or ""),
            object_name=str(obj.get("name") or ""),
            response_code=int(resp.get("code") or 200),
            source_ip=str(source_ips[0] if source_ips else ""),
            user_agent=str(raw.get("userAgent") or ""),
            request_object_summary=req_summary,
        )

    return K8sAuditEvent(
        audit_id=str(raw.get("audit_id") or ""),
        timestamp=str(raw.get("timestamp") or ""),
        cluster=str(raw.get("cluster") or default_cluster),
        username=str(raw.get("username") or ""),
        groups=[str(g) for g in (raw.get("groups") or [])],
        verb=str(raw.get("verb") or ""),
        resource=str(raw.get("resource") or ""),
        subresource=str(raw.get("subresource") or ""),
        namespace=str(raw.get("namespace") or ""),
        object_name=str(raw.get("object_name") or ""),
        response_code=int(raw.get("response_code") or 200),
        source_ip=str(raw.get("source_ip") or ""),
        user_agent=str(raw.get("user_agent") or ""),
        request_object_summary=dict(raw.get("request_object_summary") or {}),
    )


def dedupe_audit_stages(raws: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep one record per auditID: long-running requests (exec, attach, watch) are logged
    at ResponseStarted and again at ResponseComplete (or Panic). Prefer the final stage."""
    final_ids = {
        str(r.get("auditID"))
        for r in raws
        if r.get("auditID") and str(r.get("stage") or "") in {"ResponseComplete", "Panic"}
    }
    out: list[dict[str, Any]] = []
    for r in raws:
        aid = str(r.get("auditID") or "")
        if aid and aid in final_ids and str(r.get("stage") or "") == "ResponseStarted":
            continue
        out.append(r)
    return out


def load_k8s_audit_logs(path: Path, default_cluster: str = "prod-us-east-1") -> list[K8sAuditEvent]:
    raws: list[dict[str, Any]] = []
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        raws = [item for item in json.loads(text) if isinstance(item, dict)]
    else:
        for line in text.splitlines():
            line = line.strip()
            if line:
                raws.append(json.loads(line))
    return [parse_k8s_audit_event(item, default_cluster=default_cluster) for item in dedupe_audit_stages(raws)]
