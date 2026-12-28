"""Access-Path Graph & Privilege Auditor for Okta -> OIDC -> Kubernetes RBAC."""

from __future__ import annotations

import hashlib
import re
from typing import Any

from .models import (
    AccessPath,
    K8sOidcClusterConfig,
    K8sPolicyRule,
    K8sRole,
    K8sRoleBinding,
    OktaGroup,
    OktaGroupRule,
    OktaOidcConfig,
    OktaUser,
    PostureFinding,
)


CAPABILITY_SEVERITY: dict[str, int] = {
    "cluster-admin": 95,
    "wildcard-access": 92,
    "rbac-escalate": 88,
    "impersonate": 86,
    "secrets:read": 82,
    "secrets:write": 84,
    "pods/exec": 80,
    "pods/attach": 78,
    "nodes/proxy": 82,
    "privileged-pod-create": 76,
    "workloads:write": 58,
    "read-only": 20,
}

PRIVILEGED_CAPABILITIES = {
    "cluster-admin",
    "wildcard-access",
    "rbac-escalate",
    "impersonate",
    "secrets:read",
    "secrets:write",
    "pods/exec",
    "pods/attach",
    "nodes/proxy",
    "privileged-pod-create",
}


def matches_oidc_group_filter(group_name: str, filter_type: str, filter_value: str) -> bool:
    ft = (filter_type or "REGEX").upper()
    fv = filter_value or ".*"
    if ft == "REGEX":
        try:
            return bool(re.search(fv, group_name))
        except re.error:
            return False
    if ft == "STARTS_WITH":
        return group_name.startswith(fv)
    if ft == "EQUALS":
        return group_name == fv
    if ft == "CONTAINS":
        return fv in group_name
    return False


def is_overly_broad_filter(filter_type: str, filter_value: str) -> bool:
    ft = (filter_type or "REGEX").upper()
    fv = (filter_value or "").strip()
    if ft == "REGEX" and fv in {".*", ".+", "^.*$", "^.+$", ""}:
        return True
    if ft == "STARTS_WITH" and fv in {"", "*"}:
        return True
    return False


def classify_role_capabilities(role_name: str, rules: list[K8sPolicyRule], is_cluster_scoped: bool) -> list[str]:
    """Identify dangerous container and cluster capabilities granted by a K8s Role/ClusterRole."""
    caps: set[str] = set()
    if role_name == "cluster-admin" and is_cluster_scoped:
        caps.add("cluster-admin")

    for rule in rules:
        resources = set(rule.resources)
        verbs = set(rule.verbs)
        has_all_verbs = "*" in verbs
        has_all_res = "*" in resources

        if has_all_res and has_all_verbs:
            caps.add("cluster-admin" if is_cluster_scoped else "wildcard-access")
            continue
        if has_all_res or has_all_verbs:
            if resources & {"pods", "secrets", "clusterrolebindings", "rolebindings", "*"}:
                caps.add("wildcard-access")

        if "pods/exec" in resources and (has_all_verbs or bool(verbs & {"create", "get"})):
            caps.add("pods/exec")
        if "pods/attach" in resources and (has_all_verbs or bool(verbs & {"create", "get"})):
            caps.add("pods/attach")
        if "nodes/proxy" in resources and (has_all_verbs or bool(verbs & {"create", "get"})):
            caps.add("nodes/proxy")
        if "secrets" in resources:
            if has_all_verbs or bool(verbs & {"get", "list", "watch"}):
                caps.add("secrets:read")
            if has_all_verbs or bool(verbs & {"create", "update", "patch", "delete"}):
                caps.add("secrets:write")
        if "pods" in resources and (has_all_verbs or bool(verbs & {"create", "update", "patch"})):
            caps.add("privileged-pod-create")
        if bool(verbs & {"impersonate"}) and (has_all_res or bool(resources & {"users", "groups", "serviceaccounts"})):
            caps.add("impersonate")
        if bool(verbs & {"bind", "escalate"}):
            caps.add("rbac-escalate")
        if bool(resources & {"clusterrolebindings", "rolebindings", "clusterroles", "roles"}) and (
            has_all_verbs or bool(verbs & {"create", "update", "patch"})
        ):
            caps.add("rbac-escalate")
        if bool(resources & {"deployments", "daemonsets", "statefulsets", "cronjobs"}) and (
            has_all_verbs or bool(verbs & {"create", "update", "patch"})
        ):
            caps.add("workloads:write")

    if not caps:
        caps.add("read-only")
    return sorted(caps, key=lambda c: -CAPABILITY_SEVERITY.get(c, 10))


def _make_id(prefix: str, *parts: str) -> str:
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:10]
    return f"{prefix}-{digest}"


def _build_remediation_yaml(binding: K8sRoleBinding, subject_name: str, caps: list[str]) -> str:
    if "cluster-admin" in caps or "wildcard-access" in caps:
        ns = binding.namespace or "app-prod"
        return (
            f"# Replace overly broad {binding.kind}/{binding.name} with namespace-scoped read/deploy RoleBinding\n"
            f"apiVersion: rbac.authorization.k8s.io/v1\n"
            f"kind: RoleBinding\n"
            f"metadata:\n"
            f"  name: {binding.name}-scoped\n"
            f"  namespace: {ns}\n"
            f"subjects:\n"
            f"- kind: Group\n"
            f"  name: {subject_name}\n"
            f"  apiGroup: rbac.authorization.k8s.io\n"
            f"roleRef:\n"
            f"  kind: ClusterRole\n"
            f"  name: view\n"
            f"  apiGroup: rbac.authorization.k8s.io"
        )
    if "pods/exec" in caps or "secrets:read" in caps:
        return (
            f"# Restrict {binding.role_ref_kind}/{binding.role_ref_name} by removing pods/exec and secrets access\n"
            f"apiVersion: rbac.authorization.k8s.io/v1\n"
            f"kind: {binding.role_ref_kind}\n"
            f"metadata:\n"
            f"  name: {binding.role_ref_name}-least-priv\n"
            f"rules:\n"
            f'- apiGroups: [""]\n'
            f'  resources: ["pods", "pods/log", "services", "events"]\n'
            f'  verbs: ["get", "list", "watch"]'
        )
    return ""


def _okta_recommendation(user: OktaUser, oidc: OktaOidcConfig | None, flags: list[str]) -> str:
    recs: list[str] = []
    if "stale_or_suspended_user" in flags:
        recs.append(f"Remove {user.email} ({user.status}) from Okta group and revoke active OIDC sessions.")
    if "no_phishing_resistant_mfa" in flags:
        recs.append(
            f"Require FIDO2/WebAuthn passkey in Okta Authentication Policy for {oidc.app_name if oidc else 'Kubernetes OIDC'}."
        )
    if "broad_oidc_group_filter" in flags and oidc:
        recs.append(
            f"Tighten Okta OIDC '{oidc.groups_claim_name}' claim filter on {oidc.app_name} from '{oidc.groups_claim_filter_value}' to '^k8s-'."
        )
    return " ".join(recs) if recs else "Review binding quarterly and keep FIDO2/WebAuthn MFA enforced."


def analyze_access_paths(
    users: list[OktaUser],
    groups: list[OktaGroup],
    group_rules: list[OktaGroupRule],
    oidc_configs: list[OktaOidcConfig],
    clusters: list[K8sOidcClusterConfig],
    roles: list[K8sRole],
    bindings: list[K8sRoleBinding],
) -> tuple[list[AccessPath], list[PostureFinding]]:
    """Build all Okta -> OIDC -> Kubernetes access paths and posture findings."""
    cluster_map = {c.cluster_name: c for c in clusters}
    role_map: dict[tuple[str, str, str, str], K8sRole] = {}
    for r in roles:
        role_map[(r.cluster, r.kind, r.namespace, r.name)] = r
        if r.kind == "ClusterRole":
            role_map[(r.cluster, "ClusterRole", "", r.name)] = r

    # Map group name -> rule name(s) that populate it
    group_to_rule: dict[str, str] = {}
    for rule in group_rules:
        if rule.status.upper() != "ACTIVE":
            continue
        for gname in rule.target_group_names:
            group_to_rule[gname] = rule.name

    # Ensure users have group memberships reflected from OktaGroup.members as well
    user_groups: dict[str, set[str]] = {u.email.lower(): set(u.groups) for u in users}
    for g in groups:
        for member in g.members:
            if member.lower() in user_groups:
                user_groups[member.lower()].add(g.name)

    # Map cluster -> OIDC config
    cluster_oidc: dict[str, OktaOidcConfig] = {}
    for c in clusters:
        for oc in oidc_configs:
            if c.cluster_name in oc.cluster_targets or (c.issuer_url and c.issuer_url == oc.issuer_url):
                cluster_oidc[c.cluster_name] = oc
                break
        if c.cluster_name not in cluster_oidc and oidc_configs:
            cluster_oidc[c.cluster_name] = oidc_configs[0]

    paths: list[AccessPath] = []
    findings: list[PostureFinding] = []
    seen_finding_keys: set[str] = set()

    # 1. Audit OIDC app / authorization server claim filters and token lifetimes
    for oc in oidc_configs:
        if is_overly_broad_filter(oc.groups_claim_filter_type, oc.groups_claim_filter_value):
            fid = _make_id("fnd", "broad_oidc_claim", oc.app_name, oc.issuer_url)
            findings.append(
                PostureFinding(
                    id=fid,
                    category="broad_oidc_claim",
                    severity="high",
                    title=f"Overly broad OIDC group-claim filter on {oc.app_name}",
                    description=(
                        f"Authorization server '{oc.auth_server_id}' emits '{oc.groups_claim_name}' using "
                        f"{oc.groups_claim_filter_type} '{oc.groups_claim_filter_value}', leaking unrelated Okta groups into Kubernetes ID tokens."
                    ),
                    cluster=", ".join(oc.cluster_targets) or "all",
                    subject=oc.app_name,
                    evidence={
                        "issuer_url": oc.issuer_url,
                        "groups_claim_name": oc.groups_claim_name,
                        "filter_type": oc.groups_claim_filter_type,
                        "filter_value": oc.groups_claim_filter_value,
                    },
                    remediation="Restrict the groups claim regex to '^k8s-' or '^platform-k8s-' so only dedicated cluster groups are emitted.",
                )
            )
        if oc.access_token_lifetime_minutes > 60 or oc.id_token_lifetime_minutes > 60:
            fid = _make_id("fnd", "token_lifetime", oc.app_name, oc.issuer_url)
            findings.append(
                PostureFinding(
                    id=fid,
                    category="token_lifetime",
                    severity="medium",
                    title=f"Long OIDC token lifetime on {oc.app_name}",
                    description=(
                        f"ID token lifetime is {oc.id_token_lifetime_minutes} min (access token {oc.access_token_lifetime_minutes} min). "
                        "Suspending a compromised user in Okta does not immediately invalidate active Kubernetes OIDC tokens."
                    ),
                    cluster=", ".join(oc.cluster_targets) or "all",
                    subject=oc.app_name,
                    evidence={
                        "id_token_lifetime_minutes": oc.id_token_lifetime_minutes,
                        "access_token_lifetime_minutes": oc.access_token_lifetime_minutes,
                    },
                    remediation="Reduce ID and access token lifetimes to 15-60 minutes for Kubernetes OIDC applications.",
                )
            )

    # 2. Traverse Okta Users -> Groups -> OIDC Claim -> K8s Bindings -> Roles -> Capabilities
    for binding in bindings:
        c_cfg = cluster_map.get(
            binding.cluster,
            K8sOidcClusterConfig(cluster_name=binding.cluster, environment="production"),
        )
        oc = cluster_oidc.get(binding.cluster)
        role = role_map.get(
            (binding.cluster, binding.role_ref_kind, binding.namespace if binding.role_ref_kind == "Role" else "", binding.role_ref_name)
        )
        rules = role.rules if role else []
        is_cluster_scoped = binding.kind == "ClusterRoleBinding"
        caps = classify_role_capabilities(binding.role_ref_name, rules, is_cluster_scoped)
        base_score = max((CAPABILITY_SEVERITY.get(cap, 20) for cap in caps), default=20)
        is_privileged = bool(set(caps) & PRIVILEGED_CAPABILITIES)

        for subj in binding.subjects:
            if subj.kind == "Group":
                expected_prefix = c_cfg.groups_prefix
                if expected_prefix and subj.name.startswith(expected_prefix):
                    okta_group_name = subj.name[len(expected_prefix) :]
                else:
                    okta_group_name = subj.name

                if oc and not matches_oidc_group_filter(
                    okta_group_name, oc.groups_claim_filter_type, oc.groups_claim_filter_value
                ):
                    continue

                matched_users = [u for u in users if okta_group_name in user_groups.get(u.email.lower(), set())]
                for u in matched_users:
                    flags: list[str] = []
                    score = base_score
                    if c_cfg.environment == "production":
                        score = min(100, score + 5)
                    if u.status.upper() != "ACTIVE":
                        flags.append("stale_or_suspended_user")
                        score = min(100, score + 12)
                    if is_privileged and not u.has_phishing_resistant_mfa:
                        flags.append("no_phishing_resistant_mfa")
                        score = min(100, score + 10)
                    if oc and is_overly_broad_filter(oc.groups_claim_filter_type, oc.groups_claim_filter_value):
                        flags.append("broad_oidc_group_filter")
                    if "cluster-admin" in caps and c_cfg.environment == "production":
                        flags.append("prod_cluster_admin")

                    risk_level = (
                        "critical" if score >= 88 else "high" if score >= 70 else "medium" if score >= 45 else "low"
                    )
                    pid = _make_id("path", u.email, okta_group_name, binding.cluster, binding.name, binding.role_ref_name)
                    remediation_yaml = _build_remediation_yaml(binding, subj.name, caps) if is_privileged else ""
                    paths.append(
                        AccessPath(
                            id=pid,
                            user_email=u.email,
                            user_name=u.display_name,
                            user_status=u.status,
                            mfa_posture=u.mfa_posture,
                            okta_group=okta_group_name,
                            group_rule=group_to_rule.get(okta_group_name, ""),
                            oidc_app=oc.app_name if oc else "Kubernetes OIDC",
                            oidc_claim_value=subj.name,
                            cluster=binding.cluster,
                            environment=c_cfg.environment,
                            binding_kind=binding.kind,
                            binding_name=binding.name,
                            namespace=binding.namespace or "*",
                            role_kind=binding.role_ref_kind,
                            role_name=binding.role_ref_name,
                            capabilities=caps,
                            risk_level=risk_level,
                            risk_score=score,
                            flags=flags,
                            remediation_yaml=remediation_yaml,
                            okta_recommendation=_okta_recommendation(u, oc, flags),
                        )
                    )

                    # Emit deduplicated posture findings
                    if "no_phishing_resistant_mfa" in flags:
                        fkey = f"mfa:{u.email}:{binding.cluster}"
                        if fkey not in seen_finding_keys:
                            seen_finding_keys.add(fkey)
                            findings.append(
                                PostureFinding(
                                    id=_make_id("fnd", fkey),
                                    category="mfa_gap",
                                    severity="critical" if "cluster-admin" in caps else "high",
                                    title=f"Privileged cluster user lacks phishing-resistant MFA: {u.display_name}",
                                    description=(
                                        f"{u.email} reaches {', '.join(caps[:3])} on {binding.cluster} via Okta group "
                                        f"'{okta_group_name}', but only has MFA posture '{u.mfa_posture}' ({', '.join(u.active_factor_types) or 'none'})."
                                    ),
                                    cluster=binding.cluster,
                                    subject=u.email,
                                    evidence={
                                        "user_email": u.email,
                                        "mfa_factors": u.active_factor_types,
                                        "okta_group": okta_group_name,
                                        "capabilities": caps,
                                    },
                                    remediation="Enroll FIDO2/WebAuthn passkey and require phishing-resistant authentication in the Okta policy for Kubernetes OIDC.",
                                    remediation_yaml=remediation_yaml,
                                )
                            )

                    if "stale_or_suspended_user" in flags:
                        fkey = f"stale:{u.email}:{binding.cluster}:{binding.name}"
                        if fkey not in seen_finding_keys:
                            seen_finding_keys.add(fkey)
                            findings.append(
                                PostureFinding(
                                    id=_make_id("fnd", fkey),
                                    category="stale_access",
                                    severity="critical" if is_privileged else "medium",
                                    title=f"{u.status.title()} Okta user still mapped to {binding.cluster}: {u.email}",
                                    description=(
                                        f"{u.email} has Okta status {u.status} but remains in group '{okta_group_name}', "
                                        f"which binds to {binding.role_ref_kind}/{binding.role_ref_name} ({', '.join(caps[:3])})."
                                    ),
                                    cluster=binding.cluster,
                                    subject=u.email,
                                    evidence={
                                        "user_status": u.status,
                                        "okta_group": okta_group_name,
                                        "binding": binding.name,
                                    },
                                    remediation=f"Remove {u.email} from Okta group '{okta_group_name}' and verify no active Kubernetes OIDC tokens or static kubeconfigs remain.",
                                )
                            )

            elif subj.kind == "User":
                expected_prefix = c_cfg.username_prefix
                raw_user = subj.name[len(expected_prefix) :] if (expected_prefix and subj.name.startswith(expected_prefix)) else subj.name
                matched_users = [u for u in users if u.email.lower() == raw_user.lower() or u.login.lower() == raw_user.lower()]
                for u in matched_users:
                    flags = ["direct_user_binding"]
                    score = base_score + (10 if is_privileged and not u.has_phishing_resistant_mfa else 0)
                    if u.status.upper() != "ACTIVE":
                        flags.append("stale_or_suspended_user")
                        score += 12
                    if is_privileged and not u.has_phishing_resistant_mfa:
                        flags.append("no_phishing_resistant_mfa")
                    score = min(100, score)
                    risk_level = (
                        "critical" if score >= 88 else "high" if score >= 70 else "medium" if score >= 45 else "low"
                    )
                    pid = _make_id("path", u.email, "direct", binding.cluster, binding.name, binding.role_ref_name)
                    paths.append(
                        AccessPath(
                            id=pid,
                            user_email=u.email,
                            user_name=u.display_name,
                            user_status=u.status,
                            mfa_posture=u.mfa_posture,
                            okta_group="(direct User binding)",
                            group_rule="",
                            oidc_app=oc.app_name if oc else "Kubernetes OIDC",
                            oidc_claim_value=subj.name,
                            cluster=binding.cluster,
                            environment=c_cfg.environment,
                            binding_kind=binding.kind,
                            binding_name=binding.name,
                            namespace=binding.namespace or "*",
                            role_kind=binding.role_ref_kind,
                            role_name=binding.role_ref_name,
                            capabilities=caps,
                            risk_level=risk_level,
                            risk_score=score,
                            flags=flags,
                            remediation_yaml=_build_remediation_yaml(binding, subj.name, caps) if is_privileged else "",
                            okta_recommendation=_okta_recommendation(u, oc, flags),
                        )
                    )
                    if "stale_or_suspended_user" in flags:
                        fkey = f"stale-direct:{u.email}:{binding.cluster}:{binding.name}"
                        if fkey not in seen_finding_keys:
                            seen_finding_keys.add(fkey)
                            findings.append(
                                PostureFinding(
                                    id=_make_id("fnd", fkey),
                                    category="stale_access",
                                    severity="critical" if is_privileged else "high",
                                    title=f"Direct Kubernetes binding left behind for {u.status.lower()} user: {u.email}",
                                    description=(
                                        f"{binding.kind}/{binding.name} on {binding.cluster} binds directly to '{subj.name}' "
                                        f"instead of an Okta group, leaving {u.email} ({u.status}) mapped to {binding.role_ref_name}."
                                    ),
                                    cluster=binding.cluster,
                                    subject=u.email,
                                    evidence={"binding": binding.name, "subject": subj.name, "user_status": u.status},
                                    remediation=f"Delete direct User subject '{subj.name}' from {binding.kind}/{binding.name} and manage access strictly through Okta groups.",
                                )
                            )

    paths.sort(key=lambda p: (-p.risk_score, p.cluster, p.user_email))
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (sev_order.get(f.severity, 9), f.category, f.title))
    return paths, findings
