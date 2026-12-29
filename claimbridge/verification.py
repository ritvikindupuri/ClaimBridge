"""Read-only verification that a finding or incident has actually been remediated."""

from __future__ import annotations

import json
import os
import subprocess
import urllib.error
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .graph import PRIVILEGED_CAPABILITIES, analyze_access_paths, is_overly_broad_filter
from .k8s_connector import _parse_manifest_doc
from .models import K8sRole, K8sRoleBinding, to_dict
from .okta_connector import _NEXT_LINK_RE, OktaClient, normalize_okta_snapshot


class VerificationError(Exception):
    pass


@dataclass
class VerificationSources:
    kubeconfig: str = ""
    kube_contexts: dict[str, str] = field(default_factory=dict)
    okta_token_file: str = ""


class StrictOktaClient(OktaClient):
    """Okta client that fails instead of returning incomplete data."""

    def _get_json(self, path_or_url: str) -> tuple[Any, dict[str, str]]:
        if path_or_url.startswith(("http://", "https://")):
            base = urllib.parse.urlsplit(self.org_url)
            target = urllib.parse.urlsplit(path_or_url)
            if (base.scheme, base.netloc) != (target.scheme, target.netloc):
                raise VerificationError("Okta returned a pagination link for a different origin")
        data, headers = super()._get_json(path_or_url)
        if not isinstance(data, list):
            raise VerificationError("Okta returned an unexpected response")
        return data, headers

    def _paginate(self, path: str, max_pages: int = 20) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        next_url: str | None = path
        seen: set[str] = set()
        while next_url:
            if next_url in seen or len(seen) >= max_pages:
                raise VerificationError("Okta pagination did not complete")
            seen.add(next_url)
            data, headers = self._get_json(next_url)
            if not data:
                break
            results.extend(d for d in data if isinstance(d, dict))
            m = _NEXT_LINK_RE.search(headers.get("link", ""))
            next_url = m.group(1) if m else None
        return results

    def _optional(self, path: str, label: str, max_pages: int = 20) -> list[dict[str, Any]]:
        # Verification needs current identity and authorization state, not historical logs.
        if path.startswith("/api/v1/logs?"):
            return []
        return self._paginate(path, max_pages=max_pages)


def _kubectl(sources: VerificationSources, args: list[str]) -> str:
    cmd = ["kubectl"]
    if sources.kubeconfig:
        cmd += ["--kubeconfig", str(Path(sources.kubeconfig).expanduser())]
    cmd += ["--request-timeout=15s"] + args
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
    except FileNotFoundError as exc:
        raise VerificationError("kubectl is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise VerificationError("Kubernetes request timed out") from exc
    if p.returncode != 0:
        # Do not expose command output, which can contain environment-specific details.
        raise VerificationError(f"kubectl {args[0]} failed (exit {p.returncode})")
    return p.stdout


def read_kubernetes(sources: VerificationSources, cluster: str) -> tuple[list[K8sRole], list[K8sRoleBinding], str]:
    contexts = _kubectl(sources, ["config", "get-contexts", "-o", "name"]).splitlines()
    contexts = [c.strip() for c in contexts if c.strip()]
    configured = sources.kube_contexts.get(cluster)
    if configured:
        candidates = [configured]
    else:
        candidates = [cluster, f"kind-{cluster}"]
    context = next((c for c in candidates if c in contexts), "")
    if not context:
        raise VerificationError(
            f"No Kubernetes context is mapped to cluster '{cluster}'. Start the dashboard with --kube-context {cluster}=<context>."
        )
    out = _kubectl(
        sources,
        ["--context", context, "get", "clusterroles,clusterrolebindings,roles,rolebindings", "--all-namespaces", "-o", "json"],
    )
    try:
        data = json.loads(out)
    except json.JSONDecodeError as exc:
        raise VerificationError("Kubernetes returned invalid JSON") from exc
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        raise VerificationError("Kubernetes returned an unexpected response")
    if (data.get("metadata") or {}).get("continue"):
        raise VerificationError("Kubernetes returned an incomplete RBAC list")
    roles: list[K8sRole] = []
    bindings: list[K8sRoleBinding] = []
    for item in data["items"]:
        if not isinstance(item, dict) or item.get("kind") not in {"ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"}:
            raise VerificationError("Kubernetes returned an unexpected object")
    _parse_manifest_doc(data, cluster, "production", [], roles, bindings)
    return roles, bindings, context


def read_okta(ws: Any, sources: VerificationSources) -> dict[str, Any]:
    if not ws.live_meta or ws.live_meta.get("source") != "okta_live_api":
        raise VerificationError("This workspace was not loaded from live Okta. Pull live Okta data before verifying fixes.")
    expected = str(ws.live_meta.get("org_url") or "").rstrip("/")
    env_url = os.environ.get("OKTA_ORG_URL", "").strip().rstrip("/")
    if env_url and not env_url.startswith(("http://", "https://")):
        env_url = "https://" + env_url
    if env_url and env_url.lower() != expected.lower():
        raise VerificationError("OKTA_ORG_URL does not match the Okta organization in this workspace")
    token = os.environ.get("OKTA_API_TOKEN", "").strip()
    if sources.okta_token_file:
        try:
            token = Path(sources.okta_token_file).expanduser().read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise VerificationError("Could not read the configured Okta token file") from exc
    if not expected or not token:
        raise VerificationError("Set OKTA_API_TOKEN (or start the dashboard with --okta-token-file) to verify fixes against Okta")
    client = StrictOktaClient(org_url=expected, api_token=token)
    snap = client.fetch_snapshot()
    if client.warnings or snap.get("warnings"):
        raise VerificationError("Okta returned incomplete data")
    return snap


def _broad_claims(snap: dict[str, Any], issuer: str = "") -> tuple[list[dict[str, str]], bool]:
    broad: list[dict[str, str]] = []
    found = False
    for srv in snap.get("raw_auth_servers") or []:
        if issuer and str(srv.get("issuer") or "") != issuer:
            continue
        found = True
        sid = str(srv.get("id") or "default")
        for c in (snap.get("auth_server_claims") or {}).get(sid, []):
            if str(c.get("valueType") or "").upper() != "GROUPS":
                continue
            if str(c.get("status") or "ACTIVE").upper() != "ACTIVE":
                continue
            ft = str(c.get("group_filter_type") or "REGEX")
            fv = str(c.get("value") or "")
            if is_overly_broad_filter(ft, fv):
                broad.append({"claim": str(c.get("name") or "groups"), "type": str(c.get("claimType") or ""), "filter": fv})
    return broad, found


def _evaluate(kind: str, item: Any, paths: list[Any], findings: list[Any], users: list[Any], snap: dict[str, Any]) -> tuple[bool, str]:
    if kind == "finding":
        if item.category not in {"mfa_gap", "stale_access", "broad_oidc_claim", "token_lifetime"}:
            raise VerificationError(f"Automatic verification is not supported for finding category '{item.category}'")
        if item.category in {"broad_oidc_claim", "token_lifetime"}:
            issuer = str(item.evidence.get("issuer_url") or "")
            if item.category == "broad_oidc_claim":
                broad, found = _broad_claims(snap, issuer)
                if not found:
                    raise VerificationError("The original Okta authorization server was not found")
                if broad:
                    desc = ", ".join(f"{b['claim']} ({b['type']}): {b['filter']}" for b in broad)
                    return False, f"Broad groups claim filters are still present: {desc}."
        if any(f.id == item.id for f in findings):
            return False, "The risky condition is still present in the current Okta and Kubernetes data."
        if item.category in {"mfa_gap", "stale_access"}:
            email = item.subject.lower()
            user = next((u for u in users if u.email.lower() == email or u.login.lower() == email), None)
            user_paths = [p for p in paths if p.user_email.lower() == email and p.cluster == item.cluster]
            if item.category == "mfa_gap":
                if user is not None:
                    risk = any(set(p.capabilities) & PRIVILEGED_CAPABILITIES for p in user_paths)
                    if risk and not user.has_phishing_resistant_mfa:
                        return False, "The user still has privileged Kubernetes access without phishing-resistant MFA."
                    if user.has_phishing_resistant_mfa:
                        return True, f"{item.subject} now has phishing-resistant MFA enrolled in Okta."
                return True, f"{item.subject} no longer has privileged access on {item.cluster}."
            binding = str(item.evidence.get("binding") or "")
            if user is not None and user.status.upper() == "ACTIVE":
                return True, f"{item.subject} is active in Okta; the inactive-user access condition no longer applies."
            if binding:
                remaining = [p for p in user_paths if p.binding_name == binding]
                if remaining:
                    return False, f"{item.subject} still reaches Kubernetes through binding '{binding}'."
                return True, f"Binding '{binding}' no longer gives {item.subject} access on {item.cluster}."
            if user_paths:
                return False, f"{item.subject} still has Kubernetes access on {item.cluster}."
        if item.category == "broad_oidc_claim":
            return True, "All active groups claims on this Okta authorization server now use restricted filters, or no groups claim is emitted."
        if item.category == "token_lifetime":
            # Preserve a factual condition: the original authorization server must still exist.
            configs = normalize_okta_snapshot(snap)[3]
            current = [c for c in configs if c.app_name == item.subject]
            if not current:
                raise VerificationError("The original OIDC configuration was not found")
            if any(c.access_token_lifetime_minutes > 60 or c.id_token_lifetime_minutes > 60 for c in current):
                return False, "Token lifetimes are still longer than 60 minutes."
            return True, "The OIDC configuration now has token lifetimes of 60 minutes or less."
        return True, "The risky condition is no longer present in the current Okta and Kubernetes data."

    # Correlated incidents describe past events. Closing one confirms current containment.
    if item.rule_id == "CB-CORR-004":
        broad, found = _broad_claims(snap)
        if not found:
            raise VerificationError("No Okta authorization server was returned")
        if broad:
            return False, f"{len(broad)} broad Okta groups claim(s) are still present."
        return True, "No broad groups claims remain on the current Okta authorization servers."

    email = str(item.target_email or "").lower()
    user = next((u for u in users if u.email.lower() == email or u.login.lower() == email), None)
    user_paths = [p for p in paths if p.user_email.lower() == email and p.cluster == item.cluster]
    if item.rule_id == "CB-CORR-005":
        if user_paths:
            names = ", ".join(sorted({p.binding_name for p in user_paths}))
            return False, f"{email} still has {len(user_paths)} access path(s) on {item.cluster} through {names}."
        return True, f"{email} no longer has any Okta-mapped access path on {item.cluster}."

    privileged = [p for p in user_paths if set(p.capabilities) & PRIVILEGED_CAPABILITIES]
    if privileged:
        names = ", ".join(sorted({p.binding_name for p in privileged}))
        return False, f"{email} still has privileged access on {item.cluster} through {names}."
    if user is None:
        return True, f"{email} is no longer an account in Okta and has no privileged access path on {item.cluster}."
    return True, f"{email} no longer has privileged access on {item.cluster} (Okta status: {user.status})."


def verify_fix(ws: Any, kind: str, item_id: str, sources: VerificationSources) -> dict[str, Any] | None:
    collection = ws.findings if kind == "finding" else ws.incidents
    item = next((x for x in collection if x.id == item_id), None)
    if item is None:
        return None

    checked: list[dict[str, str]] = []
    try:
        snap = read_okta(ws, sources)
        users, groups, rules, oidc, _ = normalize_okta_snapshot(snap)
        checked.append({
            "source": "Okta",
            "detail": f"{snap['org_url']}: GET users, groups, memberships, MFA factors, admin roles, applications, authorization servers, claims, and policies",
        })

        roles: list[K8sRole] = []
        bindings: list[K8sRoleBinding] = []
        if not ws.clusters:
            raise VerificationError("No Kubernetes cluster is loaded in this workspace")
        for c in ws.clusters:
            r, b, context = read_kubernetes(sources, c.cluster_name)
            roles.extend(r)
            bindings.extend(b)
            checked.append({
                "source": "Kubernetes",
                "detail": f"Cluster {c.cluster_name} (context {context}): kubectl get clusterroles, clusterrolebindings, roles, rolebindings --all-namespaces",
            })
        if item.cluster and kind == "incident" and item.cluster not in {c.cluster_name for c in ws.clusters}:
            raise VerificationError("The incident's Kubernetes cluster is not loaded")
        if kind == "finding" and item.category in {"mfa_gap", "stale_access"} and item.cluster not in {c.cluster_name for c in ws.clusters}:
            raise VerificationError("The finding's Kubernetes cluster is not loaded")

        paths, fresh_findings = analyze_access_paths(users, groups, rules, oidc, ws.clusters, roles, bindings)
        fixed, message = _evaluate(kind, item, paths, fresh_findings, users, snap)
    except Exception as exc:
        if isinstance(exc, VerificationError):
            message = str(exc)
        elif isinstance(exc, urllib.error.HTTPError):
            message = f"Okta returned HTTP {exc.code}"
        else:
            message = f"Source check failed ({type(exc).__name__})"
        evidence = {
            "checked_at": datetime.now(timezone.utc).isoformat(),
            "result": "error",
            "message": f"Could not verify the fix. {message}. The item has not been closed by this check.",
            "checked": checked,
        }
        # An already resolved item stays as previously recorded; a failed new check cannot prove a fix.
        item.verification = evidence if item.status != "resolved" else item.verification
        ws.audit.append(f"{kind}.verify_fix", {"id": item_id, "status": item.status, **evidence})
        ws.save()
        return {"ok": True, "result": "error", "verification": evidence, "item": to_dict(item)}

    evidence = {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "result": "fixed" if fixed else "still_present",
        "message": message,
        "checked": checked,
    }

    # Refresh the local view with the complete, newly read identity and RBAC state.
    ws.users, ws.groups, ws.group_rules, ws.oidc_configs = users, groups, rules, oidc
    ws.roles, ws.bindings = roles, bindings
    ws.access_paths = paths

    old_findings = {f.id: f for f in ws.findings}
    merged = []
    fresh_ids = {f.id for f in fresh_findings}
    for f in fresh_findings:
        old = old_findings.get(f.id)
        if old is not None:
            if old.status == "resolved":
                ws.audit.append("finding.reopened", {"id": f.id, "reason": "condition_present", "checked_at": evidence["checked_at"]})
            else:
                f.verification = old.verification
        merged.append(f)
    for old in old_findings.values():
        if old.id not in fresh_ids:
            # Retain resolved records and any unreviewed condition until that condition is itself verified.
            merged.append(old)
    ws.findings = merged

    if kind == "finding":
        item = next(f for f in ws.findings if f.id == item_id)
    previous = item.status
    if previous == "resolved" and not fixed:
        item.status = "open"
    if fixed:
        item.status = "resolved"
    item.verification = evidence

    ws.audit.append(
        f"{kind}.verify_fix",
        {"id": item_id, "previous_status": previous, "status": item.status, **evidence},
    )
    ws.save()
    return {"ok": True, "result": evidence["result"], "verification": evidence, "item": to_dict(item)}
