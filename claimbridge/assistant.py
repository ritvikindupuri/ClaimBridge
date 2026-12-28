"""Built-in AI assistant for ClaimBridge (Gemini default + deterministic offline fallback)."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

from .workspace import Workspace


DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"


def _build_context_snapshot(ws: Workspace) -> dict[str, Any]:
    s = ws.summary()
    return {
        "organization": s["organization"],
        "counts": s["counts"],
        "mfa_posture": s["mfa_posture"],
        "top_access_paths": [
            {
                "user": p.user_email,
                "status": p.user_status,
                "mfa": p.mfa_posture,
                "group": p.okta_group,
                "cluster": p.cluster,
                "role": p.role_name,
                "capabilities": p.capabilities,
                "risk": p.risk_level,
                "flags": p.flags,
            }
            for p in ws.access_paths[:12]
        ],
        "findings": [
            {"id": f.id, "category": f.category, "severity": f.severity, "title": f.title, "cluster": f.cluster}
            for f in ws.findings[:12]
        ],
        "incidents": [
            {
                "id": i.id,
                "rule_id": i.rule_id,
                "severity": i.severity,
                "title": i.title,
                "cluster": i.cluster,
                "summary": i.summary,
                "mitre": i.mitre_techniques,
            }
            for i in ws.incidents[:8]
        ],
    }


def _offline_answer(ws: Workspace, question: str) -> str:
    q = question.lower()
    s = ws.summary()
    c = s["counts"]

    if any(k in q for k in ("mfa", "passkey", "fido", "webauthn", "phishing")):
        mfa_findings = [f for f in ws.findings if f.category == "mfa_gap"]
        if not mfa_findings:
            return "All container-privileged users in the current workspace have phishing-resistant MFA enrolled."
        lines = [
            f"{c['privileged_users_without_fido2']} of {c['privileged_users']} privileged Kubernetes users lack phishing-resistant MFA (FIDO2/WebAuthn):"
        ]
        for f in mfa_findings[:6]:
            lines.append(f"- [{f.severity.upper()}] {f.title} ({f.cluster}) — {f.remediation}")
        return "\n".join(lines)

    if any(k in q for k in ("incident", "attack", "correlat", "timeline", "fatigue", "exec")):
        if not ws.incidents:
            return "No cross-layer Okta-to-Kubernetes incidents were correlated in the current log window."
        lines = [f"Found {len(ws.incidents)} correlated cross-layer incident(s) across Okta and Kubernetes logs:"]
        for inc in ws.incidents:
            lines.append(
                f"- {inc.id} [{inc.severity.upper()}] {inc.title} ({', '.join(inc.mitre_techniques)}): {inc.summary}"
            )
        return "\n".join(lines)

    if any(k in q for k in ("stale", "suspend", "offboard", "contractor", "deprovision")):
        stale = [f for f in ws.findings if f.category == "stale_access"]
        if not stale:
            return "No suspended or deprovisioned Okta users remain mapped to Kubernetes roles."
        lines = [f"Detected {len(stale)} stale or suspended identity binding(s):"]
        for f in stale:
            lines.append(f"- [{f.severity.upper()}] {f.title}: {f.remediation}")
        return "\n".join(lines)

    if any(k in q for k in ("oidc", "claim", "regex", "token", "filter")):
        oidc_f = [f for f in ws.findings if f.category in {"broad_oidc_claim", "token_lifetime"}]
        if not oidc_f:
            return "No OIDC claim-filter or token-lifetime issues were found."
        lines = [f"Detected {len(oidc_f)} OIDC configuration issue(s):"]
        for f in oidc_f:
            lines.append(f"- [{f.severity.upper()}] {f.title}: {f.description}")
        return "\n".join(lines)

    if any(k in q for k in ("sigma", "kql", "spl", "detect", "rule")):
        val = sum(1 for d in ws.detections if d.validated)
        return (
            f"{val} of {len(ws.detections)} Sigma detection rules are validated across Okta, Kubernetes, "
            "and cross-layer patterns, with Microsoft Sentinel KQL and Splunk SPL conversions ready for export."
        )

    return (
        f"Workspace '{s['organization']}' tracks {c['users']} Okta users across {c['clusters']} Kubernetes cluster(s), "
        f"with {c['access_paths']} mapped access paths, {c['findings']} posture findings "
        f"({c['privileged_users_without_fido2']} privileged users without FIDO2/WebAuthn MFA), and "
        f"{c['incidents']} correlated cross-layer incidents. Ask about MFA gaps, incidents, stale users, OIDC claims, or Sigma rules."
    )


def ask_assistant(ws: Workspace, question: str, use_llm: bool = True) -> dict[str, Any]:
    """Answer an analyst question using Gemini (default) or deterministic offline analysis."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    model = os.environ.get("CLAIMBRIDGE_GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL

    if use_llm and api_key:
        ctx = _build_context_snapshot(ws)
        prompt = (
            "You are ClaimBridge, a concise Okta-to-Kubernetes security analyst assistant. "
            "Answer strictly from the workspace JSON below. Never invent users, clusters, or incidents. "
            "Cite concrete user emails, groups, clusters, and incident IDs.\n\n"
            f"WORKSPACE_DATA:\n{json.dumps(ctx)}\n\n"
            f"QUESTION: {question}"
        )
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
        body = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
            return {"answer": text, "provider": "gemini", "model": model}
        except (urllib.error.URLError, KeyError, IndexError, ValueError):
            pass

    return {
        "answer": _offline_answer(ws, question),
        "provider": "offline",
        "model": "deterministic",
    }
