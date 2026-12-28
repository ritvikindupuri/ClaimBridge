"""Local stdio Model Context Protocol (MCP) server for ClaimBridge."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from .models import to_dict
from .workspace import Workspace, default_workspace_dir


_SECRET_PATTERNS = [
    (re.compile(r"SSWS\s+[A-Za-z0-9_\-\.]{8,}", re.IGNORECASE), "SSWS [REDACTED]"),
    (re.compile(r"Bearer\s+[A-Za-z0-9_\-\.=]{8,}", re.IGNORECASE), "Bearer [REDACTED]"),
    (re.compile(r"(?i)(api[_-]?key|token|secret|password)\s*[:=]\s*['\"]?[A-Za-z0-9_\-\.]{8,}['\"]?"), r"\1=[REDACTED]"),
]


def redact_secrets(text: str) -> str:
    cleaned = text
    for pat, repl in _SECRET_PATTERNS:
        cleaned = pat.sub(repl, cleaned)
    return cleaned


def _json_out(obj: Any) -> str:
    return redact_secrets(json.dumps(obj, indent=2, default=str))


def create_mcp_server(workspace_path: Path | None = None, read_only: bool = False):
    try:
        from mcp.server.mcpserver import MCPServer as _ServerCls
    except ImportError:
        try:
            from mcp.server.fastmcp import FastMCP as _ServerCls
        except ImportError as exc:
            raise RuntimeError(
                "The optional 'mcp' package is not installed. Run: pip install 'claimbridge[mcp]'"
            ) from exc

    ws_root = workspace_path or default_workspace_dir()
    mcp = _ServerCls("claimbridge")

    def _ws() -> Workspace:
        return Workspace(ws_root)

    @mcp.tool()
    def get_workspace_summary() -> str:
        """Return high-level counts, MFA posture breakdown, capability counts, and audit chain status."""
        return _json_out(_ws().summary())

    @mcp.tool()
    def list_access_paths(
        cluster: str = "",
        risk_level: str = "",
        capability: str = "",
        mfa_gap_only: bool = False,
        user_email: str = "",
        limit: int = 50,
    ) -> str:
        """List Okta-to-Kubernetes access paths with optional filters."""
        ws = _ws()
        rows = ws.access_paths
        if cluster:
            rows = [p for p in rows if p.cluster.lower() == cluster.lower()]
        if risk_level:
            rows = [p for p in rows if p.risk_level.lower() == risk_level.lower()]
        if capability:
            rows = [p for p in rows if capability.lower() in [c.lower() for c in p.capabilities]]
        if mfa_gap_only:
            rows = [p for p in rows if "no_phishing_resistant_mfa" in p.flags]
        if user_email:
            rows = [p for p in rows if user_email.lower() in p.user_email.lower()]
        return _json_out({"total": len(rows), "access_paths": to_dict(rows[:limit])})

    @mcp.tool()
    def list_posture_findings(category: str = "", severity: str = "", cluster: str = "", limit: int = 50) -> str:
        """List MFA posture gaps, stale/suspended bindings, and broad OIDC claim findings."""
        ws = _ws()
        rows = ws.findings
        if category:
            rows = [f for f in rows if f.category.lower() == category.lower()]
        if severity:
            rows = [f for f in rows if f.severity.lower() == severity.lower()]
        if cluster:
            rows = [f for f in rows if cluster.lower() in f.cluster.lower()]
        return _json_out({"total": len(rows), "findings": to_dict(rows[:limit])})

    @mcp.tool()
    def list_correlated_incidents(severity: str = "", cluster: str = "", status: str = "") -> str:
        """List cross-layer incidents correlated across Okta System Logs and Kubernetes Audit Logs."""
        ws = _ws()
        rows = ws.incidents
        if severity:
            rows = [i for i in rows if i.severity.lower() == severity.lower()]
        if cluster:
            rows = [i for i in rows if i.cluster.lower() == cluster.lower()]
        if status:
            rows = [i for i in rows if i.status.lower() == status.lower()]
        return _json_out({"total": len(rows), "incidents": to_dict(rows)})

    @mcp.tool()
    def get_incident_timeline(incident_id: str) -> str:
        """Return the full Okta + Kubernetes event timeline and recommended actions for one incident."""
        ws = _ws()
        for inc in ws.incidents:
            if inc.id.lower() == incident_id.lower():
                return _json_out(to_dict(inc))
        return _json_out({"error": f"Incident '{incident_id}' not found"})

    @mcp.tool()
    def list_detection_rules(layer: str = "", validated_only: bool = False) -> str:
        """List Sigma detection rules with Microsoft Sentinel KQL and Splunk SPL conversions."""
        ws = _ws()
        rows = ws.detections
        if layer:
            rows = [d for d in rows if d.layer.lower() == layer.lower()]
        if validated_only:
            rows = [d for d in rows if d.validated]
        return _json_out({"total": len(rows), "detections": to_dict(rows)})

    @mcp.tool()
    def verify_audit_chain() -> str:
        """Verify integrity of ClaimBridge's SHA-256 hash-chained audit trail."""
        return _json_out(_ws().audit.verify())

    if not read_only:

        @mcp.tool()
        def load_demo_workspace() -> str:
            """Load the bundled Meridian Cloud Okta + Kubernetes demo workspace and run a full audit."""
            return _json_out(_ws().load_demo())

        @mcp.tool()
        def run_full_audit(window_minutes: int = 30) -> str:
            """Re-run access-path analysis, cross-layer log correlation, and Sigma rule validation."""
            return _json_out(_ws().run_full_audit(window_minutes=window_minutes))

        @mcp.tool()
        def import_k8s_manifests(path: str, cluster: str = "prod-us-east-1", environment: str = "production") -> str:
            """Import Kubernetes RBAC YAML/JSON manifests from a local path into the workspace."""
            return _json_out(_ws().ingest_k8s_manifests(Path(path), cluster=cluster, environment=environment))

        @mcp.tool()
        def import_okta_snapshot(path: str) -> str:
            """Import an offline Okta JSON snapshot into the workspace."""
            return _json_out(_ws().ingest_okta_snapshot(Path(path)))

    return mcp


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ClaimBridge local stdio MCP server")
    parser.add_argument("--workspace", default="", help="Workspace directory path")
    parser.add_argument("--read-only", action="store_true", help="Disable state-changing tools")
    args = parser.parse_args(argv)
    ws_path = Path(args.workspace).expanduser().resolve() if args.workspace else None
    server = create_mcp_server(workspace_path=ws_path, read_only=args.read_only)
    server.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
