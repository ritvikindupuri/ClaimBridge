"""Tests for the ClaimBridge local stdio MCP server."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from claimbridge.mcp_server import create_mcp_server, redact_secrets
from claimbridge.workspace import Workspace


def _extract_text(res) -> str:
    if hasattr(res, "content"):
        return res.content[0].text
    items = res[0] if isinstance(res, tuple) else res
    return items[0].text


def test_secret_redaction() -> None:
    raw = "Authorization: SSWS 00abc123456789xyz and Bearer eyJhbGciOiJIUzI1NiJ9 and api_key=supersecret999"
    cleaned = redact_secrets(raw)
    assert "00abc123456789xyz" not in cleaned
    assert "eyJhbGciOiJIUzI1NiJ9" not in cleaned
    assert "supersecret999" not in cleaned
    assert "[REDACTED]" in cleaned


def test_mcp_read_only_vs_full_tools(tmp_path: Path) -> None:
    ws_dir = tmp_path / "mcp_ws"
    Workspace(ws_dir).load_demo()

    ro_server = create_mcp_server(workspace_path=ws_dir, read_only=True)
    full_server = create_mcp_server(workspace_path=ws_dir, read_only=False)

    ro_tools = {t.name for t in asyncio.run(ro_server.list_tools())}
    full_tools = {t.name for t in asyncio.run(full_server.list_tools())}

    assert "get_workspace_summary" in ro_tools
    assert "list_access_paths" in ro_tools
    assert "list_correlated_incidents" in ro_tools
    assert "load_demo_workspace" not in ro_tools
    assert "run_full_audit" not in ro_tools

    assert "load_demo_workspace" in full_tools
    assert "run_full_audit" in full_tools

    payload = json.loads(_extract_text(asyncio.run(ro_server.call_tool("get_workspace_summary", {}))))
    assert payload["organization"] == "Meridian Cloud"
    assert payload["counts"]["incidents"] == 4

    paths_payload = json.loads(_extract_text(asyncio.run(ro_server.call_tool("list_access_paths", {"mfa_gap_only": True}))))
    assert paths_payload["total"] >= 4

    findings_payload = json.loads(_extract_text(asyncio.run(ro_server.call_tool("list_posture_findings", {"category": "mfa_gap"}))))
    assert findings_payload["total"] >= 4

    dets_payload = json.loads(_extract_text(asyncio.run(ro_server.call_tool("list_detection_rules", {"validated_only": True}))))
    assert dets_payload["total"] == 8
