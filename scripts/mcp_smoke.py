"""End-to-end stdio MCP handshake and tool call smoke test."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def run_smoke() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        ws = Path(tmp) / "ws"
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "claimbridge.mcp_server", "--workspace", str(ws)],
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                names = {t.name for t in tools.tools}
                assert "load_demo_workspace" in names, f"Missing load_demo_workspace: {names}"
                assert "list_correlated_incidents" in names, f"Missing list_correlated_incidents: {names}"

                load_res = await session.call_tool("load_demo_workspace", {})
                load_data = json.loads(load_res.content[0].text)
                assert load_data["counts"]["access_paths"] > 0
                assert load_data["counts"]["incidents"] >= 4

                inc_res = await session.call_tool("list_correlated_incidents", {"severity": "critical"})
                inc_data = json.loads(inc_res.content[0].text)
                assert inc_data["total"] >= 1
                print(f"MCP smoke OK: {len(names)} tools, {load_data['counts']['access_paths']} paths, {load_data['counts']['incidents']} incidents")


if __name__ == "__main__":
    asyncio.run(run_smoke())
