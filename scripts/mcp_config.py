"""Generate or safely merge ClaimBridge MCP client configuration."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from datetime import datetime
from pathlib import Path


def default_config_path(client: str) -> Path:
    if sys.platform == "win32":
        appdata = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
        if client == "claude":
            return appdata / "Claude" / "claude_desktop_config.json"
        if client == "cursor":
            return Path.home() / ".cursor" / "mcp.json"
        return appdata / "Code" / "User" / "mcp.json"
    if client == "claude":
        return Path.home() / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
    if client == "cursor":
        return Path.home() / ".cursor" / "mcp.json"
    return Path.home() / ".config" / "Code" / "User" / "mcp.json"


def build_entry(python_exe: str, workspace: str, read_only: bool) -> dict:
    args = ["-m", "claimbridge.mcp_server", "--workspace", workspace]
    if read_only:
        args.append("--read-only")
    return {"command": python_exe, "args": args}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--client", choices=["claude", "cursor", "vscode"], required=True)
    parser.add_argument("--python", required=True)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--read-only", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--config-path", default="")
    args = parser.parse_args()

    cfg_path = Path(args.config_path) if args.config_path else default_config_path(args.client)
    top_key = "servers" if args.client == "vscode" else "mcpServers"
    entry = build_entry(args.python, args.workspace, args.read_only)

    if not args.write:
        print(json.dumps({top_key: {"claimbridge": entry}}, indent=2))
        return 0

    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    data = {}
    if cfg_path.exists():
        stamp = datetime.now().strftime("%Y%m%d%H%M%S")
        backup = cfg_path.with_name(f"{cfg_path.name}.{stamp}.bak")
        shutil.copy2(cfg_path, backup)
        raw = cfg_path.read_text(encoding="utf-8").strip()
        if raw:
            data = json.loads(raw)

    data.setdefault(top_key, {})["claimbridge"] = entry
    cfg_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote ClaimBridge MCP config to {cfg_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
