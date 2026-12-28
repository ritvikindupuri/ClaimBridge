# ClaimBridge MCP Server Guide

ClaimBridge includes a local **Model Context Protocol (MCP)** server over stdio so AI assistants such as **Claude Desktop**, **Cursor**, and **VS Code** can query Okta-to-Kubernetes access paths, MFA posture gaps, correlated cross-layer incidents, and validated Sigma/KQL/SPL rules directly from your machine—without opening a network port.

## Windows Quick Setup

Clone the repository and run the setup script in PowerShell:

```powershell
git clone https://github.com/ritvikindupuri/ClaimBridge.git
cd ClaimBridge
powershell -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1 -Client cursor -WriteConfig
```

Supported `-Client` values:
- `cursor` &rarr; `%USERPROFILE%\.cursor\mcp.json`
- `claude` &rarr; `%APPDATA%\Claude\claude_desktop_config.json`
- `vscode` &rarr; `%APPDATA%\Code\User\mcp.json`

Add `-ReadOnly` to disable all state-changing tools:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1 -Client claude -ReadOnly -WriteConfig
```

Existing config files are automatically backed up (`*.bak`) before merging the `claimbridge` entry.

## macOS / Linux Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[mcp]"
python scripts/mcp_config.py --client cursor --python "$(pwd)/.venv/bin/python" --workspace "$HOME/.claimbridge"
```

## Available MCP Tools

### Read-Only Tools (Always Enabled)
- `get_workspace_summary` — High-level counts, MFA posture breakdown, capability exposure, cluster risk, and audit chain status.
- `list_access_paths` — Filter mapped Okta-to-Kubernetes paths by cluster, risk level, capability, user email, or missing FIDO2/WebAuthn MFA.
- `list_posture_findings` — Query MFA gaps, stale/suspended bindings, broad OIDC claim filters, and token lifetime findings.
- `list_correlated_incidents` — List multi-stage Okta-to-Kubernetes incidents filtered by severity, cluster, or status.
- `get_incident_timeline` — Retrieve the full timestamped Okta and Kubernetes event timeline and containment actions for a single incident.
- `list_detection_rules` — Inspect validated Sigma YAML rules along with Microsoft Sentinel KQL and Splunk SPL conversions.
- `verify_audit_chain` — Verify the SHA-256 hash-chained audit trail.

### State-Changing Tools (Disabled with `--read-only`)
- `load_demo_workspace` — Load the bundled Meridian Cloud demo workspace and run a full audit.
- `run_full_audit` — Re-run access-path analysis, log correlation, and Sigma validation.
- `import_k8s_manifests` — Import local Kubernetes RBAC YAML/JSON manifests into the workspace.
- `import_okta_snapshot` — Import an offline Okta JSON snapshot into the workspace.

## Security Notes
- **Local stdio only:** No listening TCP port is opened.
- **Automatic redaction:** Responses automatically redact `SSWS`, `Bearer`, and `api_key`/`token`/`secret` patterns before returning tool output.
