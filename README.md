<p align="center">
  <img src="docs/assets/logo.png" alt="ClaimBridge icon" width="110" />
</p>

<h1 align="center">ClaimBridge</h1>

<p align="center">
  <strong>Okta-to-Kubernetes identity access-path auditor and cross-layer log correlator: map OIDC group claims into cluster RBAC, surface MFA posture gaps on privileged container users, and correlate Okta System Logs with Kubernetes Audit Logs</strong>
</p>

<p align="center">
  <a href="#overview">Overview</a> &bull;
  <a href="#key-features">Key Features</a> &bull;
  <a href="#system-architecture">System Architecture</a> &bull;
  <a href="#tech-stack">Tech Stack</a> &bull;
  <a href="#setup-instructions">Setup Instructions</a> &bull;
  <a href="#usage-guide">Usage Guide</a> &bull;
  <a href="#benchmarks--audit-results">Benchmarks &amp; Audit Results</a> &bull;
  <a href="#known-limits">Known Limits</a> &bull;
  <a href="docs/RESULTS.md">Full Results</a> &bull;
  <a href="docs/MCP.md">MCP Guide</a>
</p>

---

## Overview

Engineering teams commonly federate Okta into Kubernetes clusters via OpenID Connect (OIDC), mapping Okta groups into Kubernetes `ClusterRoleBindings` and `RoleBindings`. Because Okta IAM and Kubernetes RBAC are audited in separate tools, security teams often lack clear answers to three basic questions: which Okta users can reach `cluster-admin`, `pods/exec`, or `secrets`; which of those privileged users lack phishing-resistant MFA; and when an Okta identity event such as MFA fatigue or a rogue group grant is followed minutes later by container execution or secret access inside a cluster.

**ClaimBridge** bridges that gap. It ingests Okta users, groups, group rules, MFA factors, OIDC authorization server claim filters, and System Logs alongside Kubernetes OIDC API-server flags, RBAC manifests, and `audit.k8s.io/v1` audit logs. It builds end-to-end access paths from Okta identity to container capability, flags MFA and offboarding gaps with least-privilege YAML remediation diffs, correlates cross-layer attacks into unified timelines, and validates Sigma detection rules compiled to Microsoft Sentinel KQL and Splunk SPL. It ships as a Python CLI, a local web dashboard, a built-in AI assistant, and a local MCP server.

The project builds on Andrew Jones's [Okta for Beginners: Build a Real IAM Project Today](https://www.youtube.com/watch?v=Q5VLb9SDEmM), expanding the IAM lab concept into an Okta-to-Kubernetes container security tool.

| Need | How ClaimBridge handles it |
|------|----------------------------|
| See who in Okta can reach container clusters | Evaluates OIDC group-claim filters and prefixes to map Okta users and groups directly to Kubernetes bindings and dangerous capabilities |
| Enforce strong MFA on privileged cluster access | Cross-checks `cluster-admin`, `pods/exec`, and `secrets` holders against enrolled FIDO2/WebAuthn passkeys vs. push, SMS, or no MFA |
| Catch lingering offboarded access | Flags suspended or deprovisioned Okta users still mapped through group or direct Kubernetes `User` bindings, plus long OIDC token lifetimes |
| Detect identity-to-container attack chains | Correlates Okta System Logs with Kubernetes Audit Logs by normalized identity inside configurable time windows |
| Ship trustworthy SIEM detections | Validates every Sigma rule against attack-like and benign fixtures before exporting Sentinel KQL and Splunk SPL via pySigma |

---

## Key Features

* **Live Okta & Offline Snapshot Ingestion:**
  Connects read-only to the Okta REST API (`OKTA_ORG_URL` and `OKTA_API_TOKEN`) with `Link` header pagination to pull users, groups, group rules, enrolled MFA factors, authorization servers, and System Logs, or imports offline JSON/JSONL snapshots.

* **Kubernetes RBAC, OIDC Flag & Audit Log Ingestion:**
  Parses multi-document Kubernetes YAML/JSON manifests (`ClusterRole`, `Role`, `ClusterRoleBinding`, `RoleBinding`, and `kube-apiserver` `--oidc-*` flags) alongside official `audit.k8s.io/v1` JSONL audit logs.

* **End-to-End Okta-to-Kubernetes Access-Path Graph:**
  Evaluates OIDC group-claim filters (`REGEX`, `STARTS_WITH`, `EQUALS`, `CONTAINS`) and username/group prefixes to trace exact paths from each Okta user to dangerous container capabilities including `cluster-admin`, `pods/exec`, `pods/attach`, `secrets` read/write, privileged pod creation, `impersonate`, and RBAC escalation.

* **MFA Posture, Offboarding & OIDC Configuration Auditing:**
  Flags container-privileged users lacking phishing-resistant MFA (FIDO2/WebAuthn passkeys), suspended or deprovisioned users retaining active group or direct Kubernetes bindings, overly broad OIDC group-claim filters (such as `.*`), and overly long OIDC token lifetimes. Produces copy-ready least-privilege RBAC YAML diffs and Okta policy recommendations.

* **Cross-Layer Okta-to-Kubernetes Log Correlator:**
  Normalizes OIDC-prefixed Kubernetes audit usernames back to Okta emails and correlates multi-stage attack chains within configurable time windows: MFA fatigue push bursts followed by `pods/exec` or secret reads, unauthorized Okta group/admin grants followed by cluster escalation, new MFA factor enrollments followed by sensitive cluster access, OIDC claim filter changes followed by RBAC mutations, and post-suspension cluster activity using lingering tokens.

* **Validated Sigma Detections & SIEM Export:**
  Includes curated Sigma detection rules across Okta, Kubernetes, and cross-layer attack patterns. Every rule is tested against attack-like and benign events and compiled to Microsoft Sentinel KQL and Splunk SPL using `pySigma`.

* **Tamper-Evident Audit Trail:**
  Records every ingestion, audit run, incident status change, and export in a local SHA-256 hash-chained log with built-in integrity verification.

* **Built-In AI Assistant & Windows-Ready MCP Server:**
  Provides a workspace-aware analyst assistant defaulting to Google Gemini (`gemini-3.5-flash-lite`) with a deterministic offline fallback, plus a local stdio Model Context Protocol (MCP) server with `--read-only` mode and automatic credential redaction for Claude Desktop, Cursor, and VS Code.

* **Local Web Dashboard:**
  Serves an interactive local dashboard displaying MFA posture distribution, privileged capability exposure, cluster risk breakdown, filterable access paths with remediation YAML, correlated Okta/Kubernetes incident timelines, and validated SIEM queries.

---

## System Architecture

<p align="center">
  <img src="docs/assets/architecture.png" alt="ClaimBridge architecture" width="100%" />
</p>

*Figure 1: ClaimBridge reads identity configuration and logs from Okta and Kubernetes into a read-only local trust boundary, maps OIDC access paths, correlates cross-layer attacks, validates Sigma rules with pySigma, and exposes findings through SIEM exports, a local dashboard, a Gemini assistant, and an MCP server.*

1. **Ingest Okta Identity Data:** ClaimBridge pulls users, groups, group rules, MFA factors, OIDC authorization server claim filters, and System Logs from **Okta Identity** (via live read-only API or offline snapshot).
2. **Ingest Kubernetes RBAC & OIDC Flags:** Kubernetes `ClusterRole`, `Role`, `ClusterRoleBinding`, `RoleBinding`, and `kube-apiserver` `--oidc-*` flags are loaded from **Kubernetes Clusters** into the **Access-Path Graph**.
3. **Evaluate Access Paths & Posture:** The **Access-Path Graph** resolves OIDC claim filters and prefixes to map every Okta user to concrete container capabilities, then hands paths to the **Posture Auditor** to flag missing FIDO2/WebAuthn MFA, stale/suspended bindings, and broad `.*` OIDC claim filters.
4. **Correlate Cross-Layer Logs:** Okta System Logs and Kubernetes `audit.k8s.io/v1` logs stream into the **Log Correlator**, which normalizes OIDC usernames and joins identity attacks with subsequent container actions inside configurable time windows.
5. **Validate & Compile Detections:** The **Sigma Validator** evaluates each rule against attack-like and benign fixtures and compiles passing rules with `pySigma` while recording every run to the **Hash-Chained Audit** trail.
6. **Export to SIEM & RBAC:** Only validated Microsoft Sentinel KQL queries, Splunk SPL queries, and least-privilege RBAC YAML diffs are exported to **SIEM & RBAC Export** for human review.
7. **Investigate via Workspace or MCP:** Analysts review findings and timelines in the **Analyst Workspace** (CLI, dashboard, and Gemini assistant) or connect an external AI client over local stdio to the **MCP Server**.

---

## Tech Stack

| Layer | Technology | Role |
|-------|------------|------|
| Core & CLI | Python 3.10+ (`argparse`, `urllib.request`, `hashlib`, `PyYAML`) | Okta/Kubernetes connectors, OIDC access-path graph, log correlator, audit chain, CLI |
| Identity & Cluster Sources | Okta REST API / System Log, Kubernetes RBAC & `audit.k8s.io/v1` | Identity posture, OIDC claim rules, cluster permissions, and audit telemetry |
| Detection Engineering | Sigma, `pySigma`, `pysigma-backend-kusto`, `pysigma-backend-splunk` | Rule validation and compilation to Microsoft Sentinel KQL and Splunk SPL |
| Web Dashboard (Server) | Python `http.server.ThreadingHTTPServer` | Local JSON API and static asset server on `127.0.0.1:8475` |
| Web Dashboard (Frontend) | React 19 + TypeScript + Tailwind CSS 4 + `lucide-react` (Vite) | Overview charts, access-path table, incident timelines, detections viewer, assistant |
| AI Assistant | Google Gemini API (`gemini-3.5-flash-lite` default) + offline fallback | Workspace-grounded analyst Q&A |
| MCP Server | Official MCP Python SDK (optional `mcp` extra) | Local stdio server for Claude Desktop, Cursor, and VS Code |
| Testing & CI | `pytest`, GitHub Actions (`windows-latest` and `ubuntu-latest`) | Automated unit, integration, and MCP stdio handshake verification |

---

## Setup Instructions

### Prerequisites
- Python 3.10 or newer
- Optional: `OKTA_ORG_URL` and `OKTA_API_TOKEN` for live Okta REST API ingestion
- Optional: `GEMINI_API_KEY` for the built-in Gemini assistant (falls back to offline mode when unset)

### Install from Source

```bash
git clone https://github.com/ritvikindupuri/ClaimBridge.git
cd ClaimBridge
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[mcp,sigma,dev]"
```

### Windows MCP Quick Setup

On Windows, run the included PowerShell script to create `.venv`, install ClaimBridge with MCP support, and configure your client:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup-windows.ps1 -Client cursor -WriteConfig
```

Swap `cursor` for `claude` or `vscode` as needed. See [docs/MCP.md](docs/MCP.md) for read-only mode and manual configuration details.

---

## Usage Guide

### 1. Explore the Bundled Demo Workspace (Meridian Cloud)

```bash
claimbridge demo
claimbridge audit
claimbridge correlate
claimbridge detections
```

### 2. Launch the Local Dashboard

```bash
claimbridge ui --demo
# Open http://127.0.0.1:8475

# Serve several named workspaces (for example the Meridian demo and a live Okta pull)
# with a workspace switcher in the dashboard header
claimbridge ui --workspaces ./workspaces --default-workspace live
```

### 3. Ingest Real Okta & Kubernetes Data

```bash
# Live Okta REST API (read-only)
export OKTA_ORG_URL="https://your-org.okta.com"
export OKTA_API_TOKEN="your-readonly-token"
claimbridge ingest-okta --live
claimbridge okta pull --since 2026-12-29T00:00:00Z

# Or offline Okta snapshot and System Logs
claimbridge ingest-okta --file okta-snapshot.json
claimbridge ingest-okta --logs okta-system-logs.jsonl

# Kubernetes RBAC + kube-apiserver OIDC manifests and audit.k8s.io/v1 logs
claimbridge ingest-k8s ./k8s-rbac/ --cluster prod-us-east-1 --env production
claimbridge ingest-k8s-audit ./k8s-audit.jsonl --cluster prod-us-east-1

# Run full audit and export validated rules + YAML remediations
claimbridge audit --window 30
claimbridge audit --live --window 30
claimbridge export ./claimbridge-export
claimbridge verify-audit
```

### 4. Ask the Built-In Assistant or Run the MCP Server

```bash
claimbridge agent "Which privileged cluster users lack phishing-resistant MFA?"
claimbridge mcp --read-only
```

---

## Benchmarks & Audit Results

ClaimBridge was validated across three dimensions: real public Kubernetes RBAC manifests (Argo CD v2.13.2, ingress-nginx v1.12.0, and cert-manager v1.16.2 totaling 2.34 MB of YAML), the bundled Meridian Cloud cross-layer scenario, a live local HTTP stub exercising Okta API authentication and pagination, and a live pull from a real Okta Integrator organization.

| Benchmark / Check | Result |
|---|---|
| Real public K8s RBAC manifests parsed | **30 roles, 27 bindings** across Argo CD, ingress-nginx, and cert-manager (**19 privileged roles** identified) |
| Meridian Cloud access-path & posture audit | **16 access paths**, **6 of 8** privileged users flagged for missing FIDO2/WebAuthn MFA, **12 posture findings** in **23.8 ms** |
| Cross-layer log correlation | **4 of 4** multi-stage attack chains correlated across Okta System Logs and Kubernetes Audit Logs |
| Sigma detection validation & pySigma export | **8/8 rules validated**, **0 false positives** on benign fixtures, **8/8 compiled** to Sentinel KQL and Splunk SPL via `pySigma` |
| Live Okta Integrator validation | **43 Okta API calls**, **9 users**, **6 groups**, **83 System Log events**, **13 access paths**, **10 posture findings**, **13 correlated incidents** |
| Automated test suite | **18/18 tests passing** + live MCP stdio handshake verified on Linux and Windows CI |

See **[docs/RESULTS.md](docs/RESULTS.md)** for the full methodology, plain-English analysis, and dashboard screenshots backing up every number.

---

## Known Limits

- **Read-only by design:** ClaimBridge never mutates Okta policies, group memberships, or live Kubernetes RBAC objects automatically; operators review and apply exported YAML diffs and Okta recommendations manually.
- **No live Okta tenant in CI:** Automated tests verify the Okta REST API client against a local HTTP stub server. A separate live run against a free Okta Integrator org is documented in the results report; its lab users are fictional, and Kubernetes identities were simulated with impersonation rather than real OIDC logins.
- **Short-lived token revocation visibility:** While ClaimBridge flags long OIDC token lifetimes and correlates post-suspension Kubernetes audit events, it cannot directly query in-memory token caches inside `kube-apiserver`.
- **Synthetic log validation:** Built-in Sigma validation checks rules against curated attack-like and benign log fixtures to verify logic correctness; production SIEM deployments should still tune thresholds against tenant-specific baselines.
