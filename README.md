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
  <a href="docs/MCP.md">MCP Guide</a> &bull;
  <a href="docs/ClaimBridge_Technical_Documentation.pdf">Technical Documentation (PDF)</a>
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
  Serves an interactive local dashboard with live Okta and Kubernetes sync status, an interactive D3 access-path graph from identity to container capability, a two-lane Okta/Kubernetes incident timeline, MFA and capability charts, and validated SIEM queries with Sigma, KQL, and SPL views.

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
- Optional: kubectl, configured with a read-only Kubernetes identity, to verify fixes from the dashboard.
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

The commands below use a dedicated workspace in `./workspaces/production`. Store each separate environment in its own directory; do not combine organizational data with sample data. The global `--workspace <directory>` option comes before the subcommand. If you omit it, ClaimBridge uses `CLAIMBRIDGE_WORKSPACE`, or `~/.claimbridge` when that variable is unset. Each workspace contains `state.json` (imported data and analysis results) and `audit.jsonl` (the local hash-chained record of ClaimBridge operations). These files contain identity and access information, so keep the directory private.

```bash
# Create private directories for this environment's workspace and exported input files.
umask 077
mkdir -p ./workspaces ./inputs/prod-us-east-1

# Define a shell shortcut so every command reads and writes the same workspace.
cb() { claimbridge --workspace ./workspaces/production "$@"; }
```

The examples use Bash on Linux or macOS. On Windows PowerShell, activate the virtual environment and use `claimbridge --workspace .\workspaces\production <command>` in place of `cb <command>`.

### 1. Connect to Okta

1. **Find your organization URL.** This is the Okta URL users and applications use, such as `https://your-org.okta.com` (or your `oktapreview.com` or custom domain). Remove the `-admin` suffix if you copied the Admin Console URL, for example change `your-org-admin.okta.com` to `your-org.okta.com`.
2. **Create a read-only account.** In the Okta Admin Console, open **Directory → People** and create a dedicated user for ClaimBridge. Open that user, go to **Admin Roles → Add assignment**, and assign **Read-only Administrator**. You can also assign the role under **Security → Administrators**. Okta API tokens inherit the permissions of the user who creates them; a token created by a Super Admin is not read-only.
3. **Create the token.** Sign in as that read-only user and open **Security → API → Tokens → Create token**. Copy the token immediately into a secret manager. Okta may require MFA to complete this step. Revoke the token on the same page when it is no longer needed.
4. **Make the credentials available to ClaimBridge.**

```bash
# Set the Okta organization that ClaimBridge will read.
export OKTA_ORG_URL="https://your-org.okta.com"

# Read the read-only user's API token without showing it or saving it in shell history.
read -rs OKTA_API_TOKEN
export OKTA_API_TOKEN

# Pull identity configuration and System Log events from Okta into the local workspace,
# and optionally save the raw response as a snapshot for later offline analysis.
cb okta pull --since 2026-12-01T00:00:00Z --save-snapshot ./inputs/okta-snapshot.json
```

`--since` is an ISO 8601 timestamp; use a time range covering the period you want to investigate. The pull follows Okta's pagination links and stores the normalized users, groups, OIDC configurations, and logs in the workspace. A new pull replaces the previously stored Okta users, groups, and logs. Check the printed `warnings` list for endpoints the account could not read. The snapshot does not include the API token, but it does contain organizational data.

ClaimBridge only sends **GET** requests to Okta:

| Okta API endpoint | Data read |
|---|---|
| `/api/v1/users` | Users, including separate queries for suspended and deprovisioned users |
| `/api/v1/users/{id}/factors` and `/api/v1/users/{id}/roles` | Each user's MFA factors and administrator roles |
| `/api/v1/groups`, `/api/v1/groups/rules`, and `/api/v1/groups/{id}/users` | Groups, rules that assign users to groups, and group members |
| `/api/v1/apps` and `/api/v1/apps/{id}/groups` | Applications and the groups assigned to OIDC applications |
| `/api/v1/authorizationServers`, `.../claims`, `.../policies`, and `.../policies/{id}/rules` | Authorization servers, token claims, and token lifetime policies |
| `/api/v1/logs` | Okta System Log events |

`cb ingest-okta --live --since 2026-12-01T00:00:00Z` performs the same pull without saving a raw snapshot.

### 2. Import Okta Data Offline (Alternative)

Use this option when the machine running ClaimBridge cannot connect to Okta.

- **Full snapshot:** Run `okta pull --save-snapshot` on an approved machine that can reach Okta, then transfer the resulting JSON file securely. You can also assemble a normalized JSON file with the arrays `users`, `groups`, `group_rules`, `oidc_configs`, and `logs`; the `okta` object in [the included live workspace](examples/live-okta-integrator/live-workspace-state.json) shows this structure.
- **System Log only:** Review events under **Reports → System Log** in the Okta Admin Console. To save them as a file, query the System Log API as shown below, following any `Link` header with `rel="next"` if the result spans multiple pages. Events collected by an Okta log stream or SIEM integration also work after extracting the original Okta event objects.

```bash
# Download one page (up to 1,000 events) of the System Log since the given time
# into a JSON array file on the connected machine.
curl -fsS -H "Authorization: SSWS $OKTA_API_TOKEN" \
  "$OKTA_ORG_URL/api/v1/logs?limit=1000&since=2026-12-01T00:00:00Z" \
  -o ./inputs/okta-system-logs.json

# Import the transferred snapshot into the local workspace without contacting Okta.
# Non-empty snapshot collections replace the corresponding stored collections.
cb ingest-okta --file ./inputs/okta-snapshot.json

# Append additional System Log events to the workspace. Accepts a JSON array or JSONL
# (one JSON event per line). Imports append events, so avoid importing the same log file twice.
cb ingest-okta --logs ./inputs/okta-additional-logs.jsonl
```

Offline workspaces can be audited normally. Verifying a fix from the dashboard requires live connections.

### 3. Collect Kubernetes RBAC and OIDC Configuration

Use a Kubernetes identity that can **get** and **list** cluster roles, cluster role bindings, roles, and role bindings across all namespaces. Set `KUBE_CONTEXT` to the context for the cluster you are auditing.

```bash
# List available kubectl contexts; choose the one for the cluster under review.
kubectl config get-contexts
export KUBE_CONTEXT="prod-us-east-1-context"

# Export all cluster-wide and namespaced RBAC into one YAML file. This command only reads the cluster.
kubectl --context="$KUBE_CONTEXT" get clusterroles,clusterrolebindings,roles,rolebindings -A -o yaml \
  > ./inputs/prod-us-east-1/rbac.yaml
```

Add the cluster's OIDC configuration to the same directory so ClaimBridge knows how Okta usernames and groups are mapped to Kubernetes identities:

- **Self-managed kubeadm cluster:** On a control-plane node, read the static pod manifest `/etc/kubernetes/manifests/kube-apiserver.yaml`. ClaimBridge reads `--oidc-issuer-url`, `--oidc-client-id`, `--oidc-username-claim`, `--oidc-username-prefix`, `--oidc-groups-claim`, and `--oidc-groups-prefix` from that file. Copy only this manifest into the input directory. If you cannot access the node, `kubectl -n kube-system get pod <kube-apiserver-pod> -o yaml` exports the same flags.
- **Amazon EKS:** Read the [OIDC identity provider associated with the cluster](https://docs.aws.amazon.com/eks/latest/userguide/authenticate-oidc-identity-provider.html) using `aws eks list-identity-provider-configs --cluster-name <cluster>` and `aws eks describe-identity-provider-config`.
- **Google GKE:** Read the third-party OIDC client settings from the cluster's identity service configuration, or use the values in your infrastructure-as-code configuration.
- **Azure AKS:** Read the external OIDC identity provider settings from the cluster configuration, for example the `authentication-config` used by AKS structured authentication.

Managed clusters do not expose the API server manifest. For those clusters, or for a cluster using structured authentication configuration, create `./inputs/prod-us-east-1/oidc.json` with the corresponding settings:

```json
{
  "clusters": [
    {
      "cluster_name": "prod-us-east-1",
      "environment": "production",
      "issuer_url": "https://your-org.okta.com/oauth2/default",
      "client_id": "your-kubernetes-oidc-client-id",
      "username_claim": "email",
      "username_prefix": "oidc:",
      "groups_claim": "groups",
      "groups_prefix": "oidc:"
    }
  ]
}
```

If no OIDC configuration is supplied, ClaimBridge assumes `oidc:` prefixes for both usernames and groups.

```bash
# Optional for kubeadm: copy the API server manifest from the control-plane node into the input directory.
ssh control-plane-host 'sudo cat /etc/kubernetes/manifests/kube-apiserver.yaml' \
  > ./inputs/prod-us-east-1/kube-apiserver.yaml

# Read every YAML/JSON file in the directory and save the cluster's roles, bindings,
# and OIDC settings to the local workspace. Repeat with another directory and --cluster for each cluster.
cb ingest-k8s ./inputs/prod-us-east-1 --cluster prod-us-east-1 --env production
```

Keep raw log and Okta JSON files outside the Kubernetes input directory. Each `ingest-k8s` command appends RBAC objects to the workspace; use a fresh workspace to import a full replacement set, or click **Verify fix** on a dashboard finding to refresh the RBAC data from the cluster.

### 4. Collect Kubernetes Audit Logs

On a self-managed cluster, the API server uses an [audit policy](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) to decide which requests to record. An example is included in [policy.yaml](examples/live-okta-integrator/k8s/policy.yaml). Record at least `Metadata` for pods, `pods/exec`, secrets, and RBAC bindings; use `Request` or `RequestResponse` for pods if you want ClaimBridge to detect privileged pod creation. Avoid recording Secret contents. Enabling or changing these settings is a control-plane change made by your cluster administrator:

```text
--audit-policy-file=/etc/kubernetes/audit/policy.yaml
--audit-log-path=/var/log/kubernetes/audit/audit.log
```

Mount both the policy and the log directory into the kube-apiserver static pod.

```bash
# Copy the completed audit log from one control-plane node. Collect the same time range
# from every control-plane node if the cluster has more than one.
scp control-plane-host:/path/to/exported/audit.log ./inputs/prod-us-east-1-audit.jsonl

# Read audit.k8s.io/v1 records (JSON array or JSONL) and append them to the workspace.
# Use the same --cluster name that you used when importing this cluster's RBAC.
cb ingest-k8s-audit ./inputs/prod-us-east-1-audit.jsonl --cluster prod-us-east-1
```

For managed clusters, obtain the logs from the provider:

| Provider | Where to get Kubernetes audit logs | Preparation |
|---|---|---|
| Amazon EKS | Enable the cluster's `audit` control-plane log type, then export the `/aws/eks/<cluster>/cluster` log group from CloudWatch Logs or its S3 destination | Each log event message is a Kubernetes audit JSON object. Extract the message text, one object per line |
| Azure AKS | In the cluster's diagnostic settings, enable `kube-audit` or `kube-audit-admin` and send it to Log Analytics or a storage account | Extract each archived audit event from the resource log's `log` field, or reconstruct the Kubernetes audit fields from the `AKSAudit` / `AKSAuditAdmin` tables |
| Google GKE | Cloud Logging records Kubernetes API activity in Admin Activity and Data Access audit logs; enable Data Access logging to capture data reads | GKE's Cloud Audit Log format differs from native Kubernetes audit events. Convert the exported entries to the normalized event fields shown in the `kubernetes.audit_logs` array of the [included workspace](examples/live-okta-integrator/live-workspace-state.json) |

```bash
# EKS example: write the Kubernetes audit messages returned by CloudWatch Logs to JSONL.
# The AWS CLI follows pagination automatically; this example collects one time range in milliseconds.
aws logs filter-log-events \
  --log-group-name /aws/eks/prod-us-east-1/cluster \
  --log-stream-name-prefix kube-apiserver-audit \
  --start-time 1796083200000 \
  --query 'events[].message' --output json \
  | jq -c '.[] | fromjson' > ./inputs/prod-us-east-1-audit.jsonl
```

### 5. Run the Audit, Export Results, and Verify the Audit Trail

```bash
# Analyze the data already stored locally: build access paths, raise posture findings,
# correlate Okta and Kubernetes events, and validate Sigma rules. Save results to state.json.
# --window 30 correlates Okta and Kubernetes events that occurred within 30 minutes of each other.
cb audit --window 30

# First pull fresh users, groups, OIDC settings, and System Logs from Okta since the given time,
# then run the audit against those results and the Kubernetes data stored in the workspace.
# Add --json to print the summary as JSON.
cb audit --live --since 2026-12-01T00:00:00Z --window 30

# Print the correlated incidents saved by the latest audit.
cb correlate

# Revalidate the built-in Sigma rules against their test fixtures and show compiled KQL and SPL.
cb detections

# Write a report bundle to the given directory: summary, access paths, findings, and incidents
# as JSON; validated Sigma, KQL, and SPL files under detections/; and suggested remediation
# YAML under remediations/. Applying remediation YAML is left to the operator.
cb export ./claimbridge-export

# Recompute the SHA-256 hash chain in the workspace's audit.jsonl.
# Exits with a nonzero status if an entry was changed or is out of sequence.
cb verify-audit
```

`audit --window <minutes>` sets how far apart an Okta event and a Kubernetes event can be and still form a correlated incident. The default is 30 minutes. A smaller window reduces unrelated matches; a larger window captures slower sequences. The setting is saved with the workspace, but the explicit default applies whenever you run this CLI command, so pass the desired value each time. `audit --live` refreshes Okta only; Kubernetes logs must be imported again separately when you need newer events.

### 6. Review and Verify Fixes in the Dashboard

```bash
# Start the local dashboard for this workspace at http://127.0.0.1:8475.
# Map the ClaimBridge cluster name to the kubectl context used by Verify fix.
# Repeat --kube-context for additional clusters.
cb ui --kubeconfig ~/.kube/config --kube-context prod-us-east-1=prod-us-east-1-context

# Alternatively, serve every workspace under ./workspaces with a workspace switcher.
claimbridge ui --workspaces ./workspaces --default-workspace production \
  --kube-context prod-us-east-1=prod-us-east-1-context
```

While the dashboard is running against a live workspace, ClaimBridge keeps Okta System Logs and Kubernetes RBAC in sync in the background and re-runs the analysis only when something changes. The header shows **Live**, **Delayed**, or **Not synced** for each source. Findings and incidents whose risky conditions disappear are auto-resolved with evidence written to `audit.jsonl`. You can also click **Verify fix** for an on-demand check: ClaimBridge performs a fresh read-only pull from Okta and runs `kubectl get` against the mapped cluster context. If the condition is gone, the item is marked **resolved**; if it remains or a source cannot be read, it stays open and the dashboard explains why. For historical incidents, verification confirms that the affected user no longer has the underlying access; it does not change the original log events. Live sync and Verify fix need the Okta token from `OKTA_API_TOKEN` or from a private file passed with `--okta-token-file`. Pass `--poll-interval 0` to disable background sync. Stop the dashboard before importing more data with the CLI.

### 7. Ask the Built-In Assistant or Run the MCP Server

```bash
# Answer a question using the workspace's audit results. Uses Gemini when GEMINI_API_KEY is set;
# add --offline to use the built-in deterministic answers without calling Gemini.
cb agent "Which privileged cluster users lack phishing-resistant MFA?"

# Start the MCP server over standard input/output for an AI client, exposing only read tools.
cb mcp --read-only
```

### 8. Try It with Sample Data

```bash
# Load the bundled sample dataset into a separate workspace (replacing its contents) and audit it.
claimbridge --workspace ./workspaces/sample demo

# Open the dashboard for that sample workspace at http://127.0.0.1:8475.
claimbridge --workspace ./workspaces/sample ui
```

---

## Benchmarks & Audit Results

ClaimBridge was validated across three dimensions: real public Kubernetes RBAC manifests (Argo CD v2.13.2, ingress-nginx v1.12.0, and cert-manager v1.16.2 totaling 2.34 MB of YAML), the bundled sample-data cross-layer scenario, a live local HTTP stub exercising Okta API authentication and pagination, and a live pull from a real Okta Integrator organization.

| Benchmark / Check | Result |
|---|---|
| Real public K8s RBAC manifests parsed | **30 roles, 27 bindings** across Argo CD, ingress-nginx, and cert-manager (**19 privileged roles** identified) |
| Sample data access-path & posture audit | **16 access paths**, **6 of 8** privileged users flagged for missing FIDO2/WebAuthn MFA, **12 posture findings** in **23.8 ms** |
| Cross-layer log correlation | **4 of 4** multi-stage attack chains correlated across Okta System Logs and Kubernetes Audit Logs |
| Sigma detection validation & pySigma export | **8/8 rules validated**, **16/16 attack fixtures detected**, **0 false positives** on **17** benign fixtures, **8/8 compiled** to Sentinel KQL and Splunk SPL via `pySigma` |
| Live Okta Integrator validation | **43 Okta API calls**, **9 users**, **6 groups**, **83 System Log events**, **13 access paths**, **10 posture findings**, **13 correlated incidents** |
| Automated test suite | **27/27 tests passing** + live MCP stdio handshake verified on Linux and Windows CI |

See **[docs/RESULTS.md](docs/RESULTS.md)** for the full methodology, plain-English analysis, and dashboard screenshots backing up every number. The **[Technical Documentation PDF](docs/ClaimBridge_Technical_Documentation.pdf)** covers the architecture, Okta and Kubernetes ingestion, access-path analysis, log correlation, detection validation and audit trail.

---

## Known Limits

- **Read-only by design:** ClaimBridge never mutates Okta policies, group memberships, or live Kubernetes RBAC objects automatically; operators review and apply exported YAML diffs and Okta recommendations manually.
- **No live Okta tenant in CI:** Automated tests verify the Okta REST API client against a local HTTP stub server. A separate live run against a free Okta Integrator org is documented in the results report; its lab users are fictional, and Kubernetes identities were simulated with impersonation rather than real OIDC logins.
- **Short-lived token revocation visibility:** While ClaimBridge flags long OIDC token lifetimes and correlates post-suspension Kubernetes audit events, it cannot directly query in-memory token caches inside `kube-apiserver`.
- **Synthetic log validation:** Built-in Sigma validation checks rules against curated attack-like and benign log fixtures to verify logic correctness; production SIEM deployments should still tune thresholds against tenant-specific baselines.
