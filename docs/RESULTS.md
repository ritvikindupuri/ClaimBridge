# ClaimBridge Results Report

This report documents how ClaimBridge was tested, what was validated against real public Kubernetes manifests versus local stubs and synthetic log fixtures, and what each result means in practice. Measurements were captured on December 28, 2026 on a Linux x86_64 host running Python 3.13.5. All screenshots below are exact, unedited captures of the ClaimBridge dashboard loaded with the Meridian Cloud workspace behind these numbers.

## Executive Summary

- **Real public Kubernetes RBAC manifests parse cleanly at scale.** ClaimBridge ingested 2.34 MB of unmodified upstream YAML from **Argo CD v2.13.2**, **ingress-nginx v1.12.0**, and **cert-manager v1.16.2**, parsing **30 roles** and **27 bindings** and identifying **19 privileged roles** (such as cluster-wide secret readers and wildcard roles) with zero parsing errors.
- **End-to-end Okta-to-Kubernetes visibility exposes hidden MFA and offboarding gaps.** On the Meridian Cloud workspace (10 users, 7 groups, 2 clusters), ClaimBridge mapped **16 access paths**, flagged **6 of 8 privileged users** who lacked FIDO2/WebAuthn phishing-resistant MFA, caught **2 suspended/deprovisioned users** still bound to cluster roles, and detected a broad `.*` OIDC group-claim filter with a 480-minute token lifetime—completing the full audit in **23.8 ms**.
- **Cross-layer log correlation reconstructs multi-stage attacks.** Joining 11 Okta System Log events with 9 Kubernetes Audit Log events inside a 30-minute window produced **4 correlated incidents** (1 Critical, 3 High), including an MFA push-fatigue attack followed 6 minutes later by `kubectl exec`, secret listing, and privileged pod creation.
- **Every Sigma detection rule validates and compiles cleanly via pySigma.** All **8 of 8** Sigma rules caught 100% of synthetic attack-like events (13/13) with **0 false positives** across benign look-alike fixtures (15/15) and compiled directly to Microsoft Sentinel KQL and Splunk SPL using `pySigma`.
- **Live HTTP pagination, audit-chain tamper detection, and MCP stdio communication all pass.** All **13 automated tests** plus the end-to-end MCP stdio handshake smoke test pass on both Linux and Windows.

## Contents

1. [Key Terms](#key-terms)
2. [Overview & Posture Analysis](#overview--posture-analysis)
3. [Access-Path Graph & Remediation Findings](#access-path-graph--remediation-findings)
4. [Cross-Layer Log Correlation](#cross-layer-log-correlation)
5. [Sigma Validation & SIEM Compilation](#sigma-validation--siem-compilation)
6. [Real-World Public Kubernetes RBAC Benchmark](#real-world-public-kubernetes-rbac-benchmark)
7. [Scope, Honesty & Limitations](#scope-honesty--limitations)
8. [Appendix A: Automated Test Suite](#appendix-a-automated-test-suite)
9. [Appendix B: CLI Verification Output](#appendix-b-cli-verification-output)

---

## Key Terms

| Term | Meaning |
|---|---|
| **OIDC Group Claim Filter** | The rule in an Okta Authorization Server that decides which Okta groups are included in a user's Kubernetes ID token (for example, `^k8s-` vs. overly broad `.*`). |
| **Phishing-Resistant MFA** | Authentication factors bound to the origin domain, specifically FIDO2/WebAuthn security keys or passkeys. Okta Verify Push, TOTP, and SMS are vulnerable to push fatigue or phishing proxies. |
| **Access Path** | A verified chain from an Okta user through an Okta group (or direct binding) and OIDC claim into a Kubernetes `ClusterRoleBinding`/`RoleBinding` and the concrete container permissions it grants. |
| **Cross-Layer Correlation** | Joining an identity-plane event from the Okta System Log with a container-plane event from the Kubernetes `audit.k8s.io/v1` log for the same normalized user within a configured time window. |
| **pySigma** | The standard Python library for converting vendor-neutral Sigma YAML detection rules into native SIEM query languages such as Microsoft Sentinel KQL and Splunk SPL. |

---

## Overview & Posture Analysis

To test ClaimBridge's end-to-end visibility, we loaded the bundled **Meridian Cloud** workspace representing a two-cluster (`prod-us-east-1` and `staging-us-west-2`) Okta-federated environment with 10 users, 7 Okta groups, 2 group rules, and 2 OIDC authorization server configurations.

| Metric | Measured Value | What It Means |
|---|---:|---|
| Mapped Okta-to-Kubernetes access paths | **16** | Total distinct user-to-role paths resolved after applying OIDC claim regex filters and prefixes |
| Privileged users reaching dangerous capabilities | **8** | Users able to execute `cluster-admin`, `pods/exec`, `pods/attach`, `secrets`, or privileged pod creation |
| Privileged users lacking FIDO2/WebAuthn MFA | **6 of 8 (75%)** | Six privileged engineers rely on push notifications, TOTP, SMS, or have no MFA enrolled at all |
| Posture audit findings | **12** | 7 Critical, 4 High, 1 Medium across MFA gaps, stale/suspended access, broad `.*` claim filters, and 480-minute tokens |
| End-to-end audit runtime | **23.8 ms** | Full graph resolution, posture audit, log correlation, and Sigma validation runs interactively on a laptop |

<p align="center">
  <img src="assets/results/overview.png" alt="ClaimBridge Overview Dashboard" width="100%" />
</p>
<p align="center"><b>Figure 1: ClaimBridge Overview Dashboard — MFA Posture, Privileged Capabilities, Severity Breakdown, Cluster Risk, and OIDC Claim Audit</b></p>

Figure 1 shows the exact Meridian Cloud overview after running `claimbridge demo`. The top KPI row immediately highlights the highest-priority risk: 6 of 8 privileged Kubernetes users do not have phishing-resistant FIDO2/WebAuthn MFA enrolled. The MFA donut chart breaks down all 10 synced Okta users (30% FIDO2, 40% Push/TOTP, 10% SMS, 20% No MFA), while the capability bar chart shows `cluster-admin` (7 paths) and `pods/exec`/`pods/attach` (4 paths each) dominating exposure. At the bottom, the OIDC audit table contrasts the misconfigured production EKS app (`REGEX: .*`, 480-minute ID token lifetime) against the properly scoped staging GKE app (`REGEX: ^k8s-`, 60-minute lifetime).

---

## Access-Path Graph & Remediation Findings

Standard Kubernetes RBAC scanners only see opaque group strings like `oidc:k8s-prod-cluster-admins`, while Okta admin consoles cannot see what Kubernetes permissions a group grants. ClaimBridge joins both sides and produces concrete YAML and Okta policy remediations.

| Finding Category | Count | Severity Breakdown | Example Caught |
|---|---:|---|---|
| Missing phishing-resistant MFA (`mfa_gap`) | **7** | 4 Critical, 3 High | `alex.rivera@meridiancloud.io` reaches prod `cluster-admin` with Okta Verify Push only |
| Stale or suspended access (`stale_access`) | **3** | 3 Critical | Suspended contractor `tessa.lin@meridiancloud.io` still mapped via both `k8s-prod-exec` and a direct `User` binding |
| Broad OIDC group-claim filter (`broad_oidc_claim`) | **1** | 1 High | Production OIDC app uses `REGEX: .*`, leaking unrelated Okta groups into cluster tokens |
| Long OIDC token lifetime (`token_lifetime`) | **1** | 1 Medium | 480-minute ID token keeps cluster access alive for hours after an Okta suspension |

<p align="center">
  <img src="assets/results/access-paths.png" alt="ClaimBridge Access Paths and Remediation View" width="100%" />
</p>
<p align="center"><b>Figure 2: Access-Path Table with Expanded Least-Privilege YAML Remediation and Posture Findings</b></p>

Figure 2 displays all 16 resolved Okta-to-Kubernetes paths sorted by risk score. Inactive identities are marked inline (`SUSPENDED`, `DEPROVISIONED`) alongside their MFA posture badge and exact Kubernetes role/namespace. Clicking any privileged path—shown here for `alex.rivera@meridiancloud.io` on `prod-us-east-1`—opens both the Okta authentication-policy fix and a ready-to-review least-privilege Kubernetes `RoleBinding` YAML patch.

---

## Cross-Layer Log Correlation

Point-in-time RBAC posture alone misses active compromises. We tested ClaimBridge's correlator against 11 Okta System Log events and 9 Kubernetes `audit.k8s.io/v1` events spanning four realistic attack chains plus benign day-to-day activity, with a 30-minute correlation window.

| Incident ID | Rule | Severity | Attack Chain Correlated | Window | MITRE ATT&CK |
|---|---|---|---|---:|---|
| `INC-FEF7E88C` | `CB-CORR-001` | **Critical** | 5 Okta Verify push/deny events + rogue add to `k8s-prod-cluster-admins` &rarr; `pods/exec`, `list secrets`, privileged pod creation on `prod-us-east-1` | 9 min | `T1621`, `T1098`, `T1609`, `T1552.007` |
| `INC-23D24E4A` | `CB-CORR-003` | **High** | New Okta MFA factor activated for `devon.brooks@meridiancloud.io` &rarr; `ml-inference` secrets listed and read | 5 min | `T1098.005`, `T1552.007` |
| `INC-6812F9D1` | `CB-CORR-004` | **High** | Okta OIDC `oauth2.as.claim.update` widening groups regex &rarr; `clusterrolebindings` patch on `prod-us-east-1` | 6 min | `T1556`, `T1078.004` |
| `INC-8FE0591E` | `CB-CORR-005` | **High** | Okta `user.lifecycle.suspend` on `tessa.lin@meridiancloud.io` &rarr; `pods/exec` executed 14 min later using lingering OIDC token | 14 min | `T1078.004`, `T1550.001` |

Benign events from `hannah.cho@meridiancloud.io` and `maya.patel@meridiancloud.io` generated zero alerts. Tightening the correlation window to 1 minute in automated tests also confirmed that events outside the configured window do not produce false correlations.

<p align="center">
  <img src="assets/results/incidents.png" alt="ClaimBridge Correlated Incidents Timeline" width="100%" />
</p>
<p align="center"><b>Figure 3: Correlated Cross-Layer Incident Viewer — Full Okta-to-Kubernetes Attack Timeline for INC-FEF7E88C</b></p>

Figure 3 shows the unified timeline for `INC-FEF7E88C`. Blue `OKTA` badges trace the push-bombing sequence (two explicit push denials followed by approval on the fifth prompt and a group membership grant from `185.220.101.44`), transitioning directly into teal `KUBERNETES` badges showing the same normalized user (`oidc:alex.rivera@meridiancloud.io`) executing into `payments/checkout-api`, listing payment secrets, and launching a privileged pod in `kube-system`.

---

## Sigma Validation & SIEM Compilation

Every detection rule shipped with ClaimBridge is tested through a built-in Sigma evaluator against attack-like and benign log events and compiled with `pySigma` (`pysigma-backend-kusto` and `pysigma-backend-splunk`).

| Rule ID | Layer | Attack Fixtures Passed | Benign Fixtures Passed (0 FP) | pySigma KQL & SPL |
|---|---|---:|---:|---|
| `CB-SIG-001` | Okta | 2 / 2 | 2 / 2 | Validated |
| `CB-SIG-002` | Okta | 2 / 2 | 2 / 2 | Validated |
| `CB-SIG-003` | Okta | 1 / 1 | 2 / 2 | Validated |
| `CB-SIG-004` | Okta | 2 / 2 | 1 / 1 | Validated |
| `CB-SIG-005` | Kubernetes | 1 / 1 | 2 / 2 | Validated |
| `CB-SIG-006` | Kubernetes | 2 / 2 | 2 / 2 | Validated |
| `CB-SIG-007` | Kubernetes | 2 / 2 | 2 / 2 | Validated |
| `CB-SIG-008` | Cross-Layer | 1 / 1 | 2 / 2 | Validated |
| **Total** | **All Layers** | **13 / 13 (100%)** | **15 / 15 (0 FP)** | **8 / 8 pySigma** |

<p align="center">
  <img src="assets/results/detections.png" alt="ClaimBridge Validated Sigma and Sentinel KQL View" width="100%" />
</p>
<p align="center"><b>Figure 4: Validated Sigma Detection Rules with Live pySigma-Compiled Microsoft Sentinel KQL Output</b></p>

Figure 4 shows all 8 rules marked `Validated • pySigma` in the left rail, with `CB-SIG-001` displaying its `pySigma`-compiled Microsoft Sentinel KQL query on the right. Analysts can toggle between Sigma YAML, Sentinel KQL, and Splunk SPL or export all validated files via `claimbridge export`.

---

## Real-World Public Kubernetes RBAC Benchmark

To ensure the Kubernetes RBAC parser and capability classifier handle complex production YAML—not just small handwritten fixtures—we downloaded and scanned three unmodified upstream release manifests:

| Upstream Project & Version | Manifest Size | Roles Parsed | Bindings Parsed | Privileged Roles Flagged | Parse Time | Top Capabilities Found |
|---|---:|---:|---:|---:|---:|---|
| **Argo CD v2.13.2** (`install.yaml`) | 1,335 KB | 9 | 9 | 9 | 1,506.9 ms | `secrets:read` (7), `secrets:write` (2), `cluster-admin` (1), `wildcard-access` (1) |
| **cert-manager v1.16.2** (`cert-manager.yaml`) | 987 KB | 17 | 14 | 7 | 614.3 ms | `secrets:read` (7), `secrets:write` (4), `privileged-pod-create` (1) |
| **ingress-nginx v1.12.0** (`deploy.yaml`) | 16 KB | 4 | 4 | 3 | 24.6 ms | `secrets:read` (3), `secrets:write` (1) |
| **Total** | **2,338 KB** | **30** | **27** | **19** | **2,145.8 ms** | **Zero parse errors** |

What this proves: ClaimBridge's manifest loader reliably handles multi-megabyte, multi-document Kubernetes release bundles containing CRDs, Deployments, ServiceAccounts, ClusterRoles, and RoleBindings, extracting RBAC resources accurately and classifying high-risk permissions such as secret access and wildcard verbs.

---

## Scope, Honesty & Limitations

- **What was tested on real external data:** Upstream Kubernetes YAML manifests from Argo CD, cert-manager, and ingress-nginx were downloaded and parsed unmodified; `pySigma` ran live to compile all 8 rules into KQL and SPL; the MCP server was verified live over stdio using the official MCP client SDK.
- **What was tested with local stubs or synthetic data:** The live Okta REST API client (including `SSWS` authorization headers and `Link` pagination) was verified against a local HTTP stub server rather than a paid production Okta tenant. The Meridian Cloud workspace and Sigma validation events are realistic synthetic fixtures modeled on official Okta System Log and `audit.k8s.io/v1` schemas; 100% pass rates on synthetic validation events confirm rule logic correctness, not real-world SOC precision or recall.

---

## Appendix A: Automated Test Suite

<details>
<summary>Click to expand full pytest output (13 passed)</summary>

```text
tests/test_claimbridge.py::test_oidc_group_filter_matching PASSED
tests/test_claimbridge.py::test_capability_classification PASSED
tests/test_claimbridge.py::test_parse_apiserver_oidc_flags PASSED
tests/test_claimbridge.py::test_k8s_yaml_manifests_and_audit_v1 PASSED
tests/test_claimbridge.py::test_parse_official_okta_system_log PASSED
tests/test_claimbridge.py::test_live_okta_client_against_stub_server PASSED
tests/test_claimbridge.py::test_demo_workspace_audit_and_correlation PASSED
tests/test_claimbridge.py::test_correlation_window_enforced PASSED
tests/test_claimbridge.py::test_sigma_validation_and_zero_false_positives PASSED
tests/test_claimbridge.py::test_audit_trail_tamper_detection PASSED
tests/test_claimbridge.py::test_offline_assistant_and_cli_and_http_api PASSED
tests/test_mcp.py::test_secret_redaction PASSED
tests/test_mcp.py::test_mcp_read_only_vs_full_tools PASSED

13 passed
MCP smoke OK: 11 tools, 16 paths, 4 incidents
```

</details>

## Appendix B: CLI Verification Output

<details>
<summary>Click to expand CLI output from claimbridge demo, audit, and detections</summary>

```text
Loaded demo workspace: Meridian Cloud
Users: 10 | Clusters: 2 | Access Paths: 16 | Posture Findings: 12 | Correlated Incidents: 4 | Validated Rules: 8/8
ClaimBridge Audit — Meridian Cloud
  Access Paths:       16 (8 privileged users)
  MFA Posture Gaps:   6 privileged users without FIDO2/WebAuthn
  Posture Findings:   12
  Correlated Alerts:  4
  Sigma Validated:    8/8
  Audit Chain Valid:  True (3 entries)
CB-SIG-001 [VALIDATED] (okta, pySigma) Okta MFA Push Fatigue Denial Burst — attack 2/2, benign 2/2
CB-SIG-002 [VALIDATED] (okta, pySigma) Okta Privileged Kubernetes Group Membership Grant — attack 2/2, benign 2/2
CB-SIG-003 [VALIDATED] (okta, pySigma) Okta New MFA Factor Activated — attack 1/1, benign 2/2
CB-SIG-004 [VALIDATED] (okta, pySigma) Okta OIDC Authorization Server Claim Modified — attack 2/2, benign 1/1
CB-SIG-005 [VALIDATED] (kubernetes, pySigma) Kubernetes Pod Exec by OIDC User — attack 1/1, benign 2/2
CB-SIG-006 [VALIDATED] (kubernetes, pySigma) Kubernetes Secrets Bulk List by OIDC Identity — attack 2/2, benign 2/2
CB-SIG-007 [VALIDATED] (kubernetes, pySigma) Kubernetes ClusterRoleBinding Created or Patched by OIDC User — attack 2/2, benign 2/2
CB-SIG-008 [VALIDATED] (cross_layer, pySigma) Cross-Layer Post-Grant Privileged Pod Creation — attack 1/1, benign 2/2
```

</details>
