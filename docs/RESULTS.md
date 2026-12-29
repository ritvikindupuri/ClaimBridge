# ClaimBridge Results Report

This report documents how ClaimBridge was tested, what was validated against real public Kubernetes manifests versus local stubs and synthetic log fixtures, and what each result means in practice. Measurements were captured on December 28, 2026 on a Linux x86_64 host running Python 3.13.5. Screenshots in the Meridian Cloud sections are exact, unedited captures of the ClaimBridge dashboard loaded with that workspace. A later live validation against a real Okta Integrator org is documented in [Live Okta Integrator Validation](#live-okta-integrator-validation), with its own unedited dashboard captures.

## Executive Summary

- **Real public Kubernetes RBAC manifests parse cleanly at scale.** ClaimBridge ingested 2.34 MB of unmodified upstream YAML from **Argo CD v2.13.2**, **ingress-nginx v1.12.0**, and **cert-manager v1.16.2**, parsing **30 roles** and **27 bindings** and identifying **19 privileged roles** (such as cluster-wide secret readers and wildcard roles) with zero parsing errors.
- **End-to-end Okta-to-Kubernetes visibility exposes hidden MFA and offboarding gaps.** On the Meridian Cloud workspace (10 users, 7 groups, 2 clusters), ClaimBridge mapped **16 access paths**, flagged **6 of 8 privileged users** who lacked FIDO2/WebAuthn phishing-resistant MFA, caught **2 suspended/deprovisioned users** still bound to cluster roles, and detected a broad `.*` OIDC group-claim filter with a 480-minute token lifetime—completing the full audit in **23.8 ms**.
- **Cross-layer log correlation reconstructs multi-stage attacks.** Joining 11 Okta System Log events with 9 Kubernetes Audit Log events inside a 30-minute window produced **4 correlated incidents** (1 Critical, 3 High), including an MFA push-fatigue attack followed 6 minutes later by `kubectl exec`, secret listing, and privileged pod creation.
- **Every Sigma detection rule validates and compiles cleanly via pySigma.** All **8 of 8** Sigma rules caught 100% of synthetic attack-like events (16/16) with **0 false positives** across benign look-alike fixtures (17/17) and compiled directly to Microsoft Sentinel KQL and Splunk SPL using `pySigma`.
- **Live HTTP pagination, audit-chain tamper detection, and MCP stdio communication all pass.** All **27 automated tests** plus the end-to-end MCP stdio handshake smoke test pass on both Linux and Windows.

## Contents

1. [Key Terms](#key-terms)
2. [Overview & Posture Analysis](#overview--posture-analysis)
3. [Access-Path Graph & Remediation Findings](#access-path-graph--remediation-findings)
4. [Cross-Layer Log Correlation](#cross-layer-log-correlation)
5. [Sigma Validation & SIEM Compilation](#sigma-validation--siem-compilation)
6. [Real-World Public Kubernetes RBAC Benchmark](#real-world-public-kubernetes-rbac-benchmark)
7. [Live Okta Integrator Validation](#live-okta-integrator-validation)
8. [Scope, Honesty & Limitations](#scope-honesty--limitations)
9. [Appendix A: Automated Test Suite](#appendix-a-automated-test-suite)
10. [Appendix B: CLI Verification Output](#appendix-b-cli-verification-output)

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
| `CB-SIG-004` | Okta | 4 / 4 | 1 / 1 | Validated |
| `CB-SIG-005` | Kubernetes | 2 / 2 | 4 / 4 | Validated |
| `CB-SIG-006` | Kubernetes | 2 / 2 | 2 / 2 | Validated |
| `CB-SIG-007` | Kubernetes | 2 / 2 | 2 / 2 | Validated |
| `CB-SIG-008` | Cross-Layer | 1 / 1 | 2 / 2 | Validated |
| **Total** | **All Layers** | **16 / 16 (100%)** | **17 / 17 (0 FP)** | **8 / 8 pySigma** |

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

## Live Okta Integrator Validation

On December 29, 2026, ClaimBridge was run against a real, free **Okta Integrator** organization, `integrator-4615973.okta.com`, using a read-only pull with an SSWS API token. The Kubernetes side came from a local kind cluster named `claimbridge-live` with API-server audit logging enabled. The cluster was not exposed to the internet. The raw pull, the exported RBAC, and the audit records used for this run are stored in [`examples/live-okta-integrator/`](../examples/live-okta-integrator/). The organization administrator's email address is replaced with `admin@example` in every published file and screenshot.

### What Was Set Up in Okta

The lab identities are fictional people created through the Okta Management API and activated with `sendEmail=false`, so no activation email was sent. The free Integrator org only allows user email domains that match the org creator's domain, so the lab users use `@mail.grokbot.com` addresses instead of a reserved example domain.

| Okta object | Live state after seeding |
|---|---|
| Users | **9**: the org administrator plus 8 fictional lab users (Maya Chen, Alex Rivera, Priya Shah, Jordan Lee, Sam Okafor, Riley Nguyen, Devon Brooks, Casey Morgan) |
| Groups | **6**: `Everyone` and `Okta Administrators` (built-in), plus `k8s-cluster-admins`, `k8s-developers`, `k8s-readonly`, and `platform-oncall` |
| OIDC application | **Kubernetes OIDC (claimbridge-live)**, an OpenID Connect web app with all four `k8s-*`/`platform-oncall` groups assigned |
| Groups claim | `groups` claim added to the `default` authorization server for both the ID token and the access token, filter `REGEX` `.*` |
| Simulated privilege escalation | Casey Morgan added to `k8s-cluster-admins` and granted the Okta **Read-only Administrator** role (`user.account.privilege.grant`) |
| Offboarding gap | Devon Brooks **suspended** while still in `k8s-developers` and still holding a direct Kubernetes RoleBinding |
| Membership churn | Sam Okafor added to and then removed from `k8s-developers`; Casey Morgan removed from `k8s-readonly` |

### What Was Set Up in Kubernetes

The kind cluster ran Kubernetes v1.32 with an audit policy that records `RequestResponse` for pods, `pods/exec`, secrets, and RBAC bindings. RBAC was bound to Okta group names with the `oidc:` prefix, and one direct user binding was left for the suspended user:

| Binding | Subject | Role |
|---|---|---|
| ClusterRoleBinding `okta-k8s-cluster-admins` | Group `oidc:k8s-cluster-admins` | `cluster-admin` |
| RoleBinding `okta-platform-oncall` (namespace `payments`) | Group `oidc:platform-oncall` | `platform-oncall` (pod exec, secret read) |
| RoleBinding `okta-k8s-developers` (namespace `dev`) | Group `oidc:k8s-developers` | `edit` |
| ClusterRoleBinding `okta-k8s-readonly` | Group `oidc:k8s-readonly` | `view` |
| RoleBinding `devon-brooks-direct-payments` (namespace `payments`) | User `oidc:devon.brooks@mail.grokbot.com` | `edit` |

Kubernetes activity was generated with real API requests that used admin impersonation (`kubectl --as=oidc:<user> --as-group=oidc:<group>`), standing in for OIDC-authenticated users. The API server recorded each request, with the impersonated identity in `impersonatedUser`. ClaimBridge now attributes such events to the impersonated identity and keeps only the final audit stage of long-running requests such as `exec`. Of 27 impersonated audit records, **23** remained after dropping duplicate `ResponseStarted` records. During the test, Casey Morgan (acting as a cluster admin) also created ClusterRoleBinding `casey-escalation-test`, which grants `view` to `oidc:k8s-readonly`. That binding is part of the exported RBAC.

### Live Okta Pull

The command `claimbridge okta pull --since 2026-12-29T16:20:00Z` reads the org through the Okta API and stores a normalized workspace named **Live: integrator-4615973**.

| Pulled item | Count | Notes |
|---|---:|---|
| Okta API calls | **43** | Users (including explicit `SUSPENDED`/`DEPROVISIONED` listings), groups, group members, factors, admin roles, apps, app group assignments, authorization server claims and policies, and the System Log |
| Users | **9** | 8 `ACTIVE`, 1 `SUSPENDED` (Devon Brooks) |
| Groups | **6** | 4 lab groups plus 2 built-in groups |
| Group rules | **0** | None configured in the org |
| Applications | **8** | 7 Okta built-in apps plus the Kubernetes OIDC app |
| OIDC configurations derived | **1** | Kubernetes OIDC (claimbridge-live), `groups` claim, `REGEX` `.*` |
| System Log events | **83** | Published between 16:24:06 and 16:25:12 UTC (11:24–11:25 AM ET) |
| Pull warnings | **0** | No endpoint returned an error |

System Log events ingested, by `eventType`:

| eventType | Events |
|---|---:|
| `group.user_membership.add` | 12 |
| `application.user_membership.add` | 9 |
| `user.account.update_password` | 8 |
| `user.lifecycle.activate` | 8 |
| `user.lifecycle.create` | 8 |
| `user.mfa.factor.activate` | 8 |
| `group.application_assignment.add` | 4 |
| `group.lifecycle.create` | 4 |
| `application.lifecycle.update` | 3 |
| `directory.mapping.update` | 2 |
| `group.user_membership.remove` | 2 |
| `oauth2.claim.created` | 2 |
| `policy.mapping.create` | 2 |
| `app.oauth2.client.lifecycle.activate` | 1 |
| `app.oauth2.client.lifecycle.create` | 1 |
| `app.oauth2.credentials.lifecycle.create` | 1 |
| `application.lifecycle.create` | 1 |
| `application.provision.user.push_profile` | 1 |
| `application.provision.user.verify_exists` | 1 |
| `directory.app_user_profile.bootstrap` | 1 |
| `user.account.privilege.grant` | 1 |
| `user.account.subscriptions.update` | 1 |
| `user.lifecycle.suspend` | 1 |
| `user.session.clear` | 1 |
| **Total** | **83** |

The security-relevant events are all present: 12 group additions, 2 group removals, the Read-only Administrator grant, the suspension, the app creation, 4 group-to-app assignments, and 2 groups-claim creations. Every `user.mfa.factor.activate` event has the reason "User set up EMAIL_FACTOR factor". Okta records this automatically when a user is created, and it does not mean the user enrolled a multifactor authenticator.

### Live Access Paths and Posture Findings

After the Kubernetes RBAC and audit records were ingested, `claimbridge audit --window 30` mapped Okta users through their groups and the OIDC `groups` claim to Kubernetes roles.

| Metric | Live value | What it means |
|---|---:|---|
| Mapped access paths | **13** | 9 critical and 4 low-risk paths on `claimbridge-live` |
| Privileged users | **7** | Users who can reach cluster-admin, exec, or secret access |
| Privileged users without phishing-resistant MFA | **7 of 7** | The factors API returned no enrolled factors for any of the 8 lab users |
| Posture findings | **10** | 5 critical, 5 high |
| Kubernetes audit events ingested | **23** | Impersonated requests from 8 distinct `oidc:` users |
| Correlated incidents | **13** | 6 critical, 7 high, within the 30-minute window |

<p align="center">
  <img src="assets/results/live-overview.png" alt="ClaimBridge live Okta overview" width="100%" />
</p>
<p align="center"><b>Figure 5: Live Okta Integrator Workspace Overview — 13 Access Paths, 7 Privileged MFA Gaps, 13 Correlated Incidents, and the Broad groups Claim</b></p>

Figure 5 shows the dashboard with the **Live: integrator-4615973** workspace selected. The MFA chart shows 1 of 9 users with phishing-resistant MFA. That user is the org administrator, whose enrolled factors are Okta Verify (`signed_nonce`) and TOTP. The other 8 users show no enrolled factors. The OIDC table shows the live `groups` claim with `REGEX: .*`, which ClaimBridge marks as a broad claim leak. The 60-minute ID token lifetime is the default ClaimBridge uses when the authorization server policy list is empty, which it was for this org, so it is not a measured policy value.

The 13 access paths break down as follows:

| Okta user | Okta status | Okta group / binding | Kubernetes role | Risk |
|---|---|---|---|---|
| Alex Rivera | ACTIVE | `k8s-cluster-admins` | `cluster-admin` | Critical (100) |
| Casey Morgan | ACTIVE | `k8s-cluster-admins` | `cluster-admin` | Critical (100) |
| Maya Chen | ACTIVE | `k8s-cluster-admins` | `cluster-admin` | Critical (100) |
| Devon Brooks | SUSPENDED | `k8s-developers` | `edit` | Critical (100) |
| Devon Brooks | SUSPENDED | Direct user binding `devon-brooks-direct-payments` | `edit` | Critical (100) |
| Jordan Lee | ACTIVE | `k8s-developers` | `edit` | Critical (100) |
| Priya Shah | ACTIVE | `k8s-developers` | `edit` | Critical (100) |
| Alex Rivera | ACTIVE | `platform-oncall` | `platform-oncall` | Critical (97) |
| Riley Nguyen | ACTIVE | `platform-oncall` | `platform-oncall` | Critical (97) |
| Riley Nguyen | ACTIVE | `k8s-readonly` (`okta-k8s-readonly` and `casey-escalation-test`) | `view` | Low (25), 2 paths |
| Sam Okafor | ACTIVE | `k8s-readonly` (`okta-k8s-readonly` and `casey-escalation-test`) | `view` | Low (25), 2 paths |

The `edit` role is rated critical because the built-in Kubernetes `edit` ClusterRole can write secrets and create pods, and ClaimBridge treats those as privileged capabilities. Riley Nguyen and Sam Okafor each have two read-only paths because two separate ClusterRoleBindings grant the same access: the original `okta-k8s-readonly` and `casey-escalation-test`, created during the escalation test. The dashboard now shows the binding kind and name on every row. Both bindings must be removed to revoke that access.

<p align="center">
  <img src="assets/results/live-access-paths.png" alt="ClaimBridge live access paths and findings" width="100%" />
</p>
<p align="center"><b>Figure 6: Live Access-Path Graph and Posture Findings — Suspended User Devon Brooks Still Bound to the Cluster</b></p>

Figure 6 lists each Okta identity, its MFA posture, the Okta group or direct binding, and the Kubernetes role it reaches. Each row also names the Kubernetes binding that grants the access. Devon Brooks is marked **SUSPENDED** on two critical paths: one through `k8s-developers` and one through the direct user binding. The findings panel lists all 10 posture findings:

| Finding | Severity | Count |
|---|---|---:|
| Privileged cluster user lacks phishing-resistant MFA (Alex Rivera, Casey Morgan, Maya Chen) | Critical | 3 |
| Direct Kubernetes binding left behind for suspended user Devon Brooks | Critical | 1 |
| Suspended Okta user still mapped to `claimbridge-live` (Devon Brooks via `k8s-developers`) | Critical | 1 |
| Overly broad OIDC group-claim filter on Kubernetes OIDC (claimbridge-live) | High | 1 |
| Privileged cluster user lacks phishing-resistant MFA (Devon Brooks, Jordan Lee, Priya Shah, Riley Nguyen) | High | 4 |

### Live Cross-Layer Correlation

ClaimBridge joined the 83 live Okta System Log events with the 23 Kubernetes audit events using a 30-minute window. It produced **13 incidents**: 6 critical and 7 high.

| Correlation rule | Incidents | Users |
|---|---:|---|
| CB-CORR-002: Okta group or privilege grant followed by sensitive Kubernetes action | 6 | Maya Chen, Alex Rivera, Jordan Lee, Devon Brooks, Riley Nguyen, Casey Morgan |
| CB-CORR-003: New Okta MFA factor activation followed by cluster secret/exec access | 6 | Maya Chen, Alex Rivera, Jordan Lee, Riley Nguyen, Devon Brooks, Casey Morgan |
| CB-CORR-005: Suspended Okta user retained Kubernetes activity | 1 | Devon Brooks (2 Kubernetes requests after the 16:25:12 UTC suspension) |
| CB-CORR-001: MFA push fatigue followed by Kubernetes access | 0 | No push or deny events occurred |
| CB-CORR-004: OIDC claim or policy change followed by privileged activity | 0 | The claim events were `oauth2.claim.created`, which this rule does not match |

<p align="center">
  <img src="assets/results/live-incidents.png" alt="ClaimBridge live correlated incidents" width="100%" />
</p>
<p align="center"><b>Figure 7: Live Correlated Incidents — Okta Group Grants, Factor Activations, and the Suspended User's Later Kubernetes Requests</b></p>

Figure 7 shows the incident list and the timeline of the selected incident, which ties an Okta group membership change to later Kubernetes requests by the same person. Two caveats apply to these correlations. First, the CB-CORR-002 incident for Casey Morgan is anchored on Casey's earlier addition to `k8s-readonly` at 16:24:48 UTC, because the rule reports the first matching grant for that user. The later escalation into `k8s-cluster-admins` at 16:25:04 UTC and the admin-role grant at 16:25:05 UTC are in the same window but are not the grant named in the incident. Second, all six CB-CORR-003 incidents come from the automatic `EMAIL_FACTOR` activation that Okta logs when a user is created. They are real System Log events, but they are not evidence that anyone enrolled a new authenticator. In a production tenant, this rule should be read together with the factor type.

### Sigma Rules on the Live Events

The 8 Sigma rules were evaluated against the events loaded in the live workspace. This is separate from the built-in fixture validation, which passes 8/8. After the initial live run missed two types of events, CB-SIG-004 and CB-SIG-005 were extended and the audit was rerun offline against the saved live workspace.

| Rule | Layer | Live matches | Matched subjects |
|---|---|---:|---|
| CB-SIG-001 Okta MFA Push Fatigue Denial Burst | Okta | 0 | None |
| CB-SIG-002 Okta Privileged Kubernetes Group Membership Grant | Okta | 10 | `k8s-cluster-admins`, `k8s-developers`, `k8s-readonly` |
| CB-SIG-003 Okta New MFA Factor Activated | Okta | 8 | All 8 lab users (automatic `EMAIL_FACTOR` setup) |
| CB-SIG-004 Okta OIDC Authorization Server Claim Modified | Okta | 2 | Organization administrator (two `oauth2.claim.created` events) |
| CB-SIG-005 Kubernetes Pod Exec by OIDC User | Kubernetes | 5 | Alex Rivera, Casey Morgan, Jordan Lee (2), Riley Nguyen |
| CB-SIG-006 Kubernetes Secrets Bulk List by OIDC Identity | Kubernetes | 4 | Casey Morgan, Devon Brooks, Maya Chen, Riley Nguyen |
| CB-SIG-007 Kubernetes ClusterRoleBinding Created or Patched by OIDC User | Kubernetes | 1 | Casey Morgan (`casey-escalation-test`) |
| CB-SIG-008 Cross-Layer Post-Grant Privileged Pod Creation | Kubernetes | 1 | Casey Morgan (`casey-debug-privileged`, privileged and `hostPID`) |

Seven of the eight rules matched live events, for a total of **31 matches**. In the initial run, five rules matched 24 events. CB-SIG-005 then missed all five `kubectl exec` requests because exec over the WebSocket protocol is audited as verb `get`, while the rule required `create`; it now matches both `create` and `get`, while ordinary pod reads remain unmatched. CB-SIG-004 missed the claim changes because Okta logs creation of a new claim as `oauth2.claim.created`; it now also matches `oauth2.claim.created` and `oauth2.claim.updated`.

A screen recording of this live run is in `docs/demo.mp4`.

### Verification of Remediation

The dashboard's **Verify fix** action was tested automatically against local copies of this workspace, using a stub Okta server and stubbed Kubernetes reads. It left findings and incidents open while their conditions remained, closed them after simulated changes removed those conditions, preserved the result across reloads and audit reruns, and recorded each check in the hash-chained audit trail. It also left items open when either source failed to return data. No remediation was applied to the real Okta organization or the kind cluster as part of these tests.

### Real vs. Synthetic in This Validation

- **Real:** The Okta org, its users, groups, memberships, OIDC app, groups claims, admin-role grant, suspension, and all 83 System Log events were produced by the live Okta Integrator API. The Kubernetes RBAC objects and all audit records were produced by a real kind API server, including the privileged pod, the secret reads, the exec sessions, and the ClusterRoleBinding created by the impersonated cluster admin.
- **Simulated:** The 8 lab users are fictional and never signed in, so there is no real Okta-to-Kubernetes OIDC login. Kubernetes saw them through admin impersonation, and the kind API server was not configured to trust Okta as an OIDC issuer. The exported kube-apiserver manifest includes the six `--oidc-*` flags that declare the intended mapping (issuer `https://integrator-4615973.okta.com/oauth2/default`, username and groups prefix `oidc:`). Those flags were added to the exported copy and were not running on the cluster.
- **MFA posture:** The factors API returned no enrolled factors for the lab users, and Okta Verify or WebAuthn cannot be enrolled for them through the API. The "no MFA" posture is therefore what Okta reports, not a measured choice by real users.

---

## Scope, Honesty & Limitations

- **What was tested on real external data:** Upstream Kubernetes YAML manifests from Argo CD, cert-manager, and ingress-nginx were downloaded and parsed unmodified; `pySigma` ran live to compile all 8 rules into KQL and SPL; the MCP server was verified live over stdio using the official MCP client SDK.
- **What was tested with local stubs or synthetic data:** The live Okta REST API client (including `SSWS` authorization headers and `Link` pagination) was verified against a local HTTP stub server. The live Integrator run documented above later exercised the same client against a real Okta org, with fictional lab users and impersonated Kubernetes identities as described there. The Meridian Cloud workspace and Sigma validation events are realistic synthetic fixtures modeled on official Okta System Log and `audit.k8s.io/v1` schemas; 100% pass rates on synthetic validation events confirm rule logic correctness, not real-world SOC precision or recall.

---

## Appendix A: Automated Test Suite

<details>
<summary>Click to expand full pytest output (27 passed)</summary>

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
tests/test_live_okta.py::test_live_pull_collects_apps_claims_roles_and_stops_log_polling PASSED
tests/test_live_okta.py::test_audit_live_flag_pulls_then_audits PASSED
tests/test_live_okta.py::test_impersonated_audit_events_use_effective_identity PASSED
tests/test_live_okta.py::test_sigma_hits_on_loaded_events PASSED
tests/test_live_okta.py::test_dashboard_workspace_switcher PASSED
tests/test_mcp.py::test_secret_redaction PASSED
tests/test_mcp.py::test_mcp_read_only_vs_full_tools PASSED
tests/test_verification.py::test_kubernetes_fix_requires_fresh_read_and_persists PASSED
tests/test_verification.py::test_okta_membership_fix_resolves_incident_and_mfa_finding PASSED
tests/test_verification.py::test_claim_fix_checks_both_token_types PASSED
tests/test_verification.py::test_verification_fails_closed[okta] PASSED
tests/test_verification.py::test_verification_fails_closed[k8s] PASSED
tests/test_verification.py::test_verification_fails_closed[offline] PASSED
tests/test_verification.py::test_verification_fails_closed[wrong_org] PASSED
tests/test_verification.py::test_dashboard_has_no_demo_reset_endpoint PASSED
tests/test_verification.py::test_live_detection_forms PASSED

27 passed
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
CB-SIG-004 [VALIDATED] (okta, pySigma) Okta OIDC Authorization Server Claim Modified — attack 4/4, benign 1/1
CB-SIG-005 [VALIDATED] (kubernetes, pySigma) Kubernetes Pod Exec by OIDC User — attack 2/2, benign 4/4
CB-SIG-006 [VALIDATED] (kubernetes, pySigma) Kubernetes Secrets Bulk List by OIDC Identity — attack 2/2, benign 2/2
CB-SIG-007 [VALIDATED] (kubernetes, pySigma) Kubernetes ClusterRoleBinding Created or Patched by OIDC User — attack 2/2, benign 2/2
CB-SIG-008 [VALIDATED] (cross_layer, pySigma) Cross-Layer Post-Grant Privileged Pod Creation — attack 1/1, benign 2/2
```

</details>
