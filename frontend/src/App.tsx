import { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  GitBranch,
  Lock,
  MessageSquare,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { ClaimBridgeLogo } from "./components/Logo";
import { CapabilityBarChart, MfaDonutChart, SeverityBreakdownChart } from "./components/Charts";

interface Summary {
  organization: string;
  updated_at: string;
  window_minutes: number;
  counts: {
    users: number;
    groups: number;
    clusters: number;
    okta_logs: number;
    k8s_logs: number;
    access_paths: number;
    privileged_users: number;
    privileged_users_without_fido2: number;
    findings: number;
    incidents: number;
    unresolved_incidents?: number;
    resolved_incidents?: number;
    unresolved_findings?: number;
    resolved_findings?: number;
    detections_total: number;
    detections_validated: number;
  };
  mfa_posture: Record<string, number>;
  capabilities: Record<string, number>;
  findings_by_severity: Record<string, number>;
  incidents_by_severity: Record<string, number>;
  unresolved_incidents_by_severity?: Record<string, number>;
  unresolved_findings_by_severity?: Record<string, number>;
  cluster_risk: Record<string, { paths: number; privileged_paths: number; findings: number; incidents: number; unresolved_incidents?: number; unresolved_findings?: number }>;
  audit_chain: { valid: boolean; entries: number; head_hash?: string };
}

interface OidcConfig {
  app_name: string;
  issuer_url: string;
  groups_claim_name: string;
  groups_claim_filter_type: string;
  groups_claim_filter_value: string;
  id_token_lifetime_minutes: number;
  cluster_targets: string[];
}

interface AccessPath {
  id: string;
  user_email: string;
  user_name: string;
  user_status: string;
  mfa_posture: string;
  okta_group: string;
  oidc_claim_value: string;
  cluster: string;
  environment: string;
  binding_kind: string;
  binding_name: string;
  namespace: string;
  role_name: string;
  capabilities: string[];
  risk_level: string;
  risk_score: number;
  flags: string[];
  remediation_yaml: string;
  okta_recommendation: string;
}

interface Verification {
  checked_at: string;
  result: "fixed" | "still_present" | "error";
  message: string;
  checked: { source: string; detail: string }[];
}

interface PostureFinding {
  status?: string;
  verification?: Partial<Verification>;
  id: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  cluster: string;
  subject: string;
  remediation: string;
}

interface TimelineEvent {
  layer: string;
  timestamp: string;
  event_type: string;
  actor: string;
  target: string;
  outcome: string;
  ip: string;
  summary: string;
}

interface Incident {
  verification?: Partial<Verification>;
  id: string;
  rule_id: string;
  title: string;
  severity: string;
  status: string;
  actor_email: string;
  target_email: string;
  cluster: string;
  first_seen: string;
  last_seen: string;
  mitre_techniques: string[];
  summary: string;
  timeline: TimelineEvent[];
  recommended_actions: string[];
}

interface Detection {
  id: string;
  title: string;
  layer: string;
  severity: string;
  mitre_techniques: string[];
  description: string;
  sigma_yaml: string;
  sentinel_kql: string;
  splunk_spl: string;
  validated: boolean;
  attack_passed: number;
  attack_total: number;
  benign_passed: number;
  benign_total: number;
  converter_used: string;
}

type Tab = "overview" | "paths" | "incidents" | "detections" | "assistant";

function sevBadge(sev: string) {
  const s = sev.toLowerCase();
  if (s === "critical") return "bg-rose-50 text-rose-700 border-rose-200";
  if (s === "high") return "bg-orange-50 text-orange-700 border-orange-200";
  if (s === "medium") return "bg-amber-50 text-amber-700 border-amber-200";
  return "bg-sky-50 text-sky-700 border-sky-200";
}

function mfaBadge(posture: string) {
  if (posture === "phishing_resistant") return { text: "FIDO2 / WebAuthn", cls: "bg-teal-50 text-teal-700 border-teal-200" };
  if (posture === "push_or_totp") return { text: "Push / TOTP", cls: "bg-blue-50 text-blue-700 border-blue-200" };
  if (posture === "weak_sms_or_email") return { text: "SMS Only", cls: "bg-amber-50 text-amber-700 border-amber-200" };
  return { text: "No MFA", cls: "bg-rose-50 text-rose-700 border-rose-200" };
}

function VerificationEvidence({ verification }: { verification?: Partial<Verification> }) {
  if (!verification || !verification.checked_at) return null;
  const fixed = verification.result === "fixed";
  const error = verification.result === "error";
  const color = fixed
    ? "border-teal-200 bg-teal-50 text-teal-900"
    : error
      ? "border-rose-200 bg-rose-50 text-rose-800"
      : "border-amber-200 bg-amber-50 text-amber-900";
  return (
    <div role="status" className={`mt-3 rounded-lg border p-3 text-xs ${color}`}>
        <p className="font-semibold">{fixed ? "Fix verified" : error ? "Verification unavailable" : "Still open"}</p>
        <p className="mt-1">{verification.message}</p>
        <p className="mt-1 opacity-80">Checked {new Date(verification.checked_at).toLocaleString()}</p>
        {(verification.checked || []).length > 0 && (
          <ul className="mt-1 list-disc space-y-0.5 pl-4 opacity-80">
            {(verification.checked || []).map((c, idx) => (
              <li key={idx}>{c.source}: {c.detail}</li>
            ))}
          </ul>
        )}
      </div>
  );
}

export default function App() {
  const [tab, setTab] = useState<Tab>("overview");
  const [summary, setSummary] = useState<Summary | null>(null);
  const [oidcConfigs, setOidcConfigs] = useState<OidcConfig[]>([]);
  const [paths, setPaths] = useState<AccessPath[]>([]);
  const [findings, setFindings] = useState<PostureFinding[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [detections, setDetections] = useState<Detection[]>([]);
  const [busy, setBusy] = useState(false);
  const [statusError, setStatusError] = useState("");
  const [verifying, setVerifying] = useState("");

  // Filters & selections
  const [riskFilter, setRiskFilter] = useState("all");
  const [mfaGapOnly, setMfaGapOnly] = useState(false);
  const [selectedPath, setSelectedPath] = useState<AccessPath | null>(null);
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [selectedRule, setSelectedRule] = useState<Detection | null>(null);
  const [ruleFormat, setRuleFormat] = useState<"sigma" | "kql" | "spl">("sigma");

  // Assistant state
  const [question, setQuestion] = useState("");
  const [chat, setChat] = useState<{ role: "user" | "assistant"; text: string; meta?: string }[]>([]);
  const [asking, setAsking] = useState(false);
  const [workspaces, setWorkspaces] = useState<{ name: string; organization: string; live: boolean }[]>([]);
  const [workspace, setWorkspace] = useState<string>(() => new URLSearchParams(window.location.search).get("workspace") || "");

  function withWorkspace(url: string, name: string = workspace) {
    if (!name) return url;
    return `${url}${url.includes("?") ? "&" : "?"}workspace=${encodeURIComponent(name)}`;
  }

  async function refreshAll(name: string = workspace) {
    const [ov, pa, fi, inc, det] = await Promise.all([
      fetch(withWorkspace("/api/overview", name)).then((r) => r.json()),
      fetch(withWorkspace("/api/paths", name)).then((r) => r.json()),
      fetch(withWorkspace("/api/findings", name)).then((r) => r.json()),
      fetch(withWorkspace("/api/incidents", name)).then((r) => r.json()),
      fetch(withWorkspace("/api/detections", name)).then((r) => r.json()),
    ]);
    setSummary(ov.summary);
    setOidcConfigs(ov.oidc_configs || []);
    setPaths(pa.access_paths || []);
    setFindings(fi.findings || []);
    setIncidents(inc.incidents || []);
    setDetections(det.detections || []);
    setSelectedIncident((current: Incident | null) => {
      const list: Incident[] = inc.incidents || [];
      if (current) {
        const updated = list.find((i) => i.id === current.id);
        if (updated) return updated;
      }
      return list.length > 0 ? list[0] : null;
    });
    if (!selectedRule && (det.detections || []).length > 0) {
      setSelectedRule(det.detections[0]);
    }
  }

  useEffect(() => {
    fetch("/api/workspaces")
      .then((r) => r.json())
      .then((data) => {
        const list = data.workspaces || [];
        setWorkspaces(list);
        const fromUrl = new URLSearchParams(window.location.search).get("workspace") || "";
        const initial = fromUrl && list.some((w: { name: string }) => w.name === fromUrl) ? fromUrl : data.default || "";
        setWorkspace(initial);
        refreshAll(initial);
      })
      .catch(() => refreshAll(""));
  }, []);

  function switchWorkspace(name: string) {
    setWorkspace(name);
    setStatusError("");
    setSelectedPath(null);
    setSelectedIncident(null);
    setChat([]);
    const url = new URL(window.location.href);
    url.searchParams.set("workspace", name);
    window.history.replaceState(null, "", url.toString());
    refreshAll(name);
  }

  async function runAction(endpoint: string) {
    setBusy(true);
    try {
      await fetch(withWorkspace(endpoint), { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      await refreshAll();
    } finally {
      setBusy(false);
    }
  }

  async function updateStatus(id: string, status: string) {
    const key = `incident:${id}`;
    setStatusError("");
    setVerifying(key);
    try {
      const verify = status === "resolved";
      const endpoint = verify
        ? `/api/incidents/${encodeURIComponent(id)}/verify`
        : `/api/incidents/${encodeURIComponent(id)}/status`;
      const res = await fetch(withWorkspace(endpoint), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(verify ? {} : { status }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        throw new Error(data.error || "The incident could not be updated.");
      }
      await refreshAll();
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : "The incident could not be updated.");
    } finally {
      setVerifying("");
    }
  }

  async function verifyFinding(id: string) {
    setStatusError("");
    setVerifying(`finding:${id}`);
    try {
      const res = await fetch(withWorkspace(`/api/findings/${encodeURIComponent(id)}/verify`), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        throw new Error(data.error || "The finding could not be verified.");
      }
      await refreshAll();
    } catch (err) {
      setStatusError(err instanceof Error ? err.message : "The finding could not be verified.");
    } finally {
      setVerifying("");
    }
  }

  async function submitQuestion(qText?: string) {
    const prompt = (qText ?? question).trim();
    if (!prompt) return;
    setChat((prev) => [...prev, { role: "user", text: prompt }]);
    setQuestion("");
    setAsking(true);
    try {
      const res = await fetch(withWorkspace("/api/assistant"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question: prompt }),
      }).then((r) => r.json());
      setChat((prev) => [
        ...prev,
        { role: "assistant", text: res.answer || "No answer returned.", meta: `${res.provider} (${res.model})` },
      ]);
    } finally {
      setAsking(false);
    }
  }

  const filteredPaths = paths.filter((p) => {
    if (riskFilter !== "all" && p.risk_level !== riskFilter) return false;
    if (mfaGapOnly && !p.flags.includes("no_phishing_resistant_mfa")) return false;
    return true;
  });

  const c = summary?.counts;

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      {/* Top Navigation Header */}
      <header className="sticky top-0 z-20 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-6 py-3.5">
          <div className="flex items-center gap-3">
            <ClaimBridgeLogo size={38} />
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-semibold tracking-tight text-slate-900">ClaimBridge</h1>
                <span className="rounded-full border border-slate-200 bg-slate-50 px-2 py-0.5 text-xs font-medium text-slate-600">
                  {summary?.organization || "Loading..."}
                </span>
              </div>
              <p className="text-xs text-slate-500">Okta-to-Kubernetes Identity, Access-Path &amp; Cross-Log Correlator</p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            {workspaces.length > 1 && (
              <label className="flex items-center gap-2 text-xs font-medium text-slate-600">
                <span className="hidden sm:inline">Workspace</span>
                <select
                  aria-label="Workspace"
                  value={workspace}
                  onChange={(e) => switchWorkspace(e.target.value)}
                  className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700"
                >
                  {workspaces.map((w) => (
                    <option key={w.name} value={w.name}>
                      {w.organization}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {summary?.audit_chain?.valid && (
              <span className="hidden items-center gap-1.5 rounded-md border border-teal-200 bg-teal-50 px-2.5 py-1 text-xs font-medium text-teal-800 sm:inline-flex">
                <Lock className="h-3.5 w-3.5" />
                Audit Chain Verified ({summary.audit_chain.entries})
              </span>
            )}
            <button
              onClick={() => runAction("/api/audit/run")}
              disabled={busy}
              className="rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
            >
              {busy ? "Running..." : "Re-run Audit"}
            </button>
          </div>
        </div>

        {/* Clean Tab Bar */}
        <div className="mx-auto max-w-7xl px-6">
          <nav className="flex gap-1" aria-label="Dashboard sections">
            {(
              [
                { id: "overview", label: "Overview", icon: Activity },
                { id: "paths", label: `Access Paths (${paths.length})`, icon: GitBranch },
                { id: "incidents", label: `Correlated Incidents (${c?.unresolved_incidents ?? incidents.length})`, icon: ShieldAlert },
                { id: "detections", label: `Detections (${detections.length})`, icon: ShieldCheck },
                { id: "assistant", label: "Assistant", icon: MessageSquare },
              ] as const
            ).map(({ id, label, icon: Icon }) => (
              <button
                key={id}
                onClick={() => setTab(id)}
                className={`flex items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-medium transition-colors ${
                  tab === id
                    ? "border-blue-700 text-blue-800"
                    : "border-transparent text-slate-500 hover:text-slate-800"
                }`}
              >
                <Icon className="h-4 w-4" />
                {label}
              </button>
            ))}
          </nav>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-7xl px-6 py-7">
        {tab === "overview" && summary && c && (
          <div className="space-y-6">
            {/* Top KPI Cards */}
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-xl border border-slate-200 bg-white p-5">
                <p className="text-xs font-medium uppercase tracking-wide text-slate-500">Mapped Access Paths</p>
                <div className="mt-2 flex items-baseline justify-between">
                  <span className="text-3xl font-semibold text-slate-900">{c.access_paths}</span>
                  <span className="text-xs font-medium text-blue-700">{c.privileged_users} privileged users</span>
                </div>
                <p className="mt-1.5 text-xs text-slate-500">
                  Across {c.users} Okta identities &amp; {c.clusters} Kubernetes clusters
                </p>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-5">
                <p className="text-xs font-medium uppercase tracking-wide text-slate-500">Privileged MFA Gaps</p>
                <div className="mt-2 flex items-baseline justify-between">
                  <span className="text-3xl font-semibold text-rose-700">{c.privileged_users_without_fido2}</span>
                  <span className="rounded-full bg-rose-50 px-2 py-0.5 text-xs font-medium text-rose-700">
                    No FIDO2/WebAuthn
                  </span>
                </div>
                <p className="mt-1.5 text-xs text-slate-500">
                  Out of {c.privileged_users} users with cluster-admin, exec, or secrets
                </p>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-5">
                <p className="text-xs font-medium uppercase tracking-wide text-slate-500">Correlated Incidents</p>
                <div className="mt-2 flex items-baseline justify-between">
                  <span className="text-3xl font-semibold text-amber-700">{c.unresolved_incidents ?? c.incidents}</span>
                  <span className="text-xs font-medium text-slate-600">{summary.window_minutes} min window</span>
                </div>
                <p className="mt-1.5 text-xs text-slate-500">
                  {(c.resolved_incidents ?? 0) > 0
                    ? `${c.resolved_incidents} verified resolved of ${c.incidents} total`
                    : <>Joined from {c.okta_logs} Okta &amp; {c.k8s_logs} K8s audit events</>}
                </p>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-5">
                <p className="text-xs font-medium uppercase tracking-wide text-slate-500">Validated Sigma Rules</p>
                <div className="mt-2 flex items-baseline justify-between">
                  <span className="text-3xl font-semibold text-teal-700">
                    {c.detections_validated}/{c.detections_total}
                  </span>
                  <span className="rounded-full bg-teal-50 px-2 py-0.5 text-xs font-medium text-teal-700">
                    KQL &amp; SPL ready
                  </span>
                </div>
                <p className="mt-1.5 text-xs text-slate-500">Zero false positives on benign validation fixtures</p>
              </div>
            </div>

            {/* Charts Row 1 */}
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <div className="rounded-xl border border-slate-200 bg-white p-6">
                <h2 className="text-sm font-semibold text-slate-900">Okta MFA Posture Distribution</h2>
                <p className="mb-5 text-xs text-slate-500">
                  Authentication factor strength across all synced Okta users
                </p>
                <MfaDonutChart data={summary.mfa_posture} />
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-6">
                <h2 className="text-sm font-semibold text-slate-900">Privileged Kubernetes Capabilities</h2>
                <p className="mb-5 text-xs text-slate-500">
                  Number of Okta-to-Kubernetes paths reaching dangerous container permissions
                </p>
                <CapabilityBarChart capabilities={summary.capabilities} />
              </div>
            </div>

            {/* Charts Row 2: Severity + Cluster Risk */}
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <div className="rounded-xl border border-slate-200 bg-white p-6">
                <h2 className="text-sm font-semibold text-slate-900">Findings &amp; Incidents by Severity</h2>
                <p className="mb-4 text-xs text-slate-500">
                  Posture audit findings vs. active cross-layer log correlations
                </p>
                <SeverityBreakdownChart
                  findings={summary.unresolved_findings_by_severity ?? summary.findings_by_severity}
                  incidents={summary.unresolved_incidents_by_severity ?? summary.incidents_by_severity}
                />
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-6">
                <h2 className="text-sm font-semibold text-slate-900">Cluster Risk Breakdown</h2>
                <p className="mb-4 text-xs text-slate-500">
                  Exposure summary per Kubernetes cluster connected to Okta OIDC
                </p>
                <div className="space-y-3.5">
                  {Object.entries(summary.cluster_risk).map(([name, stats]) => (
                    <div key={name} className="rounded-lg border border-slate-200 bg-slate-50/70 p-4">
                      <div className="flex items-center justify-between">
                        <code className="text-sm font-semibold text-slate-900">{name}</code>
                        <span className="rounded-full bg-blue-50 px-2.5 py-0.5 text-xs font-medium text-blue-800">
                          {stats.privileged_paths} privileged / {stats.paths} total paths
                        </span>
                      </div>
                      <div className="mt-2.5 grid grid-cols-3 gap-3 text-xs">
                        <div>
                          <span className="text-slate-500">Posture Findings</span>
                          <p className="mt-0.5 font-mono text-sm font-semibold text-slate-900">{stats.unresolved_findings ?? stats.findings}</p>
                        </div>
                        <div>
                          <span className="text-slate-500">Correlated Alerts</span>
                          <p className="mt-0.5 font-mono text-sm font-semibold text-rose-700">{stats.unresolved_incidents ?? stats.incidents}</p>
                        </div>
                        <div>
                          <span className="text-slate-500">Status</span>
                          <p className="mt-0.5 font-medium text-amber-700">
                            {(stats.unresolved_incidents ?? stats.incidents) > 0 ? "Active Alerts" : "Posture Review"}
                          </p>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* OIDC Configuration Audit Table */}
            <div className="rounded-xl border border-slate-200 bg-white">
              <div className="border-b border-slate-200 px-6 py-4">
                <h2 className="text-sm font-semibold text-slate-900">Okta OIDC Authorization Servers &amp; Claim Filters</h2>
                <p className="text-xs text-slate-500">
                  Evaluates group-claim regex scope and ID token lifetimes across Kubernetes OIDC apps
                </p>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase text-slate-500">
                    <tr>
                      <th className="px-6 py-3 font-medium">OIDC Application</th>
                      <th className="px-6 py-3 font-medium">Target Clusters</th>
                      <th className="px-6 py-3 font-medium">Groups Claim Filter</th>
                      <th className="px-6 py-3 font-medium">ID Token Lifetime</th>
                      <th className="px-6 py-3 font-medium">Assessment</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {oidcConfigs.map((oc) => {
                      const broad = oc.groups_claim_filter_value === ".*" || oc.groups_claim_filter_value === ".+";
                      const longTok = oc.id_token_lifetime_minutes > 60;
                      return (
                        <tr key={oc.app_name} className="hover:bg-slate-50/70">
                          <td className="px-6 py-3.5 font-medium text-slate-900">{oc.app_name}</td>
                          <td className="px-6 py-3.5 font-mono text-xs text-slate-600">{oc.cluster_targets.join(", ")}</td>
                          <td className="px-6 py-3.5">
                            <code className={`rounded px-2 py-0.5 text-xs ${broad ? "bg-rose-50 text-rose-700" : "bg-teal-50 text-teal-700"}`}>
                              {oc.groups_claim_filter_type}: {oc.groups_claim_filter_value}
                            </code>
                          </td>
                          <td className="px-6 py-3.5 font-mono text-xs text-slate-700">{oc.id_token_lifetime_minutes} min</td>
                          <td className="px-6 py-3.5 text-xs">
                            {broad || longTok ? (
                              <span className="inline-flex items-center gap-1 rounded-full border border-rose-200 bg-rose-50 px-2.5 py-0.5 font-medium text-rose-700">
                                <AlertTriangle className="h-3 w-3" />
                                {broad ? "Broad .* claim leak" : "Long token TTL"}
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 rounded-full border border-teal-200 bg-teal-50 px-2.5 py-0.5 font-medium text-teal-700">
                                <CheckCircle2 className="h-3 w-3" /> Scoped (^k8s-)
                              </span>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {/* Access Paths & Posture Tab */}
        {tab === "paths" && (
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-white px-5 py-3.5">
              <div className="flex flex-wrap items-center gap-2">
                {(["all", "critical", "high", "medium", "low"] as const).map((r) => (
                  <button
                    key={r}
                    onClick={() => setRiskFilter(r)}
                    className={`rounded-lg px-3 py-1.5 text-xs font-medium capitalize ${
                      riskFilter === r
                        ? "bg-blue-700 text-white"
                        : "border border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
                    }`}
                  >
                    {r}
                  </button>
                ))}
              </div>
              <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-700">
                <input
                  type="checkbox"
                  checked={mfaGapOnly}
                  onChange={(e) => setMfaGapOnly(e.target.checked)}
                  className="rounded border-slate-300 text-blue-700"
                />
                Show only privileged paths missing FIDO2/WebAuthn MFA
              </label>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase text-slate-500">
                    <tr>
                      <th className="px-5 py-3 font-medium">Okta Identity</th>
                      <th className="px-5 py-3 font-medium">MFA Posture</th>
                      <th className="px-5 py-3 font-medium">Okta Group / Claim</th>
                      <th className="px-5 py-3 font-medium">Cluster &amp; Role</th>
                      <th className="px-5 py-3 font-medium">Capabilities</th>
                      <th className="px-5 py-3 font-medium">Risk</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {filteredPaths.map((p) => {
                      const mb = mfaBadge(p.mfa_posture);
                      return (
                        <tr
                          key={p.id}
                          onClick={() => setSelectedPath(p)}
                          className={`cursor-pointer transition-colors hover:bg-blue-50/40 ${
                            selectedPath?.id === p.id ? "bg-blue-50/60" : ""
                          }`}
                        >
                          <td className="px-5 py-3.5">
                            <div className="font-medium text-slate-900">{p.user_name}</div>
                            <div className="text-xs text-slate-500">
                              {p.user_email}
                              {p.user_status !== "ACTIVE" && (
                                <span className="ml-1.5 rounded bg-rose-100 px-1.5 py-0.5 text-[10px] font-semibold text-rose-700">
                                  {p.user_status}
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="px-5 py-3.5">
                            <span className={`inline-block rounded-full border px-2.5 py-0.5 text-xs font-medium ${mb.cls}`}>
                              {mb.text}
                            </span>
                          </td>
                          <td className="px-5 py-3.5">
                            <code className="text-xs text-slate-800">{p.okta_group}</code>
                            <div className="text-[11px] text-slate-400">{p.oidc_claim_value}</div>
                          </td>
                          <td className="px-5 py-3.5">
                            <div className="font-mono text-xs font-medium text-slate-900">{p.cluster}</div>
                            <div className="text-xs text-slate-500">
                              {p.role_name} ({p.namespace})
                            </div>
                            <div className="mt-1 text-[11px] leading-4 text-slate-500 break-words" title={p.binding_kind + "/" + p.binding_name}>
                              <div>{p.binding_kind}</div>
                              <div className="font-mono text-slate-700">{p.binding_name}</div>
                            </div>
                          </td>
                          <td className="px-5 py-3.5">
                            <div className="flex flex-wrap gap-1">
                              {p.capabilities.slice(0, 3).map((cap) => (
                                <code key={cap} className="rounded bg-slate-100 px-1.5 py-0.5 text-[11px] text-slate-700">
                                  {cap}
                                </code>
                              ))}
                            </div>
                          </td>
                          <td className="px-5 py-3.5">
                            <span className={`inline-block rounded-full border px-2.5 py-0.5 text-xs font-semibold uppercase ${sevBadge(p.risk_level)}`}>
                              {p.risk_level} ({p.risk_score})
                            </span>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>

            {selectedPath && (
              <div className="rounded-xl border border-blue-200 bg-white p-6">
                <div className="flex items-start justify-between">
                  <div>
                    <h3 className="text-sm font-semibold text-slate-900">
                      Remediation Guidance: {selectedPath.user_name} &rarr; {selectedPath.cluster} ({selectedPath.role_name})
                    </h3>
                    <p className="mt-1 text-xs text-slate-600">{selectedPath.okta_recommendation}</p>
                  </div>
                  <button
                    onClick={() => setSelectedPath(null)}
                    className="text-xs font-medium text-slate-500 hover:text-slate-800"
                  >
                    Close
                  </button>
                </div>
                {selectedPath.remediation_yaml && (
                  <pre className="mt-4 overflow-x-auto rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs text-slate-800">
                    {selectedPath.remediation_yaml}
                  </pre>
                )}
              </div>
            )}

            {/* Posture Findings Summary */}
            <div className="rounded-xl border border-slate-200 bg-white p-6">
              <h3 className="text-sm font-semibold text-slate-900">
                Posture Audit Findings ({findings.filter((f) => f.status !== "resolved").length} open)
              </h3>
              {findings.some((f) => f.status === "resolved") && (
                <p className="mt-1 text-xs text-slate-500">{findings.filter((f) => f.status === "resolved").length} resolved after live verification</p>
              )}
              {statusError && <p role="alert" className="mt-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">{statusError}</p>}
              <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
                {findings.map((f) => (
                  <div key={f.id} className={`rounded-lg border p-4 ${f.status === "resolved" ? "border-teal-200 bg-teal-50/30" : "border-slate-200"}`}>
                    <div className="flex items-center justify-between gap-2">
                      <span className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase ${f.status === "resolved" ? "border-teal-200 bg-teal-50 text-teal-800" : sevBadge(f.severity)}`}>
                        {f.status === "resolved" ? "resolved" : f.severity}
                      </span>
                      <span className="font-mono text-xs text-slate-400">{f.category}</span>
                    </div>
                    <h4 className="mt-2 text-sm font-semibold text-slate-900">{f.title}</h4>
                    <p className="mt-1 text-xs text-slate-600">{f.description}</p>
                    <p className="mt-2 text-xs font-medium text-teal-800">Fix: {f.remediation}</p>
                    <VerificationEvidence verification={f.verification} />
                    <div className="mt-3">
                      <button
                        onClick={() => verifyFinding(f.id)}
                        disabled={Boolean(verifying) || busy}
                        className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                      >
                        {verifying === `finding:${f.id}` ? "Verifying..." : f.status === "resolved" ? "Verify again" : "Verify fix"}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Correlated Incidents Tab */}
        {tab === "incidents" && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="space-y-3 lg:col-span-5">
              <p className="text-xs text-slate-500">
                {incidents.filter((i) => i.status !== "resolved").length} unresolved &bull; {incidents.filter((i) => i.status === "resolved").length} resolved
              </p>
              {statusError && (
                <p role="alert" className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
                  {statusError}
                </p>
              )}
              {incidents.map((inc) => (
                <button
                  key={inc.id}
                  onClick={() => setSelectedIncident(inc)}
                  className={`w-full rounded-xl border p-4 text-left transition-all ${
                    selectedIncident?.id === inc.id
                      ? "border-blue-600 bg-white shadow-sm"
                      : "border-slate-200 bg-white hover:border-slate-300"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold uppercase ${sevBadge(inc.severity)}`}>
                      {inc.severity}
                    </span>
                    <span className="font-mono text-xs text-slate-500">
                      {inc.id} &bull; {inc.status}
                    </span>
                  </div>
                  <h3 className="mt-2 text-sm font-semibold text-slate-900">{inc.title}</h3>
                  <p className="mt-1 text-xs text-slate-600">{inc.summary}</p>
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {inc.mitre_techniques.map((t) => (
                      <span key={t} className="rounded bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-700">
                        {t}
                      </span>
                    ))}
                  </div>
                </button>
              ))}
            </div>

            <div className="lg:col-span-7">
              {selectedIncident ? (
                <div className="rounded-xl border border-slate-200 bg-white p-6">
                  <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold uppercase ${sevBadge(selectedIncident.severity)}`}>
                          {selectedIncident.severity}
                        </span>
                        <span className="font-mono text-xs text-slate-500">
                          {selectedIncident.id} ({selectedIncident.rule_id})
                        </span>
                      </div>
                      <h2 className="mt-2 text-base font-semibold text-slate-900">{selectedIncident.title}</h2>
                      <p className="mt-1 text-xs text-slate-600">{selectedIncident.summary}</p>
                    </div>
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-medium capitalize text-slate-500">{selectedIncident.status}</span>
                      {selectedIncident.status !== "resolved" && (
                        <button
                          onClick={() => updateStatus(selectedIncident.id, "acknowledged")}
                          disabled={Boolean(verifying) || busy || selectedIncident.status === "acknowledged"}
                          className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                        >
                          Acknowledge
                        </button>
                      )}
                      <button
                        onClick={() => updateStatus(selectedIncident.id, "resolved")}
                        disabled={Boolean(verifying) || busy}
                        className="rounded-lg bg-teal-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-teal-800 disabled:opacity-50"
                      >
                        {verifying === `incident:${selectedIncident.id}` ? "Verifying..." : selectedIncident.status === "resolved" ? "Verify again" : "Verify fix"}
                      </button>
                    </div>
                  </div>

                  <VerificationEvidence verification={selectedIncident.verification} />
                  <h3 className="mt-5 text-xs font-semibold uppercase tracking-wide text-slate-500">
                    Correlated Okta &harr; Kubernetes Timeline
                  </h3>
                  <div className="mt-3 space-y-3">
                    {selectedIncident.timeline.map((ev, idx) => (
                      <div key={idx} className="flex gap-3 rounded-lg border border-slate-200 bg-slate-50/70 p-3.5">
                        <span
                          className={`mt-0.5 h-fit rounded px-2 py-0.5 text-[11px] font-semibold uppercase ${
                            ev.layer === "okta" ? "bg-blue-100 text-blue-800" : "bg-teal-100 text-teal-800"
                          }`}
                        >
                          {ev.layer}
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <code className="text-xs font-semibold text-slate-900">{ev.event_type}</code>
                            <span className="font-mono text-[11px] text-slate-500">{ev.timestamp}</span>
                          </div>
                          <p className="mt-1 text-xs text-slate-700">{ev.summary}</p>
                          <div className="mt-1.5 flex flex-wrap gap-3 text-[11px] text-slate-500">
                            <span>Actor: {ev.actor}</span>
                            {ev.ip && <span>IP: {ev.ip}</span>}
                            <span>Outcome: {ev.outcome}</span>
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>

                  <h3 className="mt-5 text-xs font-semibold uppercase tracking-wide text-slate-500">
                    Recommended Containment Actions
                  </h3>
                  <ul className="mt-2 list-disc space-y-1.5 pl-5 text-xs text-slate-700">
                    {selectedIncident.recommended_actions.map((act, idx) => (
                      <li key={idx}>{act}</li>
                    ))}
                  </ul>
                </div>
              ) : (
                <div className="rounded-xl border border-slate-200 bg-white p-8 text-center text-sm text-slate-500">
                  Select an incident to inspect its cross-layer timeline.
                </div>
              )}
            </div>
          </div>
        )}

        {/* Detections Tab */}
        {tab === "detections" && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="space-y-2.5 lg:col-span-5">
              {detections.map((d) => (
                <button
                  key={d.id}
                  onClick={() => setSelectedRule(d)}
                  className={`w-full rounded-xl border p-4 text-left transition-all ${
                    selectedRule?.id === d.id
                      ? "border-blue-600 bg-white shadow-sm"
                      : "border-slate-200 bg-white hover:border-slate-300"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-xs font-semibold text-blue-800">{d.id}</span>
                    <span className="rounded-full border border-teal-200 bg-teal-50 px-2 py-0.5 text-[11px] font-medium text-teal-800">
                      {d.validated ? "Validated" : "Unvalidated"} &bull; {d.converter_used}
                    </span>
                  </div>
                  <h3 className="mt-1.5 text-sm font-semibold text-slate-900">{d.title}</h3>
                  <p className="mt-1 text-xs text-slate-500">
                    Attack {d.attack_passed}/{d.attack_total} &bull; Benign {d.benign_passed}/{d.benign_total} &bull; Layer: {d.layer}
                  </p>
                </button>
              ))}
            </div>

            <div className="lg:col-span-7">
              {selectedRule && (
                <div className="rounded-xl border border-slate-200 bg-white p-6">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h2 className="text-base font-semibold text-slate-900">{selectedRule.title}</h2>
                      <p className="mt-1 text-xs text-slate-600">{selectedRule.description}</p>
                    </div>
                    <div className="flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-xs">
                      {(["sigma", "kql", "spl"] as const).map((fmt) => (
                        <button
                          key={fmt}
                          onClick={() => setRuleFormat(fmt)}
                          className={`rounded-md px-3 py-1 font-medium uppercase ${
                            ruleFormat === fmt ? "bg-white text-blue-800 shadow-xs" : "text-slate-600"
                          }`}
                        >
                          {fmt === "sigma" ? "Sigma YAML" : fmt === "kql" ? "Sentinel KQL" : "Splunk SPL"}
                        </button>
                      ))}
                    </div>
                  </div>
                  <pre className="mt-4 overflow-x-auto rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs text-slate-800">
                    {ruleFormat === "sigma"
                      ? selectedRule.sigma_yaml
                      : ruleFormat === "kql"
                        ? selectedRule.sentinel_kql
                        : selectedRule.splunk_spl}
                  </pre>
                </div>
              )}
            </div>
          </div>
        )}

        {/* Assistant Tab */}
        {tab === "assistant" && (
          <div className="mx-auto max-w-3xl rounded-xl border border-slate-200 bg-white p-6">
            <h2 className="text-base font-semibold text-slate-900">ClaimBridge Security Assistant</h2>
            <p className="mt-1 text-xs text-slate-500">
              Powered by Google Gemini (gemini-3.5-flash-lite) when GEMINI_API_KEY is set, with a deterministic offline fallback.
            </p>
            <div className="mt-4 flex flex-wrap gap-2">
              {[
                "Which privileged users lack phishing-resistant MFA?",
                "Summarize the correlated Okta and Kubernetes incidents",
                "Are any suspended users still mapped to prod clusters?",
                "What OIDC group-claim misconfigurations were found?",
              ].map((q) => (
                <button
                  key={q}
                  onClick={() => submitQuestion(q)}
                  className="rounded-full border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs text-slate-700 hover:border-blue-300 hover:bg-blue-50"
                >
                  {q}
                </button>
              ))}
            </div>

            <div className="mt-5 max-h-96 space-y-3 overflow-y-auto rounded-lg border border-slate-200 bg-slate-50/60 p-4">
              {chat.length === 0 ? (
                <p className="text-xs text-slate-500">Ask a question above or select one of the suggested prompts.</p>
              ) : (
                chat.map((m, i) => (
                  <div
                    key={i}
                    className={`rounded-lg p-3.5 text-xs whitespace-pre-wrap ${
                      m.role === "user"
                        ? "ml-10 bg-blue-700 text-white"
                        : "mr-10 border border-slate-200 bg-white text-slate-800"
                    }`}
                  >
                    {m.text}
                    {m.meta && <div className="mt-2 text-[10px] text-slate-400">Source: {m.meta}</div>}
                  </div>
                ))
              )}
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                submitQuestion();
              }}
              className="mt-4 flex gap-2"
            >
              <input
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="Ask about MFA posture gaps, access paths, OIDC claims, or correlated incidents..."
                className="flex-1 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none"
              />
              <button
                type="submit"
                disabled={asking}
                className="rounded-lg bg-blue-700 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 disabled:opacity-50"
              >
                {asking ? "Thinking..." : "Ask"}
              </button>
            </form>
          </div>
        )}
      </main>
    </div>
  );
}
