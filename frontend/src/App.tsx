import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Check,
  CheckCircle2,
  Copy,
  Link2,
  Search,
  Send,
  ShieldCheck,
  SlidersHorizontal,
} from "lucide-react";
import { ClaimBridgeLogo } from "./components/Logo";
import { CapabilityBarChart, MfaDonutChart, SeverityBreakdownChart } from "./components/Charts";
import { SyncIndicator } from "./components/SyncIndicator";
import { AttackPathGraph } from "./components/AttackPathGraph";
import { IncidentTimeline } from "./components/IncidentTimeline";
import { DetailDrawer } from "./components/DetailDrawer";
import {
  AccessPath,
  AuditEntry,
  DetectionRule,
  Incident,
  OidcConfig,
  PostureFinding,
  Summary,
  SyncStatus,
  WorkspaceOption,
} from "./types";

type TabKey = "overview" | "paths" | "incidents" | "detections" | "assistant";

const SEV_BADGE: Record<string, string> = {
  critical: "bg-red-50 text-red-700 border-red-200",
  high: "bg-orange-50 text-orange-700 border-orange-200",
  medium: "bg-amber-50 text-amber-800 border-amber-200",
  low: "bg-blue-50 text-blue-700 border-blue-200",
};

const SEV_DOT: Record<string, string> = {
  critical: "bg-red-600",
  high: "bg-orange-500",
  medium: "bg-amber-500",
  low: "bg-blue-500",
};

function SeverityPill({ level }: { level: string }) {
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium capitalize ${
        SEV_BADGE[level] || "bg-slate-100 text-slate-600 border-slate-200"
      }`}
    >
      {level}
    </span>
  );
}

function StatusPill({ status }: { status?: string }) {
  const s = status || "open";
  const cls =
    s === "resolved"
      ? "bg-emerald-50 text-emerald-700 border-emerald-200"
      : s === "acknowledged"
        ? "bg-blue-50 text-blue-700 border-blue-200"
        : "bg-slate-100 text-slate-700 border-slate-200";
  return (
    <span className={`inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium capitalize ${cls}`}>
      {s === "resolved" ? "Verified fixed" : s}
    </span>
  );
}

export function App() {
  const [tab, setTab] = useState<TabKey>("overview");
  const [workspaces, setWorkspaces] = useState<WorkspaceOption[]>([]);
  const [activeWorkspace, setActiveWorkspace] = useState<string>(() => {
    const params = new URLSearchParams(window.location.search);
    return params.get("workspace") || "";
  });

  const [summary, setSummary] = useState<Summary | null>(null);
  const [oidcConfigs, setOidcConfigs] = useState<OidcConfig[]>([]);
  const [syncStatus, setSyncStatus] = useState<SyncStatus | null>(null);
  const [paths, setPaths] = useState<AccessPath[]>([]);
  const [findings, setFindings] = useState<PostureFinding[]>([]);
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [detections, setDetections] = useState<DetectionRule[]>([]);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);

  // Highlights for newly changed items from live sync
  const [highlightedIds, setHighlightedIds] = useState<Set<string>>(new Set());
  const lastVersionRef = useRef<number>(-1);

  // Access Paths filters & selection
  const [clusterFilter, setClusterFilter] = useState<string>("all");
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [userSearch, setUserSearch] = useState<string>("");
  const [drawerPaths, setDrawerPaths] = useState<{ title: string; items: AccessPath[] } | null>(null);
  const [drawerFinding, setDrawerFinding] = useState<PostureFinding | null>(null);
  const [auditDrawerOpen, setAuditDrawerOpen] = useState<boolean>(false);

  // Incidents selection
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>("");

  // Detections selection & format
  const [selectedRuleId, setSelectedRuleId] = useState<string>("");
  const [ruleFormat, setRuleFormat] = useState<"sigma" | "kql" | "spl">("kql");
  const [copiedKey, setCopiedKey] = useState<string>("");

  // Verify fix loading & feedback
  const [verifyingId, setVerifyingId] = useState<string>("");

  // Assistant state
  const [question, setQuestion] = useState<string>("");
  const [asking, setAsking] = useState<boolean>(false);
  const [messages, setMessages] = useState<{ role: "user" | "assistant"; text: string; meta?: string }[]>([]);

  const wsQuery = useCallback(
    (wsName?: string) => {
      const name = wsName !== undefined ? wsName : activeWorkspace;
      return name ? `?workspace=${encodeURIComponent(name)}` : "";
    },
    [activeWorkspace]
  );

  const loadWorkspaceData = useCallback(
    async (wsName?: string) => {
      const q = wsQuery(wsName);
      const [ovRes, pRes, fRes, iRes, dRes, aRes] = await Promise.all([
        fetch(`/api/overview${q}`).then((r) => r.json()),
        fetch(`/api/paths${q}`).then((r) => r.json()),
        fetch(`/api/findings${q}`).then((r) => r.json()),
        fetch(`/api/incidents${q}`).then((r) => r.json()),
        fetch(`/api/detections${q}`).then((r) => r.json()),
        fetch(`/api/audit${q}`).then((r) => r.json()),
      ]);
      setSummary(ovRes.summary || null);
      setOidcConfigs(ovRes.oidc_configs || []);
      if (ovRes.sync) {
        setSyncStatus(ovRes.sync);
        lastVersionRef.current = ovRes.sync.version ?? 0;
      }
      setPaths(pRes.access_paths || []);
      setFindings(fRes.findings || []);
      const incs: Incident[] = iRes.incidents || [];
      setIncidents(incs);
      setSelectedIncidentId((prev) => (prev && incs.some((i) => i.id === prev) ? prev : incs[0]?.id || ""));
      const rules: DetectionRule[] = dRes.detections || [];
      setDetections(rules);
      setSelectedRuleId((prev) => (prev && rules.some((r) => r.id === prev) ? prev : rules[0]?.id || ""));
      setAuditEntries(aRes.entries || []);
    },
    [wsQuery]
  );

  // Initial load: workspaces list + active workspace data
  useEffect(() => {
    fetch("/api/workspaces")
      .then((r) => r.json())
      .then((data) => {
        const list: WorkspaceOption[] = data.workspaces || [];
        setWorkspaces(list);
        const chosen = activeWorkspace || data.default || list[0]?.name || "";
        if (chosen && chosen !== activeWorkspace) {
          setActiveWorkspace(chosen);
        }
        loadWorkspaceData(chosen);
      })
      .catch(() => {
        loadWorkspaceData();
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Near-real-time auto-refresh: poll lightweight /api/sync/status every 5s
  useEffect(() => {
    const id = window.setInterval(async () => {
      try {
        const st: SyncStatus = await fetch(`/api/sync/status${wsQuery()}`).then((r) => r.json());
        setSyncStatus(st);
        if (lastVersionRef.current >= 0 && st.version > lastVersionRef.current) {
          lastVersionRef.current = st.version;
          await loadWorkspaceData();
          const changed = new Set((st.recent_changes || []).map((c) => c.id));
          if (changed.size > 0) {
            setHighlightedIds(changed);
            window.setTimeout(() => setHighlightedIds(new Set()), 6000);
          }
        }
      } catch {
        // Ignore transient fetch errors
      }
    }, 5000);
    return () => window.clearInterval(id);
  }, [wsQuery, loadWorkspaceData]);

  const switchWorkspace = (name: string) => {
    setActiveWorkspace(name);
    lastVersionRef.current = -1;
    setClusterFilter("all");
    setSeverityFilter("all");
    setUserSearch("");
    setDrawerPaths(null);
    setDrawerFinding(null);
    const url = new URL(window.location.href);
    if (name) url.searchParams.set("workspace", name);
    else url.searchParams.delete("workspace");
    window.history.replaceState({}, "", url.toString());
    loadWorkspaceData(name);
  };

  const handleVerifyFix = async (kind: "finding" | "incident", id: string) => {
    setVerifyingId(id);
    try {
      const endpoint = kind === "finding" ? `/api/findings/${encodeURIComponent(id)}/verify` : `/api/incidents/${encodeURIComponent(id)}/verify`;
      await fetch(`${endpoint}${wsQuery()}`, { method: "POST" });
      await loadWorkspaceData();
      // Refresh open finding drawer if inspecting this item
      if (kind === "finding" && drawerFinding?.id === id) {
        const updatedList: PostureFinding[] = (await fetch(`/api/findings${wsQuery()}`).then((r) => r.json())).findings || [];
        const match = updatedList.find((f) => f.id === id);
        if (match) setDrawerFinding(match);
      }
    } finally {
      setVerifyingId("");
    }
  };

  const handleCopy = (key: string, text: string) => {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(""), 1600);
  };

  const handleAsk = async (promptText?: string) => {
    const q = (promptText ?? question).trim();
    if (!q || asking) return;
    setQuestion("");
    setMessages((m) => [...m, { role: "user", text: q }]);
    setAsking(true);
    try {
      const res = await fetch(`/api/assistant${wsQuery()}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question: q, use_llm: true }),
      }).then((r) => r.json());
      setMessages((m) => [
        ...m,
        {
          role: "assistant",
          text: res.answer || res.error || "No response.",
          meta: res.provider ? `${res.provider} · ${res.model}` : undefined,
        },
      ]);
    } finally {
      setAsking(false);
    }
  };

  const clusters = useMemo(() => Array.from(new Set(paths.map((p) => p.cluster))).sort(), [paths]);

  const filteredPaths = useMemo(() => {
    return paths.filter((p) => {
      if (clusterFilter !== "all" && p.cluster !== clusterFilter) return false;
      if (severityFilter !== "all" && p.risk_level !== severityFilter) return false;
      if (userSearch.trim()) {
        const needle = userSearch.trim().toLowerCase();
        const hay = `${p.user_email} ${p.user_name} ${p.okta_group} ${p.role_name} ${p.binding_name}`.toLowerCase();
        if (!hay.includes(needle)) return false;
      }
      return true;
    });
  }, [paths, clusterFilter, severityFilter, userSearch]);

  const selectedIncident = useMemo(
    () => incidents.find((i) => i.id === selectedIncidentId) || incidents[0] || null,
    [incidents, selectedIncidentId]
  );

  const selectedRule = useMemo(
    () => detections.find((d) => d.id === selectedRuleId) || detections[0] || null,
    [detections, selectedRuleId]
  );

  const openFindingsCount = summary?.counts.unresolved_findings ?? findings.filter((f) => f.status !== "resolved").length;
  const openIncidentsCount = summary?.counts.unresolved_incidents ?? incidents.filter((i) => i.status !== "resolved").length;

  const tabs: { key: TabKey; label: string; count?: number }[] = [
    { key: "overview", label: "Overview" },
    { key: "paths", label: "Access Paths", count: paths.length },
    { key: "incidents", label: "Incidents", count: openIncidentsCount },
    { key: "detections", label: "Detections", count: detections.length },
    { key: "assistant", label: "Assistant" },
  ];

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      {/* Minimal Header */}
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-[1400px] items-center justify-between gap-4 px-6">
          {/* Brand: larger transparent logo + clean name only */}
          <div className="flex items-center gap-3">
            <ClaimBridgeLogo size={48} />
            <span className="text-lg font-semibold tracking-tight text-slate-900">ClaimBridge</span>
          </div>

          {/* Primary Navigation */}
          <nav className="flex items-center gap-1 rounded-lg bg-slate-100/80 p-1" aria-label="Main navigation">
            {tabs.map((t) => {
              const active = tab === t.key;
              return (
                <button
                  key={t.key}
                  type="button"
                  onClick={() => setTab(t.key)}
                  className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                    active
                      ? "bg-white text-slate-900 shadow-xs"
                      : "text-slate-600 hover:text-slate-900"
                  }`}
                >
                  <span>{t.label}</span>
                  {t.count !== undefined && (
                    <span
                      className={`rounded-full px-1.5 py-0.2 text-[10px] font-mono ${
                        active ? "bg-slate-100 text-slate-700" : "text-slate-400"
                      }`}
                    >
                      {t.count}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>

          {/* Right Utilities: Workspace Switcher, Sync Status, Audit Chain */}
          <div className="flex items-center gap-2.5">
            {workspaces.length > 1 && (
              <select
                value={activeWorkspace}
                onChange={(e) => switchWorkspace(e.target.value)}
                aria-label="Workspace"
                className="h-8 rounded-lg border border-slate-200 bg-white px-2.5 text-xs font-medium text-slate-700 focus:border-blue-500 focus:outline-none"
              >
                {workspaces.map((w) => (
                  <option key={w.name} value={w.name}>
                    {w.organization}
                  </option>
                ))}
              </select>
            )}

            <SyncIndicator sync={syncStatus} />

            <button
              type="button"
              onClick={() => setAuditDrawerOpen(true)}
              className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 text-xs font-medium text-slate-600 hover:bg-slate-50 hover:text-slate-900"
              title="View tamper-evident audit chain"
            >
              <Link2 className="h-3.5 w-3.5 text-emerald-600" />
              <span className="font-mono">{summary?.audit_chain.entries ?? 0}</span>
            </button>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-[1400px] px-6 py-6">
        {/* ================= OVERVIEW TAB ================= */}
        {tab === "overview" && summary && (
          <div className="space-y-6">
            {/* 4 Key Metrics */}
            <section className="grid grid-cols-2 gap-4 lg:grid-cols-4">
              <div className="rounded-xl border border-slate-200 bg-white px-5 py-4">
                <div className="text-xs font-medium text-slate-500">Privileged MFA Gaps</div>
                <div className="mt-2 flex items-baseline gap-2">
                  <span className="text-3xl font-semibold tabular-nums text-red-600">
                    {summary.counts.privileged_users_without_fido2}
                  </span>
                  <span className="text-xs text-slate-400">of {summary.counts.privileged_users} privileged</span>
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white px-5 py-4">
                <div className="text-xs font-medium text-slate-500">Resolved Access Paths</div>
                <div className="mt-2 flex items-baseline gap-2">
                  <span className="text-3xl font-semibold tabular-nums text-slate-900">
                    {summary.counts.access_paths}
                  </span>
                  <span className="text-xs text-slate-400">
                    {summary.counts.users} users · {summary.counts.clusters} cluster{summary.counts.clusters === 1 ? "" : "s"}
                  </span>
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white px-5 py-4">
                <div className="text-xs font-medium text-slate-500">Open Posture Findings</div>
                <div className="mt-2 flex items-baseline gap-2">
                  <span className="text-3xl font-semibold tabular-nums text-amber-600">{openFindingsCount}</span>
                  <span className="text-xs text-slate-400">{summary.counts.resolved_findings || 0} verified fixed</span>
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white px-5 py-4">
                <div className="text-xs font-medium text-slate-500">Open Incidents</div>
                <div className="mt-2 flex items-baseline gap-2">
                  <span className="text-3xl font-semibold tabular-nums text-slate-900">{openIncidentsCount}</span>
                  <span className="text-xs text-slate-400">
                    {summary.counts.detections_validated}/{summary.counts.detections_total} rules active
                  </span>
                </div>
              </div>
            </section>

            {/* 3 Visual Charts */}
            <section className="grid grid-cols-1 gap-4 lg:grid-cols-3">
              <div className="rounded-xl border border-slate-200 bg-white p-5">
                <h2 className="mb-4 text-sm font-semibold text-slate-900">Okta MFA Posture</h2>
                <MfaDonutChart data={summary.mfa_posture} />
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-5">
                <h2 className="mb-4 text-sm font-semibold text-slate-900">Exposed Kubernetes Capabilities</h2>
                <CapabilityBarChart data={summary.capabilities} />
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-5">
                <h2 className="mb-4 text-sm font-semibold text-slate-900">Open Risk by Severity</h2>
                <SeverityBreakdownChart
                  findings={summary.unresolved_findings_by_severity || summary.findings_by_severity}
                  incidents={summary.unresolved_incidents_by_severity || summary.incidents_by_severity}
                />
              </div>
            </section>

            {/* Compact Bottom Row: Cluster Exposure + OIDC Claim Posture */}
            <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div className="rounded-xl border border-slate-200 bg-white p-5">
                <div className="mb-3 flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-slate-900">Cluster Exposure</h2>
                  <span className="text-[11px] text-slate-400">Click a cluster to inspect graph</span>
                </div>
                <div className="divide-y divide-slate-100">
                  {Object.entries(summary.cluster_risk).map(([name, info]) => (
                    <button
                      key={name}
                      type="button"
                      onClick={() => {
                        setClusterFilter(name);
                        setTab("paths");
                      }}
                      className="flex w-full items-center justify-between py-2.5 text-left transition-colors hover:bg-slate-50 rounded-lg px-2 -mx-2"
                    >
                      <span className="font-mono text-xs font-semibold text-slate-900">{name}</span>
                      <div className="flex items-center gap-4 text-xs text-slate-600 tabular-nums">
                        <span>{info.paths} paths</span>
                        <span className="font-medium text-red-600">{info.privileged_paths} privileged</span>
                        <span>{info.unresolved_findings ?? info.findings} findings</span>
                      </div>
                    </button>
                  ))}
                </div>
              </div>

              <div className="rounded-xl border border-slate-200 bg-white p-5">
                <h2 className="mb-3 text-sm font-semibold text-slate-900">OIDC Groups Claim Audit</h2>
                <div className="divide-y divide-slate-100">
                  {oidcConfigs.map((cfg) => {
                    const isBroad = cfg.groups_claim_filter_value === ".*" || cfg.groups_claim_filter_value === "*";
                    return (
                      <div key={cfg.app_name} className="flex items-center justify-between gap-3 py-2.5 text-xs">
                        <div className="min-w-0">
                          <div className="truncate font-medium text-slate-900">{cfg.app_name}</div>
                          <div className="truncate font-mono text-[11px] text-slate-400">
                            {cfg.groups_claim_name} · {cfg.id_token_lifetime_minutes}m token
                          </div>
                        </div>
                        <span
                          className={`shrink-0 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-medium ${
                            isBroad
                              ? "border-red-200 bg-red-50 text-red-700"
                              : "border-emerald-200 bg-emerald-50 text-emerald-700"
                          }`}
                        >
                          {cfg.groups_claim_filter_type}: {cfg.groups_claim_filter_value}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            </section>
          </div>
        )}

        {/* ================= ACCESS PATHS TAB (D3 GRAPH CENTERPIECE) ================= */}
        {tab === "paths" && (
          <div className="space-y-6">
            {/* Filter Toolbar */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-400" />
                  <input
                    type="text"
                    value={userSearch}
                    onChange={(e) => setUserSearch(e.target.value)}
                    placeholder="Filter user, group, role..."
                    className="h-8 w-56 rounded-lg border border-slate-200 bg-white pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none"
                  />
                </div>

                {clusters.length > 1 && (
                  <div className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 h-8">
                    <SlidersHorizontal className="h-3.5 w-3.5 text-slate-400" />
                    <select
                      value={clusterFilter}
                      onChange={(e) => setClusterFilter(e.target.value)}
                      className="bg-transparent text-xs font-medium text-slate-700 focus:outline-none"
                    >
                      <option value="all">All clusters</option>
                      {clusters.map((c) => (
                        <option key={c} value={c}>
                          {c}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                <div className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-white p-0.5">
                  {["all", "critical", "high", "medium", "low"].map((sev) => (
                    <button
                      key={sev}
                      type="button"
                      onClick={() => setSeverityFilter(sev)}
                      className={`rounded-md px-2.5 py-1 text-xs font-medium capitalize transition-colors ${
                        severityFilter === sev
                          ? "bg-slate-900 text-white"
                          : "text-slate-600 hover:text-slate-900"
                      }`}
                    >
                      {sev}
                    </button>
                  ))}
                </div>
              </div>

              <span className="font-mono text-xs text-slate-500">
                {filteredPaths.length} of {paths.length} paths
              </span>
            </div>

            {/* Interactive D3.js Attack-Path Graph */}
            <AttackPathGraph
              paths={filteredPaths}
              selectedPathId={drawerPaths?.items[0]?.id || null}
              onSelectPaths={(label, matched) => setDrawerPaths({ title: label, items: matched })}
            />

            {/* Compact Posture Findings List */}
            <section className="rounded-xl border border-slate-200 bg-white">
              <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
                <h2 className="text-sm font-semibold text-slate-900">Posture Findings</h2>
                <span className="text-xs text-slate-500">
                  {openFindingsCount} open · {findings.length - openFindingsCount} verified fixed
                </span>
              </div>
              <div className="divide-y divide-slate-100">
                {findings.map((f) => {
                  const isChanged = highlightedIds.has(f.id);
                  return (
                    <div
                      key={f.id}
                      onClick={() => setDrawerFinding(f)}
                      className={`flex cursor-pointer items-center justify-between gap-4 px-5 py-3 transition-colors hover:bg-slate-50 ${
                        isChanged ? "bg-emerald-50/70" : ""
                      }`}
                    >
                      <div className="flex min-w-0 items-center gap-3">
                        <span className={`h-2 w-2 shrink-0 rounded-full ${SEV_DOT[f.severity] || "bg-slate-400"}`} />
                        <div className="min-w-0">
                          <div className="truncate text-sm font-medium text-slate-900">{f.title}</div>
                          <div className="truncate font-mono text-[11px] text-slate-500">
                            {f.cluster || "org-wide"} · {f.subject}
                          </div>
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-2.5" onClick={(e) => e.stopPropagation()}>
                        <SeverityPill level={f.severity} />
                        <StatusPill status={f.status} />
                        {f.status !== "resolved" && (
                          <button
                            type="button"
                            disabled={verifyingId === f.id}
                            onClick={() => handleVerifyFix("finding", f.id)}
                            className="rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                          >
                            {verifyingId === f.id ? "Checking..." : "Verify fix"}
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          </div>
        )}

        {/* ================= INCIDENTS TAB (TWO-LANE VISUAL TIMELINE) ================= */}
        {tab === "incidents" && (
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-[320px_1fr]">
            {/* Compact Left Incident Rail */}
            <div className="overflow-hidden rounded-xl border border-slate-200 bg-white">
              <div className="border-b border-slate-200 px-4 py-3 text-xs font-semibold text-slate-700">
                Correlated Incidents ({incidents.length})
              </div>
              <div className="max-h-[700px] divide-y divide-slate-100 overflow-y-auto">
                {incidents.map((inc) => {
                  const active = selectedIncident?.id === inc.id;
                  const isChanged = highlightedIds.has(inc.id);
                  return (
                    <button
                      key={inc.id}
                      type="button"
                      onClick={() => setSelectedIncidentId(inc.id)}
                      className={`w-full px-4 py-3 text-left transition-colors ${
                        active ? "bg-blue-50/70" : isChanged ? "bg-emerald-50/60" : "hover:bg-slate-50"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-medium text-slate-500">
                          <span className={`h-2 w-2 rounded-full ${SEV_DOT[inc.severity] || "bg-slate-400"}`} />
                          {inc.rule_id}
                        </span>
                        <StatusPill status={inc.status} />
                      </div>
                      <div className="mt-1 line-clamp-1 text-xs font-semibold text-slate-900">{inc.title}</div>
                      <div className="mt-1 flex items-center justify-between font-mono text-[11px] text-slate-500">
                        <span className="truncate">{inc.target_email || inc.actor_email}</span>
                        <span className="shrink-0">{inc.timeline.length} events</span>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Right Two-Lane Visual Timeline Canvas */}
            {selectedIncident ? (
              <div className="space-y-4">
                <div className="rounded-xl border border-slate-200 bg-white p-5">
                  <div className="flex flex-wrap items-start justify-between gap-4">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityPill level={selectedIncident.severity} />
                        <StatusPill status={selectedIncident.status} />
                        <span className="font-mono text-xs text-slate-400">{selectedIncident.id}</span>
                        {selectedIncident.mitre_techniques.map((m) => (
                          <span key={m} className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                            {m}
                          </span>
                        ))}
                      </div>
                      <h2 className="mt-2 text-base font-semibold text-slate-900">{selectedIncident.title}</h2>
                      <p className="mt-1 text-sm text-slate-600">{selectedIncident.summary}</p>
                    </div>

                    {selectedIncident.status !== "resolved" && (
                      <button
                        type="button"
                        disabled={verifyingId === selectedIncident.id}
                        onClick={() => handleVerifyFix("incident", selectedIncident.id)}
                        className="shrink-0 rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                      >
                        {verifyingId === selectedIncident.id ? "Checking..." : "Verify fix"}
                      </button>
                    )}
                  </div>

                  {selectedIncident.verification?.message && (
                    <div
                      className={`mt-3 rounded-lg border px-3.5 py-2 text-xs ${
                        selectedIncident.verification.result === "fixed"
                          ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                          : "border-amber-200 bg-amber-50 text-amber-900"
                      }`}
                    >
                      {selectedIncident.verification.message}
                    </div>
                  )}

                  <div className="mt-5">
                    <IncidentTimeline events={selectedIncident.timeline} />
                  </div>

                  {selectedIncident.recommended_actions.length > 0 && (
                    <div className="mt-5 border-t border-slate-100 pt-4">
                      <div className="mb-2 text-xs font-semibold text-slate-700">Recommended Actions</div>
                      <ul className="space-y-1.5 text-xs text-slate-600">
                        {selectedIncident.recommended_actions.map((act, i) => (
                          <li key={i} className="flex items-start gap-2">
                            <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-slate-400" />
                            <span>{act}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <div className="flex h-64 items-center justify-center rounded-xl border border-slate-200 bg-white text-sm text-slate-400">
                Select an incident to inspect its cross-layer timeline.
              </div>
            )}
          </div>
        )}

        {/* ================= DETECTIONS TAB (RULE RAIL + CODE PANEL) ================= */}
        {tab === "detections" && (
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-[320px_1fr]">
            <div className="overflow-hidden rounded-xl border border-slate-200 bg-white">
              <div className="border-b border-slate-200 px-4 py-3 text-xs font-semibold text-slate-700">
                Detection Rules ({detections.length})
              </div>
              <div className="divide-y divide-slate-100">
                {detections.map((rule) => {
                  const active = selectedRule?.id === rule.id;
                  return (
                    <button
                      key={rule.id}
                      type="button"
                      onClick={() => setSelectedRuleId(rule.id)}
                      className={`w-full px-4 py-3 text-left transition-colors ${
                        active ? "bg-blue-50/70" : "hover:bg-slate-50"
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-1.5 font-mono text-[11px] font-medium text-slate-500">
                          <span className={`h-2 w-2 rounded-full ${SEV_DOT[rule.severity] || "bg-slate-400"}`} />
                          {rule.id}
                        </span>
                        {rule.validated && (
                          <span className="inline-flex items-center gap-1 text-[10px] font-medium text-emerald-700">
                            <CheckCircle2 className="h-3 w-3" /> pySigma
                          </span>
                        )}
                      </div>
                      <div className="mt-1 text-xs font-semibold text-slate-900">{rule.title}</div>
                      <div className="mt-1 font-mono text-[10px] uppercase tracking-wide text-slate-400">
                        {rule.layer.replace("_", " ")}
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {selectedRule && (
              <div className="flex flex-col overflow-hidden rounded-xl border border-slate-200 bg-white">
                <div className="border-b border-slate-200 p-5">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-slate-500">{selectedRule.id}</span>
                        <SeverityPill level={selectedRule.severity} />
                        {selectedRule.mitre_techniques.map((m) => (
                          <span key={m} className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[10px] text-slate-600">
                            {m}
                          </span>
                        ))}
                      </div>
                      <h2 className="mt-1.5 text-base font-semibold text-slate-900">{selectedRule.title}</h2>
                      <p className="mt-1 text-xs text-slate-600">{selectedRule.description}</p>
                    </div>
                  </div>

                  {/* Format Tabs */}
                  <div className="mt-4 flex items-center justify-between">
                    <div className="inline-flex rounded-lg bg-slate-100 p-0.5">
                      {[
                        { k: "sigma" as const, label: "Sigma YAML" },
                        { k: "kql" as const, label: "Sentinel KQL" },
                        { k: "spl" as const, label: "Splunk SPL" },
                      ].map((f) => (
                        <button
                          key={f.k}
                          type="button"
                          onClick={() => setRuleFormat(f.k)}
                          className={`rounded-md px-3 py-1 text-xs font-medium transition-colors ${
                            ruleFormat === f.k ? "bg-white text-slate-900 shadow-xs" : "text-slate-600 hover:text-slate-900"
                          }`}
                        >
                          {f.label}
                        </button>
                      ))}
                    </div>

                    <button
                      type="button"
                      onClick={() => {
                        const code =
                          ruleFormat === "sigma"
                            ? selectedRule.sigma_yaml
                            : ruleFormat === "kql"
                              ? selectedRule.sentinel_kql
                              : selectedRule.splunk_spl;
                        handleCopy(selectedRule.id + ruleFormat, code);
                      }}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50"
                    >
                      {copiedKey === selectedRule.id + ruleFormat ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-emerald-600" /> Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" /> Copy
                        </>
                      )}
                    </button>
                  </div>
                </div>

                <pre className="flex-1 overflow-x-auto bg-slate-950 p-5 font-mono text-xs leading-relaxed text-slate-100">
                  {ruleFormat === "sigma"
                    ? selectedRule.sigma_yaml
                    : ruleFormat === "kql"
                      ? selectedRule.sentinel_kql
                      : selectedRule.splunk_spl}
                </pre>
              </div>
            )}
          </div>
        )}

        {/* ================= ASSISTANT TAB ================= */}
        {tab === "assistant" && (
          <div className="mx-auto flex max-w-3xl flex-col rounded-xl border border-slate-200 bg-white">
            <div className="flex-1 space-y-4 p-6 min-h-[420px]">
              {messages.length === 0 ? (
                <div className="py-12 text-center">
                  <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-full bg-slate-100 text-slate-700">
                    <ShieldCheck className="h-5 w-5" />
                  </div>
                  <h2 className="text-sm font-semibold text-slate-900">Ask ClaimBridge</h2>
                  <div className="mt-5 flex flex-wrap justify-center gap-2">
                    {[
                      "Who has cluster-admin without FIDO2 MFA?",
                      "Which suspended users still have Kubernetes access?",
                      "Summarize the highest-risk correlated incident",
                      "How should we tighten the OIDC groups claim?",
                    ].map((prompt) => (
                      <button
                        key={prompt}
                        type="button"
                        onClick={() => handleAsk(prompt)}
                        className="rounded-full border border-slate-200 bg-slate-50 px-3.5 py-1.5 text-xs text-slate-700 hover:bg-slate-100"
                      >
                        {prompt}
                      </button>
                    ))}
                  </div>
                </div>
              ) : (
                messages.map((m, i) => (
                  <div key={i} className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}>
                    <div
                      className={`max-w-[85%] rounded-xl px-4 py-3 text-sm leading-relaxed ${
                        m.role === "user"
                          ? "bg-slate-900 text-white"
                          : "border border-slate-200 bg-slate-50 text-slate-800 whitespace-pre-wrap"
                      }`}
                    >
                      {m.text}
                      {m.meta && <div className="mt-2 font-mono text-[10px] text-slate-400">{m.meta}</div>}
                    </div>
                  </div>
                ))
              )}
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleAsk();
              }}
              className="flex items-center gap-2 border-t border-slate-200 p-4"
            >
              <input
                type="text"
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                placeholder="Ask about access paths, MFA gaps, or correlated incidents..."
                className="flex-1 rounded-lg border border-slate-200 px-3.5 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={asking || !question.trim()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                <Send className="h-3.5 w-3.5" />
                {asking ? "Thinking..." : "Send"}
              </button>
            </form>
          </div>
        )}
      </main>

      {/* ================= SLIDE-OVER DRAWER: ACCESS PATH DETAILS ================= */}
      <DetailDrawer
        open={Boolean(drawerPaths)}
        title={drawerPaths?.title || ""}
        subtitle={
          drawerPaths ? `${drawerPaths.items.length} connected access path${drawerPaths.items.length === 1 ? "" : "s"}` : ""
        }
        onClose={() => setDrawerPaths(null)}
      >
        <div className="space-y-5">
          {drawerPaths?.items.map((p) => (
            <div key={p.id} className="rounded-xl border border-slate-200 p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="truncate text-sm font-semibold text-slate-900">{p.user_name || p.user_email}</div>
                  <div className="truncate font-mono text-xs text-slate-500">{p.user_email}</div>
                </div>
                <SeverityPill level={p.risk_level} />
              </div>

              <dl className="grid grid-cols-2 gap-2.5 text-xs">
                <div className="rounded-lg bg-slate-50 px-3 py-2">
                  <dt className="text-[10px] uppercase tracking-wide text-slate-400">Status / MFA</dt>
                  <dd className="mt-0.5 font-mono text-slate-800">
                    {p.user_status} · {p.mfa_posture}
                  </dd>
                </div>
                <div className="rounded-lg bg-slate-50 px-3 py-2">
                  <dt className="text-[10px] uppercase tracking-wide text-slate-400">Cluster</dt>
                  <dd className="mt-0.5 font-mono text-slate-800">
                    {p.cluster} {p.namespace ? `(${p.namespace})` : "(cluster)"}
                  </dd>
                </div>
                <div className="rounded-lg bg-slate-50 px-3 py-2">
                  <dt className="text-[10px] uppercase tracking-wide text-slate-400">Okta Group / Claim</dt>
                  <dd className="mt-0.5 truncate font-mono text-slate-800">{p.oidc_claim_value || p.okta_group || "Direct"}</dd>
                </div>
                <div className="rounded-lg bg-slate-50 px-3 py-2">
                  <dt className="text-[10px] uppercase tracking-wide text-slate-400">Binding → Role</dt>
                  <dd className="mt-0.5 truncate font-mono text-slate-800">
                    {p.binding_name} → {p.role_name}
                  </dd>
                </div>
              </dl>

              {p.capabilities.length > 0 && (
                <div className="flex flex-wrap gap-1.5">
                  {p.capabilities.map((cap) => (
                    <span
                      key={cap}
                      className="rounded border border-slate-200 bg-white px-2 py-0.5 font-mono text-[11px] text-slate-700"
                    >
                      {cap}
                    </span>
                  ))}
                </div>
              )}

              {p.okta_recommendation && (
                <div className="rounded-lg border border-blue-100 bg-blue-50/60 px-3 py-2 text-xs text-blue-900">
                  <span className="font-semibold">Okta fix: </span>
                  {p.okta_recommendation}
                </div>
              )}

              {p.remediation_yaml && (
                <div>
                  <div className="mb-1 flex items-center justify-between">
                    <span className="text-[11px] font-semibold text-slate-600">Kubernetes Remediation YAML</span>
                    <button
                      type="button"
                      onClick={() => handleCopy(p.id, p.remediation_yaml)}
                      className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 hover:text-slate-900"
                    >
                      {copiedKey === p.id ? <Check className="h-3 w-3 text-emerald-600" /> : <Copy className="h-3 w-3" />}
                      {copiedKey === p.id ? "Copied" : "Copy"}
                    </button>
                  </div>
                  <pre className="overflow-x-auto rounded-lg bg-slate-950 p-3 font-mono text-[11px] text-slate-100">
                    {p.remediation_yaml}
                  </pre>
                </div>
              )}
            </div>
          ))}
        </div>
      </DetailDrawer>

      {/* ================= SLIDE-OVER DRAWER: FINDING DETAILS ================= */}
      <DetailDrawer
        open={Boolean(drawerFinding)}
        title={drawerFinding?.title || ""}
        subtitle={drawerFinding ? `${drawerFinding.id} · ${drawerFinding.cluster || "org-wide"}` : ""}
        badge={drawerFinding ? <SeverityPill level={drawerFinding.severity} /> : undefined}
        onClose={() => setDrawerFinding(null)}
      >
        {drawerFinding && (
          <div className="space-y-4">
            <p className="text-sm leading-relaxed text-slate-700">{drawerFinding.description}</p>

            <dl className="grid grid-cols-2 gap-3 text-xs">
              <div className="rounded-lg bg-slate-50 px-3 py-2">
                <dt className="text-[10px] uppercase tracking-wide text-slate-400">Subject</dt>
                <dd className="mt-0.5 font-mono text-slate-800">{drawerFinding.subject}</dd>
              </div>
              <div className="rounded-lg bg-slate-50 px-3 py-2">
                <dt className="text-[10px] uppercase tracking-wide text-slate-400">Status</dt>
                <dd className="mt-0.5">
                  <StatusPill status={drawerFinding.status} />
                </dd>
              </div>
            </dl>

            <div className="rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-xs text-slate-700">
              <div className="mb-1 font-semibold text-slate-900">Remediation</div>
              {drawerFinding.remediation}
            </div>

            {drawerFinding.verification?.message && (
              <div
                className={`rounded-lg border p-3.5 text-xs ${
                  drawerFinding.verification.result === "fixed"
                    ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                    : "border-amber-200 bg-amber-50 text-amber-900"
                }`}
              >
                <div className="font-semibold">Latest Verification</div>
                <p className="mt-1">{drawerFinding.verification.message}</p>
              </div>
            )}

            {drawerFinding.status !== "resolved" && (
              <button
                type="button"
                disabled={verifyingId === drawerFinding.id}
                onClick={() => handleVerifyFix("finding", drawerFinding.id)}
                className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                {verifyingId === drawerFinding.id ? "Checking live sources..." : "Verify fix"}
              </button>
            )}
          </div>
        )}
      </DetailDrawer>

      {/* ================= SLIDE-OVER DRAWER: AUDIT TRAIL ================= */}
      <DetailDrawer
        open={auditDrawerOpen}
        title="Audit Chain"
        subtitle={
          summary?.audit_chain.valid
            ? `Verified SHA-256 chain · ${summary.audit_chain.entries} entries`
            : "Chain status unavailable"
        }
        onClose={() => setAuditDrawerOpen(false)}
      >
        <div className="space-y-2.5">
          {[...auditEntries].reverse().map((entry, idx) => (
            <div key={idx} className="rounded-lg border border-slate-200 bg-slate-50/70 p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-semibold text-slate-900">{entry.action}</span>
                <span className="font-mono text-[10px] text-slate-400">{entry.timestamp.slice(0, 19)}Z</span>
              </div>
              <div className="mt-1 font-mono text-[10px] text-slate-500">
                hash: {entry.hash.slice(0, 16)}…
              </div>
            </div>
          ))}
        </div>
      </DetailDrawer>
    </div>
  );
}

export default App;
