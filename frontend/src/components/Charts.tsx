export function MfaDonutChart({ data }: { data: Record<string, number> }) {
  const palette: Record<string, { label: string; color: string }> = {
    fido2: { label: "FIDO2 / WebAuthn", color: "#059669" },
    push_or_totp: { label: "Push / TOTP", color: "#2563EB" },
    sms_or_weak: { label: "SMS / Weak", color: "#D97706" },
    none: { label: "No MFA", color: "#DC2626" },
  };
  const entries = Object.entries(palette).map(([k, meta]) => ({
    key: k,
    label: meta.label,
    color: meta.color,
    value: data[k] || 0,
  }));
  const total = entries.reduce((sum, e) => sum + e.value, 0) || 1;
  const r = 46;
  const c = 2 * Math.PI * r;
  let offset = 0;

  return (
    <div className="flex items-center gap-6">
      <div className="relative h-32 w-32 shrink-0">
        <svg viewBox="0 0 120 120" className="h-32 w-32 -rotate-90">
          <circle cx="60" cy="60" r={r} fill="none" stroke="#F1F5F9" strokeWidth="14" />
          {entries.map((e) => {
            const len = (e.value / total) * c;
            const seg = (
              <circle
                key={e.key}
                cx="60"
                cy="60"
                r={r}
                fill="none"
                stroke={e.color}
                strokeWidth="14"
                strokeDasharray={`${len} ${c - len}`}
                strokeDashoffset={-offset}
              />
            );
            offset += len;
            return e.value > 0 ? seg : null;
          })}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-2xl font-semibold tabular-nums text-slate-900">{total}</span>
          <span className="text-[11px] text-slate-500">users</span>
        </div>
      </div>
      <div className="flex-1 space-y-2">
        {entries.map((e) => {
          const pct = Math.round((e.value / total) * 100);
          return (
            <div key={e.key} className="flex items-center justify-between text-xs">
              <div className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: e.color }} />
                <span className="text-slate-700">{e.label}</span>
              </div>
              <span className="font-mono text-slate-900 tabular-nums">
                {e.value} <span className="text-slate-400">({pct}%)</span>
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function CapabilityBarChart({ data }: { data: Record<string, number> }) {
  const entries = Object.entries(data)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6);
  const max = Math.max(...entries.map(([, v]) => v), 1);

  if (entries.length === 0) {
    return <p className="py-8 text-center text-xs text-slate-400">No privileged capabilities detected</p>;
  }

  return (
    <div className="space-y-2.5">
      {entries.map(([cap, count]) => {
        const isCrit = cap === "cluster-admin" || cap === "secrets:read" || cap === "rbac:escalate";
        const barColor = isCrit ? "bg-red-500" : "bg-blue-600";
        return (
          <div key={cap} className="space-y-1">
            <div className="flex items-center justify-between text-xs">
              <span className="font-mono text-slate-700">{cap}</span>
              <span className="font-mono font-medium tabular-nums text-slate-900">{count}</span>
            </div>
            <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
              <div
                className={`h-full rounded-full ${barColor}`}
                style={{ width: `${Math.max(8, Math.round((count / max) * 100))}%` }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function SeverityBreakdownChart({
  findings,
  incidents,
}: {
  findings: Record<string, number>;
  incidents: Record<string, number>;
}) {
  const levels: { key: string; label: string; color: string }[] = [
    { key: "critical", label: "Critical", color: "#DC2626" },
    { key: "high", label: "High", color: "#EA580C" },
    { key: "medium", label: "Medium", color: "#D97706" },
    { key: "low", label: "Low", color: "#2563EB" },
  ];
  const maxVal = Math.max(
    ...levels.map((l) => Math.max(findings[l.key] || 0, incidents[l.key] || 0)),
    1
  );

  return (
    <div className="space-y-3">
      <div className="flex items-center gap-4 text-[11px] text-slate-500">
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-sm bg-slate-800" /> Findings
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-sm bg-slate-300" /> Incidents
        </span>
      </div>
      <div className="space-y-2.5">
        {levels.map((l) => {
          const f = findings[l.key] || 0;
          const inc = incidents[l.key] || 0;
          return (
            <div key={l.key} className="grid grid-cols-[64px_1fr_54px] items-center gap-3 text-xs">
              <span className="font-medium text-slate-700">{l.label}</span>
              <div className="space-y-1">
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
                  <div
                    className="h-full rounded-full"
                    style={{
                      width: `${f > 0 ? Math.max(6, (f / maxVal) * 100) : 0}%`,
                      backgroundColor: l.color,
                    }}
                  />
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-100">
                  <div
                    className="h-full rounded-full opacity-45"
                    style={{
                      width: `${inc > 0 ? Math.max(6, (inc / maxVal) * 100) : 0}%`,
                      backgroundColor: l.color,
                    }}
                  />
                </div>
              </div>
              <span className="text-right font-mono text-[11px] tabular-nums text-slate-600">
                {f} / {inc}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
