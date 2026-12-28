interface DonutSlice {
  label: string;
  value: number;
  color: string;
}

export function MfaDonutChart({ data }: { data: Record<string, number> }) {
  const slices: DonutSlice[] = [
    { label: "Phishing-Resistant (FIDO2)", value: data.phishing_resistant || 0, color: "#0D9488" },
    { label: "Push / TOTP", value: data.push_or_totp || 0, color: "#2563EB" },
    { label: "SMS / Email", value: data.weak_sms_or_email || 0, color: "#F59E0B" },
    { label: "No MFA Enrolled", value: data.none || 0, color: "#DC2626" },
  ];
  const total = slices.reduce((acc, s) => acc + s.value, 0) || 1;
  const radius = 56;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;

  return (
    <div className="flex items-center gap-6">
      <div className="relative h-36 w-36 shrink-0">
        <svg viewBox="0 0 140 140" className="h-36 w-36 -rotate-90">
          <circle cx="70" cy="70" r={radius} fill="none" stroke="#F1F5F9" strokeWidth="18" />
          {slices.map((s) => {
            const len = (s.value / total) * circumference;
            const dash = `${len} ${circumference - len}`;
            const curOffset = offset;
            offset += len;
            if (s.value === 0) return null;
            return (
              <circle
                key={s.label}
                cx="70"
                cy="70"
                r={radius}
                fill="none"
                stroke={s.color}
                strokeWidth="18"
                strokeDasharray={dash}
                strokeDashoffset={-curOffset}
              />
            );
          })}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-2xl font-semibold text-slate-900">{total}</span>
          <span className="text-xs text-slate-500">Users</span>
        </div>
      </div>
      <div className="flex-1 space-y-2.5">
        {slices.map((s) => (
          <div key={s.label} className="flex items-center justify-between text-sm">
            <div className="flex items-center gap-2 text-slate-700">
              <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: s.color }} />
              <span>{s.label}</span>
            </div>
            <span className="font-mono font-medium text-slate-900">
              {s.value} <span className="text-xs text-slate-400">({Math.round((s.value / total) * 100)}%)</span>
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function CapabilityBarChart({ capabilities }: { capabilities: Record<string, number> }) {
  const entries = Object.entries(capabilities).slice(0, 6);
  const max = Math.max(...entries.map(([, v]) => v), 1);

  if (entries.length === 0) {
    return <p className="text-sm text-slate-500">No privileged capabilities mapped yet.</p>;
  }

  return (
    <div className="space-y-3">
      {entries.map(([cap, count]) => {
        const pct = Math.max(8, Math.round((count / max) * 100));
        const barColor =
          cap === "cluster-admin" || cap === "wildcard-access"
            ? "bg-rose-600"
            : cap.includes("secret") || cap.includes("exec")
              ? "bg-blue-700"
              : "bg-teal-600";
        return (
          <div key={cap} className="space-y-1">
            <div className="flex items-center justify-between text-xs">
              <code className="font-medium text-slate-800">{cap}</code>
              <span className="font-mono text-slate-600">{count} paths</span>
            </div>
            <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-100">
              <div className={`h-full rounded-full ${barColor}`} style={{ width: `${pct}%` }} />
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
    { key: "low", label: "Low", color: "#0284C7" },
  ];
  const maxVal = Math.max(
    ...levels.map((l) => Math.max(findings[l.key] || 0, incidents[l.key] || 0)),
    1
  );

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-5 text-xs text-slate-500">
        <span className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-blue-700" /> Posture Findings
        </span>
        <span className="flex items-center gap-1.5">
          <span className="h-2.5 w-2.5 rounded-sm bg-amber-500" /> Correlated Incidents
        </span>
      </div>
      <div className="grid grid-cols-4 gap-4 pt-2">
        {levels.map((lvl) => {
          const fVal = findings[lvl.key] || 0;
          const iVal = incidents[lvl.key] || 0;
          const fH = Math.round((fVal / maxVal) * 92);
          const iH = Math.round((iVal / maxVal) * 92);
          return (
            <div key={lvl.key} className="flex flex-col items-center">
              <div className="flex h-28 items-end gap-2">
                <div className="flex flex-col items-center">
                  <span className="mb-1 font-mono text-xs text-slate-700">{fVal}</span>
                  <div
                    className="w-6 rounded-t bg-blue-700 transition-all"
                    style={{ height: `${Math.max(fVal > 0 ? 10 : 3, fH)}px` }}
                  />
                </div>
                <div className="flex flex-col items-center">
                  <span className="mb-1 font-mono text-xs text-slate-700">{iVal}</span>
                  <div
                    className="w-6 rounded-t bg-amber-500 transition-all"
                    style={{ height: `${Math.max(iVal > 0 ? 10 : 3, iH)}px` }}
                  />
                </div>
              </div>
              <span className="mt-2 text-xs font-medium" style={{ color: lvl.color }}>
                {lvl.label}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
