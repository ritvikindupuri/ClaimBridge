import { useMemo, useState } from "react";
import { Boxes, KeyRound, Link2, Shield, ShieldCheck, Terminal, UserPlus } from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { TimelineEvent } from "../types";

function formatShortTime(ts: string): string {
  if (!ts) return "";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts.slice(11, 19);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function shortEventLabel(ev: TimelineEvent): string {
  const parts = ev.event_type.split(".");
  if (parts.length >= 2) return parts.slice(-2).join(".");
  return ev.event_type;
}

function eventIcon(ev: TimelineEvent): LucideIcon {
  const type = (ev.event_type || "").toLowerCase();
  if (type.includes("membership")) return UserPlus;
  if (type.includes("mfa") || type.includes("factor")) return ShieldCheck;
  if (type.includes("secret")) return KeyRound;
  if (type.includes("pods/exec") || type.includes("exec")) return Terminal;
  if (type.includes("rolebinding")) return Link2;
  return ev.layer.toLowerCase() === "okta" ? Shield : Boxes;
}

export function IncidentTimeline({ events }: { events: TimelineEvent[] }) {
  const [selectedIdx, setSelectedIdx] = useState<number>(0);

  const sorted = useMemo(
    () => [...events].sort((a, b) => a.timestamp.localeCompare(b.timestamp)),
    [events]
  );

  const active = sorted[selectedIdx] || sorted[0] || null;

  // Layout along horizontal chronological slots so events never collide even when timestamps cluster
  const layout = useMemo(() => {
    const padX = 88;
    const stepX = Math.max(150, Math.min(220, 860 / Math.max(sorted.length, 1)));
    const width = Math.max(760, padX * 2 + Math.max(0, sorted.length - 1) * stepX);
    const oktaY = 96;
    const k8sY = 176;
    const nodes = sorted.map((ev, i) => ({
      ev,
      idx: i,
      x: padX + i * stepX,
      y: ev.layer.toLowerCase() === "okta" ? oktaY : k8sY,
      isOkta: ev.layer.toLowerCase() === "okta",
    }));

    // Correlate the latest Okta event preceding each Kubernetes event
    const pairs: { from: (typeof nodes)[number]; to: (typeof nodes)[number] }[] = [];
    let lastOkta: (typeof nodes)[number] | null = null;
    for (const n of nodes) {
      if (n.isOkta) {
        lastOkta = n;
      } else if (lastOkta) {
        pairs.push({ from: lastOkta, to: n });
      }
    }
    return { nodes, pairs, width, oktaY, k8sY };
  }, [sorted]);

  if (sorted.length === 0) {
    return <p className="py-8 text-center text-xs text-slate-400">No correlated events recorded.</p>;
  }

  const height = layout.k8sY + 88;

  return (
    <div className="space-y-4">
      <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
        <div className="relative min-w-full" style={{ width: layout.width, height }}>
          <svg className="absolute inset-0 block h-full w-full" aria-hidden="true">
            {/* Horizontal tracks */}
            

            {/* Cross-layer correlation arcs */}
            {layout.pairs.map((p, idx) => {
              const y1 = p.from.y + (p.from.idx === selectedIdx ? 23 : 18);
              const y2 = p.to.y - (p.to.idx === selectedIdx ? 23 : 18);
              const midY = (y1 + y2) / 2;
              const d = `M ${p.from.x} ${y1} C ${p.from.x} ${midY}, ${p.to.x} ${midY}, ${p.to.x} ${y2}`;
              return (
                <path
                  key={idx}
                  d={d}
                  fill="none"
                  stroke="#F59E0B"
                  strokeWidth={1.75}
                  strokeDasharray="4 4"
                  opacity={0.8}
                />
              );
            })}
          </svg>

          {/* Horizontal tracks */}
          <div aria-hidden="true" className="absolute left-[18px] right-[18px] h-[3px] -translate-y-1/2 rounded-full bg-blue-100" style={{ top: layout.oktaY }} />
          <div aria-hidden="true" className="absolute left-[18px] right-[18px] h-[3px] -translate-y-1/2 rounded-full bg-teal-100" style={{ top: layout.k8sY }} />

          {/* Lane labels */}
          {[
            { top: 14, Icon: Shield, label: "OKTA IDENTITY LAYER", color: "text-blue-700" },
            { top: layout.k8sY + 60, Icon: Boxes, label: "KUBERNETES AUDIT LAYER", color: "text-teal-700" },
          ].map(({ top, Icon, label, color }) => (
            <div
              key={label}
              className={`absolute left-[18px] flex items-center gap-1.5 whitespace-nowrap text-[11px] font-semibold leading-4 tracking-wide ${color}`}
              style={{ top }}
            >
              <Icon size={14} strokeWidth={2} aria-hidden="true" />
              <span>{label}</span>
            </div>
          ))}

          {/* Event nodes: labels sit outside the lanes so correlation arcs connect directly */}
          {layout.nodes.map((n) => {
            const isSelected = n.idx === selectedIdx;
            const baseColor = n.isOkta ? "#2563EB" : "#0D9488";
            const Icon = eventIcon(n.ev);
            const label = shortEventLabel(n.ev);
            const time = formatShortTime(n.ev.timestamp);
            const nameLabel = (
              <span
                className={`max-w-full truncate rounded bg-white px-1 text-[11px] leading-4 text-slate-900 ${
                  isSelected ? "font-bold" : "font-medium"
                }`}
              >
                {label.slice(0, 22)}
              </span>
            );
            const timeLabel = (
              <span className="rounded bg-white px-1 font-mono text-[10px] leading-4 text-slate-500">
                {time}
              </span>
            );
            return (
              <button
                key={n.idx}
                type="button"
                onClick={() => setSelectedIdx(n.idx)}
                aria-pressed={isSelected}
                aria-label={`${n.isOkta ? "Okta" : "Kubernetes"}: ${n.ev.event_type}, ${time}`}
                title={n.ev.event_type}
                className="group absolute flex w-[140px] cursor-pointer flex-col items-center rounded-lg focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-400"
                style={{ left: n.x, top: n.y - (n.isOkta ? 56 : 24), transform: "translateX(-50%)" }}
              >
                {n.isOkta && nameLabel}
                {n.isOkta && timeLabel}
                <span className="flex h-12 w-12 shrink-0 items-center justify-center">
                  <span
                    className="flex h-8 w-8 items-center justify-center rounded-full border-2 transition-colors"
                    style={{
                      borderColor: baseColor,
                      backgroundColor: isSelected ? baseColor : "#FFFFFF",
                      color: isSelected ? "#FFFFFF" : baseColor,
                      boxShadow: isSelected ? `0 0 0 5px ${baseColor}29` : undefined,
                    }}
                  >
                    <Icon size={16} strokeWidth={2} aria-hidden="true" />
                  </span>
                </span>
                {!n.isOkta && nameLabel}
                {!n.isOkta && timeLabel}
              </button>
            );
          })}
        </div>
      </div>

      {/* Selected Event Inspector — clean structured fields */}
      {active && (
        <div className="rounded-xl border border-slate-200 bg-slate-50/70 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2.5">
            <div className="flex items-center gap-2">
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${
                  active.layer.toLowerCase() === "okta"
                    ? "bg-blue-100 text-blue-800"
                    : "bg-teal-100 text-teal-800"
                }`}
              >
                {active.layer}
              </span>
              <span className="font-mono text-xs font-semibold text-slate-900">{active.event_type}</span>
            </div>
            <span className="font-mono text-xs text-slate-500">{active.timestamp}</span>
          </div>

          <p className="mt-2.5 text-sm text-slate-700">{active.summary}</p>

          <dl className="mt-3 grid grid-cols-2 gap-3 text-xs sm:grid-cols-4">
            <div className="rounded-lg border border-slate-200/80 bg-white px-3 py-2">
              <dt className="text-[10px] font-medium uppercase tracking-wide text-slate-400">Actor</dt>
              <dd className="mt-0.5 truncate font-mono text-slate-800" title={active.actor}>{active.actor || "—"}</dd>
            </div>
            <div className="rounded-lg border border-slate-200/80 bg-white px-3 py-2">
              <dt className="text-[10px] font-medium uppercase tracking-wide text-slate-400">Target</dt>
              <dd className="mt-0.5 truncate font-mono text-slate-800" title={active.target}>{active.target || "—"}</dd>
            </div>
            <div className="rounded-lg border border-slate-200/80 bg-white px-3 py-2">
              <dt className="text-[10px] font-medium uppercase tracking-wide text-slate-400">Outcome</dt>
              <dd className="mt-0.5 font-mono text-slate-800">{active.outcome || "—"}</dd>
            </div>
            <div className="rounded-lg border border-slate-200/80 bg-white px-3 py-2">
              <dt className="text-[10px] font-medium uppercase tracking-wide text-slate-400">Source IP</dt>
              <dd className="mt-0.5 font-mono text-slate-800">{active.ip || "—"}</dd>
            </div>
          </dl>
        </div>
      )}
    </div>
  );
}
