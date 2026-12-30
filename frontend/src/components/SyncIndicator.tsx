import { useEffect, useRef, useState } from "react";
import { SyncStatus } from "../types";

function formatRelativeAge(iso: string, nowMs: number): string {
  if (!iso) return "";
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return "";
  const diffSec = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diffSec < 5) return "just now";
  if (diffSec < 60) return `${diffSec}s ago`;
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ago`;
}

function formatShortTime(iso: string): string {
  if (!iso) return "Never";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export function SyncIndicator({ sync }: { sync: SyncStatus | null }) {
  const [open, setOpen] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const containerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 5000);
    return () => window.clearInterval(id);
  }, []);

  useEffect(() => {
    if (!open) return;
    const onDocClick = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, [open]);

  if (!sync) return null;

  const overall = sync.overall;
  const age = formatRelativeAge(sync.last_synced_at, nowMs);

  let pillClass = "bg-slate-100 text-slate-600 border-slate-200";
  let dotClass = "bg-slate-400";
  let text = sync.label || "Offline sample data";

  if (overall === "live") {
    pillClass = "bg-emerald-50 text-emerald-700 border-emerald-200 hover:bg-emerald-100/70";
    dotClass = "bg-emerald-500";
    text = age ? `Live · updated ${age}` : "Live";
  } else if (overall === "delayed") {
    pillClass = "bg-amber-50 text-amber-800 border-amber-200 hover:bg-amber-100/70";
    dotClass = "bg-amber-500";
    text = age ? `Delayed · ${age}` : "Delayed";
  } else if (overall === "error") {
    pillClass = "bg-red-50 text-red-700 border-red-200 hover:bg-red-100/70";
    dotClass = "bg-red-500";
    text = "Not synced";
  } else if (overall === "syncing") {
    pillClass = "bg-blue-50 text-blue-700 border-blue-200";
    dotClass = "bg-blue-500 animate-pulse";
    text = "Syncing...";
  }

  const sourceList = Object.values(sync.sources || {});

  return (
    <div
      ref={containerRef}
      className="relative"
      onMouseEnter={() => sourceList.length > 0 && setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        type="button"
        onClick={() => sourceList.length > 0 && setOpen((v) => !v)}
        className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium transition-colors ${pillClass}`}
        aria-label="Sync status"
      >
        <span className="relative flex h-2 w-2">
          {overall === "live" && (
            <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-60" />
          )}
          <span className={`relative inline-flex h-2 w-2 rounded-full ${dotClass}`} />
        </span>
        <span>{text}</span>
      </button>

      {open && sourceList.length > 0 && (
        <div className="absolute right-0 top-full z-50 mt-2 w-80 rounded-xl border border-slate-200 bg-white p-3.5 shadow-lg">
          <div className="mb-2.5 flex items-center justify-between border-b border-slate-100 pb-2">
            <span className="text-xs font-semibold text-slate-900">Source Sync Status</span>
            <span className="text-[11px] text-slate-500">
              {sync.last_synced_at ? `Last sync ${formatShortTime(sync.last_synced_at)}` : "Waiting"}
            </span>
          </div>
          <div className="space-y-2.5">
            {sourceList.map((src) => {
              const sDot =
                src.status === "ok"
                  ? "bg-emerald-500"
                  : src.status === "delayed"
                    ? "bg-amber-500"
                    : src.status === "error"
                      ? "bg-red-500"
                      : "bg-slate-400";
              const sLabel =
                src.status === "ok"
                  ? "Synced"
                  : src.status === "delayed"
                    ? "Delayed"
                    : src.status === "error"
                      ? "Not synced"
                      : "Pending";
              const sText =
                src.status === "ok"
                  ? "text-emerald-700"
                  : src.status === "delayed"
                    ? "text-amber-700"
                    : src.status === "error"
                      ? "text-red-700"
                      : "text-slate-500";
              return (
                <div key={src.name} className="rounded-lg border border-slate-100 bg-slate-50/70 px-3 py-2">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      <span className={`h-2 w-2 rounded-full ${sDot}`} />
                      <span className="text-xs font-medium text-slate-900">{src.name}</span>
                    </div>
                    <span className={`text-[11px] font-medium ${sText}`}>{sLabel}</span>
                  </div>
                  <div className="mt-1 flex items-center justify-between text-[11px] text-slate-500">
                    <span>Last success: {formatShortTime(src.last_success_at)}</span>
                    <span>Every {src.interval_seconds}s</span>
                  </div>
                  {src.error && (
                    <p className="mt-1.5 rounded bg-white px-2 py-1 text-[11px] leading-snug text-red-700 border border-red-100">
                      {src.error}
                    </p>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
