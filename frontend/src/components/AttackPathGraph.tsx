import { useEffect, useMemo, useRef, useState } from "react";
import * as d3 from "d3";
import { Maximize2, ZoomIn, ZoomOut } from "lucide-react";
import { AccessPath } from "../types";

export interface GraphNode {
  id: string;
  col: number;
  label: string;
  sublabel: string;
  severity: string;
  statusTag?: string;
  mfa?: string;
  pathIds: string[];
  x: number;
  y: number;
}

interface GraphLink {
  id: string;
  source: GraphNode;
  target: GraphNode;
  severity: string;
  pathIds: string[];
}

const COLUMNS = [
  "Okta User",
  "Okta Group",
  "OIDC Claim",
  "K8s Binding",
  "K8s Role",
  "Capabilities",
];

const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
const SEV_COLOR: Record<string, string> = {
  critical: "#DC2626",
  high: "#EA580C",
  medium: "#D97706",
  low: "#2563EB",
};

function maxSev(a: string, b: string): string {
  return (SEV_RANK[a] || 0) >= (SEV_RANK[b] || 0) ? a : b;
}

function truncate(text: string, max: number): string {
  return text.length > max ? text.slice(0, max - 1) + "…" : text;
}

function shortEmail(email: string): string {
  const [local] = email.split("@");
  return local || email;
}

export function AttackPathGraph({
  paths,
  selectedPathId,
  onSelectPaths,
}: {
  paths: AccessPath[];
  selectedPathId: string | null;
  onSelectPaths: (nodeLabel: string, matchedPaths: AccessPath[]) => void;
}) {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);
  const [tooltip, setTooltip] = useState<{
    x: number;
    y: number;
    node: GraphNode;
  } | null>(null);

  const { nodes, links, width, height } = useMemo(() => {
    const nodeMap = new Map<string, GraphNode>();
    const linkMap = new Map<string, { sourceId: string; targetId: string; severity: string; pathIds: Set<string> }>();

    const upsertNode = (
      id: string,
      col: number,
      label: string,
      sublabel: string,
      severity: string,
      pathId: string,
      extra?: { statusTag?: string; mfa?: string }
    ) => {
      const existing = nodeMap.get(id);
      if (existing) {
        existing.severity = maxSev(existing.severity, severity);
        if (!existing.pathIds.includes(pathId)) existing.pathIds.push(pathId);
        return existing;
      }
      const created: GraphNode = {
        id,
        col,
        label,
        sublabel,
        severity,
        statusTag: extra?.statusTag,
        mfa: extra?.mfa,
        pathIds: [pathId],
        x: 0,
        y: 0,
      };
      nodeMap.set(id, created);
      return created;
    };

    const upsertLink = (srcId: string, dstId: string, severity: string, pathId: string) => {
      const key = `${srcId}=>${dstId}`;
      const existing = linkMap.get(key);
      if (existing) {
        existing.severity = maxSev(existing.severity, severity);
        existing.pathIds.add(pathId);
      } else {
        linkMap.set(key, { sourceId: srcId, targetId: dstId, severity, pathIds: new Set([pathId]) });
      }
    };

    for (const p of paths) {
      const userId = `u:${p.user_email}`;
      const groupName = p.okta_group || "Direct User Binding";
      const groupId = `g:${groupName}`;
      const claimVal = p.oidc_claim_value || `oidc:${p.user_email}`;
      const claimId = `c:${claimVal}`;
      const bindingId = `b:${p.cluster}:${p.namespace || "cluster"}:${p.binding_name}`;
      const roleId = `r:${p.cluster}:${p.role_name}`;

      const statusTag = p.user_status !== "ACTIVE" ? p.user_status : undefined;
      upsertNode(userId, 0, p.user_name || shortEmail(p.user_email), shortEmail(p.user_email), p.risk_level, p.id, {
        statusTag,
        mfa: p.mfa_posture,
      });
      upsertNode(groupId, 1, groupName, p.okta_group ? "Okta Group" : "Direct RBAC", p.risk_level, p.id);
      upsertNode(claimId, 2, claimVal, "OIDC Token Claim", p.risk_level, p.id);
      upsertNode(
        bindingId,
        3,
        p.binding_name,
        p.namespace ? `${p.cluster} · ns/${p.namespace}` : `${p.cluster} · cluster-wide`,
        p.risk_level,
        p.id
      );
      upsertNode(roleId, 4, p.role_name, p.binding_kind, p.risk_level, p.id);

      upsertLink(userId, groupId, p.risk_level, p.id);
      upsertLink(groupId, claimId, p.risk_level, p.id);
      upsertLink(claimId, bindingId, p.risk_level, p.id);
      upsertLink(bindingId, roleId, p.risk_level, p.id);

      const caps = p.capabilities.length > 0 ? p.capabilities.slice(0, 3) : ["read-only"];
      for (const cap of caps) {
        const capId = `cap:${cap}`;
        const isDanger = cap === "cluster-admin" || cap === "secrets:read" || cap === "pods/exec" || cap === "rbac:escalate";
        upsertNode(capId, 5, cap, isDanger ? "High-impact capability" : "Kubernetes permission", p.risk_level, p.id);
        upsertLink(roleId, capId, p.risk_level, p.id);
      }
    }

    const colSpacing = 228;
    const leftPad = 24;
    const topPad = 56;
    const nodeH = 48;
    const rowGap = 16;

    const byCol: GraphNode[][] = [[], [], [], [], [], []];
    for (const n of nodeMap.values()) {
      byCol[n.col].push(n);
    }
    for (const colNodes of byCol) {
      colNodes.sort((a, b) => (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0) || a.label.localeCompare(b.label));
    }

    const maxRows = Math.max(...byCol.map((c) => c.length), 1);
    const computedHeight = Math.max(430, topPad + maxRows * (nodeH + rowGap) + 32);
    const computedWidth = leftPad * 2 + (COLUMNS.length - 1) * colSpacing + 186;

    byCol.forEach((colNodes, colIdx) => {
      const colHeight = colNodes.length * nodeH + Math.max(0, colNodes.length - 1) * rowGap;
      const startY = topPad + Math.max(0, (computedHeight - topPad - 24 - colHeight) / 2);
      colNodes.forEach((n, rowIdx) => {
        n.x = leftPad + colIdx * colSpacing;
        n.y = startY + rowIdx * (nodeH + rowGap);
      });
    });

    const resolvedLinks: GraphLink[] = [];
    for (const [id, l] of linkMap.entries()) {
      const s = nodeMap.get(l.sourceId);
      const t = nodeMap.get(l.targetId);
      if (s && t) {
        resolvedLinks.push({ id, source: s, target: t, severity: l.severity, pathIds: Array.from(l.pathIds) });
      }
    }

    return {
      nodes: Array.from(nodeMap.values()),
      links: resolvedLinks,
      width: computedWidth,
      height: computedHeight,
    };
  }, [paths]);

  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const svg = d3.select(svgEl);
    svg.selectAll("*").remove();

    const nodeW = 178;
    const nodeH = 48;

    const rootG = svg.append("g").attr("class", "cb-graph-root");

    // Column headers
    const colSpacing = 228;
    const leftPad = 24;
    const headersG = rootG.append("g").attr("class", "cb-headers");
    COLUMNS.forEach((title, idx) => {
      headersG
        .append("text")
        .attr("x", leftPad + idx * colSpacing)
        .attr("y", 26)
        .attr("fill", "#64748B")
        .attr("font-size", 11)
        .attr("font-weight", 600)
        .attr("letter-spacing", "0.04em")
        .text(title.toUpperCase());
      headersG
        .append("line")
        .attr("x1", leftPad + idx * colSpacing)
        .attr("x2", leftPad + idx * colSpacing + nodeW)
        .attr("y1", 34)
        .attr("y2", 34)
        .attr("stroke", "#E2E8F0")
        .attr("stroke-width", 1);
    });

    const linkGen = d3
      .linkHorizontal<GraphLink, { x: number; y: number }>()
      .source((d) => ({ x: d.source.x + nodeW, y: d.source.y + nodeH / 2 }))
      .target((d) => ({ x: d.target.x, y: d.target.y + nodeH / 2 }))
      .x((p) => p.x)
      .y((p) => p.y);

    const linksG = rootG.append("g").attr("fill", "none");
    const linkSel = linksG
      .selectAll<SVGPathElement, GraphLink>("path")
      .data(links, (d) => d.id)
      .join("path")
      .attr("d", (d) => linkGen(d) || "")
      .attr("stroke", (d) => SEV_COLOR[d.severity] || "#94A3B8")
      .attr("stroke-width", (d) => (d.severity === "critical" ? 2.4 : d.severity === "high" ? 2 : 1.5))
      .attr("stroke-opacity", 0.35)
      .style("transition", "stroke-opacity 150ms ease, stroke-width 150ms ease");

    const nodesG = rootG.append("g");
    const nodeSel = nodesG
      .selectAll<SVGGElement, GraphNode>("g")
      .data(nodes, (d) => d.id)
      .join("g")
      .attr("transform", (d) => `translate(${d.x},${d.y})`)
      .style("cursor", "pointer")
      .style("transition", "opacity 150ms ease");

    // Node card background
    nodeSel
      .append("rect")
      .attr("width", nodeW)
      .attr("height", nodeH)
      .attr("rx", 9)
      .attr("fill", "#FFFFFF")
      .attr("stroke", (d) => (d.statusTag ? "#FCA5A5" : "#E2E8F0"))
      .attr("stroke-width", 1.25);

    // Left severity bar
    nodeSel
      .append("rect")
      .attr("x", 0)
      .attr("y", 0)
      .attr("width", 4.5)
      .attr("height", nodeH)
      .attr("rx", 2)
      .attr("fill", (d) => SEV_COLOR[d.severity] || "#64748B");

    // Primary label
    nodeSel
      .append("text")
      .attr("x", 13)
      .attr("y", 20)
      .attr("fill", "#0F172A")
      .attr("font-size", 12)
      .attr("font-weight", 600)
      .text((d) => truncate(d.label, 21));

    // Sublabel
    nodeSel
      .append("text")
      .attr("x", 13)
      .attr("y", 36)
      .attr("fill", "#64748B")
      .attr("font-size", 10.5)
      .attr("font-family", "JetBrains Mono, ui-monospace, monospace")
      .text((d) => truncate(d.sublabel, 23));

    // Status pill for inactive users
    nodeSel
      .filter((d) => Boolean(d.statusTag))
      .append("rect")
      .attr("x", nodeW - 64)
      .attr("y", 4)
      .attr("width", 58)
      .attr("height", 14)
      .attr("rx", 4)
      .attr("fill", "#FEF2F2")
      .attr("stroke", "#FECACA")
      .attr("stroke-width", 0.75);

    nodeSel
      .filter((d) => Boolean(d.statusTag))
      .append("text")
      .attr("x", nodeW - 35)
      .attr("y", 14)
      .attr("text-anchor", "middle")
      .attr("fill", "#B91C1C")
      .attr("font-size", 8)
      .attr("font-weight", 700)
      .text((d) => (d.statusTag === "DEPROVISIONED" ? "DEPROV" : d.statusTag || ""));

    const applyHighlight = (activePathIds: Set<string> | null) => {
      if (!activePathIds || activePathIds.size === 0) {
        nodeSel.attr("opacity", 1);
        linkSel.attr("stroke-opacity", 0.35).attr("stroke-width", (d) => (d.severity === "critical" ? 2.4 : d.severity === "high" ? 2 : 1.5));
        return;
      }
      nodeSel.attr("opacity", (d) => (d.pathIds.some((id) => activePathIds.has(id)) ? 1 : 0.16));
      linkSel
        .attr("stroke-opacity", (d) => (d.pathIds.some((id) => activePathIds.has(id)) ? 0.92 : 0.06))
        .attr("stroke-width", (d) => (d.pathIds.some((id) => activePathIds.has(id)) ? 3 : 1.2));
    };

    if (selectedPathId) {
      applyHighlight(new Set([selectedPathId]));
    }

    nodeSel
      .on("mouseenter", (event: MouseEvent, d: GraphNode) => {
        applyHighlight(new Set(d.pathIds));
        const rect = svgEl.getBoundingClientRect();
        setTooltip({
          x: Math.min(rect.width - 230, Math.max(12, event.clientX - rect.left + 14)),
          y: Math.max(12, event.clientY - rect.top - 10),
          node: d,
        });
      })
      .on("mousemove", (event: MouseEvent, d: GraphNode) => {
        const rect = svgEl.getBoundingClientRect();
        setTooltip({
          x: Math.min(rect.width - 230, Math.max(12, event.clientX - rect.left + 14)),
          y: Math.max(12, event.clientY - rect.top - 10),
          node: d,
        });
      })
      .on("mouseleave", () => {
        setTooltip(null);
        applyHighlight(selectedPathId ? new Set([selectedPathId]) : null);
      })
      .on("click", (_event: MouseEvent, d: GraphNode) => {
        const matched = paths.filter((p) => d.pathIds.includes(p.id));
        onSelectPaths(d.label, matched);
      });

    const zoom = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.45, 2.2])
      .on("zoom", (event) => {
        rootG.attr("transform", event.transform.toString());
      });

    zoomBehaviorRef.current = zoom;
    svg.call(zoom);

    // Fit nicely inside container width on initial render
    const boxW = svgEl.clientWidth || 1200;
    const fitScale = Math.min(1, Math.max(0.65, (boxW - 16) / width));
    svg.call(zoom.transform, d3.zoomIdentity.translate(8, 6).scale(fitScale));
  }, [nodes, links, width, height, paths, selectedPathId, onSelectPaths]);

  const handleZoom = (factor: number) => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current).transition().duration(180).call(zoomBehaviorRef.current.scaleBy, factor);
  };

  const handleReset = () => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    const boxW = svgRef.current.clientWidth || 1200;
    const fitScale = Math.min(1, Math.max(0.65, (boxW - 16) / width));
    d3.select(svgRef.current)
      .transition()
      .duration(220)
      .call(zoomBehaviorRef.current.transform, d3.zoomIdentity.translate(8, 6).scale(fitScale));
  };

  if (paths.length === 0) {
    return (
      <div className="flex h-72 items-center justify-center rounded-xl border border-slate-200 bg-white text-sm text-slate-500">
        No access paths match the current filters.
      </div>
    );
  }

  return (
    <div className="relative overflow-hidden rounded-xl border border-slate-200 bg-white">
      {/* Subtle dot grid backdrop */}
      <div
        className="relative w-full"
        style={{
          height: Math.min(540, Math.max(420, height * 0.92)),
          backgroundImage: "radial-gradient(#E2E8F0 1px, transparent 1px)",
          backgroundSize: "20px 20px",
        }}
      >
        <svg ref={svgRef} className="h-full w-full select-none" />

        {/* Floating zoom controls */}
        <div className="absolute bottom-3 right-3 flex items-center gap-1 rounded-lg border border-slate-200 bg-white/95 p-1 shadow-sm backdrop-blur">
          <button
            type="button"
            onClick={() => handleZoom(1.22)}
            className="rounded p-1.5 text-slate-600 hover:bg-slate-100 hover:text-slate-900"
            title="Zoom in"
          >
            <ZoomIn className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => handleZoom(0.82)}
            className="rounded p-1.5 text-slate-600 hover:bg-slate-100 hover:text-slate-900"
            title="Zoom out"
          >
            <ZoomOut className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={handleReset}
            className="rounded p-1.5 text-slate-600 hover:bg-slate-100 hover:text-slate-900"
            title="Fit graph"
          >
            <Maximize2 className="h-3.5 w-3.5" />
          </button>
        </div>

        {/* Severity legend + interaction hint */}
        <div className="absolute bottom-3 left-3 flex items-center gap-3 rounded-lg border border-slate-200 bg-white/95 px-3 py-1.5 text-[11px] text-slate-600 shadow-sm backdrop-blur">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-red-600" /> Critical
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-orange-600" /> High
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-amber-600" /> Medium
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-blue-600" /> Low
          </span>
          <span className="hidden border-l border-slate-200 pl-3 text-slate-400 sm:inline">
            Click any node for details · Scroll to zoom
          </span>
        </div>

        {/* Hover tooltip */}
        {tooltip && (
          <div
            className="pointer-events-none absolute z-20 w-56 rounded-lg border border-slate-200 bg-slate-900 px-3 py-2 text-xs text-white shadow-lg"
            style={{ left: tooltip.x, top: tooltip.y }}
          >
            <div className="font-semibold">{tooltip.node.label}</div>
            <div className="mt-0.5 font-mono text-[10px] text-slate-300">{tooltip.node.sublabel}</div>
            <div className="mt-1.5 flex items-center justify-between border-t border-slate-700 pt-1 text-[10px] text-slate-300">
              <span>{tooltip.node.pathIds.length} path{tooltip.node.pathIds.length === 1 ? "" : "s"}</span>
              <span className="uppercase font-semibold" style={{ color: SEV_COLOR[tooltip.node.severity] || "#94A3B8" }}>
                {tooltip.node.severity}
              </span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
