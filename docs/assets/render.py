"""Render the ClaimBridge AWS-style architecture diagram to SVG and PNG."""

from __future__ import annotations

import base64
import os
import struct
from html import escape as esc

import cairosvg

HERE = os.path.dirname(os.path.abspath(__file__))
LOGOS = os.path.join(HERE, "logos")
FONT = "DejaVu Sans, Liberation Sans, Arial, sans-serif"

W, H = 1660, 880
INK = "#0F172A"
SUB = "#475569"
BORDER = "#CBD5E1"
ARROW = "#334155"


def logo(name: str, cx: float, cy: float, mw: float, mh: float) -> str:
    with open(os.path.join(LOGOS, f"{name}.png"), "rb") as fh:
        raw = fh.read()
    iw, ih = struct.unpack(">II", raw[16:24])
    scale = min(mw / iw, mh / ih)
    w, h = iw * scale, ih * scale
    b64 = base64.b64encode(raw).decode("ascii")
    return (
        f'<image x="{cx - w / 2:.1f}" y="{cy - h / 2:.1f}" '
        f'width="{w:.1f}" height="{h:.1f}" xlink:href="data:image/png;base64,{b64}"/>'
    )


def generic_icon_graph(cx: float, cy: float) -> str:
    """Clean colored vector icon for Access-Path Graph (no colored box behind it)."""
    return f'''
    <g transform="translate({cx - 24:.1f},{cy - 24:.1f})" fill="none" stroke="#1D4ED8" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">
      <line x1="12" y1="12" x2="36" y2="12"/>
      <line x1="12" y1="12" x2="24" y2="36"/>
      <line x1="36" y1="12" x2="24" y2="36"/>
      <circle cx="12" cy="12" r="5" fill="#FFFFFF" stroke="#1D4ED8"/>
      <circle cx="36" cy="12" r="5" fill="#FFFFFF" stroke="#0D9488"/>
      <circle cx="24" cy="36" r="5" fill="#FFFFFF" stroke="#1D4ED8"/>
    </g>'''


def generic_icon_shield(cx: float, cy: float) -> str:
    """Clean colored vector icon for Posture Auditor (no colored box behind it)."""
    return f'''
    <g transform="translate({cx - 24:.1f},{cy - 24:.1f})" fill="none" stroke="#0D9488" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">
      <path d="M24 5 L40 11 V23 C40 33 33 40 24 44 C15 40 8 33 8 23 V11 Z"/>
      <polyline points="16,24 22,30 33,18" stroke="#0F766E" stroke-width="3"/>
    </g>'''


def generic_icon_correlate(cx: float, cy: float) -> str:
    """Clean colored vector icon for Cross-Layer Log Correlator (no colored box behind it)."""
    return f'''
    <g transform="translate({cx - 24:.1f},{cy - 24:.1f})" fill="none" stroke="#D97706" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">
      <path d="M8 12 H18 L24 24 H40"/>
      <path d="M8 36 H18 L24 24"/>
      <circle cx="8" cy="12" r="3.5" fill="#FFFFFF"/>
      <circle cx="8" cy="36" r="3.5" fill="#FFFFFF"/>
      <circle cx="40" cy="24" r="4" fill="#F59E0B" stroke="#B45309"/>
    </g>'''


def generic_icon_chain(cx: float, cy: float) -> str:
    """Clean colored vector icon for Hash-Chained Audit Trail (no colored box behind it)."""
    return f'''
    <g transform="translate({cx - 24:.1f},{cy - 24:.1f})" fill="none" stroke="#475569" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">
      <rect x="6" y="16" width="16" height="16" rx="4"/>
      <rect x="26" y="16" width="16" height="16" rx="4"/>
      <line x1="20" y1="24" x2="28" y2="24" stroke="#0D9488" stroke-width="3"/>
    </g>'''


def generic_icon_dashboard(cx: float, cy: float) -> str:
    """Clean colored vector icon for Dashboard/CLI (no colored box behind it)."""
    return f'''
    <g transform="translate({cx - 22:.1f},{cy - 22:.1f})" fill="none" stroke="#2563EB" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">
      <rect x="4" y="6" width="36" height="28" rx="4"/>
      <line x1="4" y1="14" x2="40" y2="14"/>
      <line x1="14" y1="28" x2="14" y2="22" stroke="#0D9488" stroke-width="3"/>
      <line x1="22" y1="28" x2="22" y2="19" stroke="#2563EB" stroke-width="3"/>
      <line x1="30" y1="28" x2="30" y2="24" stroke="#F59E0B" stroke-width="3"/>
    </g>'''


def card(x: float, y: float, w: float, h: float, stroke: str, title: str, sub: str, icon_svg: str) -> str:
    cx = x + w / 2
    return (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="#FFFFFF" stroke="{stroke}" stroke-width="1.8"/>'
        f'{icon_svg}'
        f'<text x="{cx:.1f}" y="{y + h - 42:.1f}" text-anchor="middle" font-family="{FONT}" '
        f'font-size="17" font-weight="bold" fill="{INK}">{esc(title)}</text>'
        f'<text x="{cx:.1f}" y="{y + h - 18:.1f}" text-anchor="middle" font-family="{FONT}" '
        f'font-size="13.5" fill="{SUB}">{esc(sub)}</text>'
    )


def boundary(x: float, y: float, w: float, h: float, title: str, stroke: str, fill: str, dashed: bool = False) -> str:
    dash = ' stroke-dasharray="8 6"' if dashed else ""
    return (
        f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{fill}" stroke="{stroke}" stroke-width="2"{dash}/>'
        f'<rect x="{x + 14}" y="{y - 13}" width="{len(title) * 8.6 + 24:.0f}" height="26" rx="5" fill="#FFFFFF" stroke="{stroke}" stroke-width="1.4"/>'
        f'<text x="{x + 26}" y="{y + 5}" font-family="{FONT}" font-size="13.5" font-weight="bold" fill="{stroke}">{esc(title)}</text>'
    )


def step_badge(cx: float, cy: float, num: int, color: str = "#1E3A8A") -> str:
    return (
        f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="13" fill="{color}" stroke="#FFFFFF" stroke-width="2"/>'
        f'<text x="{cx:.1f}" y="{cy + 4.5:.1f}" text-anchor="middle" font-family="{FONT}" '
        f'font-size="12.5" font-weight="bold" fill="#FFFFFF">{num}</text>'
    )


def arrow_line(pts: list[tuple[float, float]], label: str = "", label_pos: tuple[float, float] | None = None, step: tuple[float, float, int] | None = None, color: str = ARROW) -> str:
    d = "M " + " L ".join(f"{x:.1f} {y:.1f}" for x, y in pts)
    out = f'<path d="{d}" fill="none" stroke="{color}" stroke-width="2.1" marker-end="url(#arrow)"/>'
    if label and label_pos:
        lx, ly = label_pos
        bw = len(label) * 7.2 + 16
        out += (
            f'<rect x="{lx - bw / 2:.1f}" y="{ly - 11:.1f}" width="{bw:.1f}" height="22" rx="4" fill="#FFFFFF" opacity="0.95"/>'
            f'<text x="{lx:.1f}" y="{ly + 4:.1f}" text-anchor="middle" font-family="{FONT}" '
            f'font-size="12.5" font-weight="600" fill="{ARROW}">{esc(label)}</text>'
        )
    if step:
        sx, sy, n = step
        out += step_badge(sx, sy, n)
    return out


def build_svg() -> str:
    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" viewBox="0 0 {W} {H}" width="{W}" height="{H}">',
        '<defs>',
        f'  <marker id="arrow" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">',
        f'    <path d="M 0 1 L 10 5 L 0 9 z" fill="{ARROW}"/>',
        '  </marker>',
        '</defs>',
        f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>',
        # Header title
        f'<text x="{W / 2}" y="42" text-anchor="middle" font-family="{FONT}" font-size="24" font-weight="bold" fill="{INK}">ClaimBridge Architecture: Okta-to-Kubernetes Identity &amp; Cross-Log Correlation</text>',
        f'<text x="{W / 2}" y="66" text-anchor="middle" font-family="{FONT}" font-size="14.5" fill="{SUB}">Read-only ingestion from Okta and Kubernetes, local OIDC access-path &amp; cross-layer correlation engine, and SIEM/MCP interfaces</text>',
    ]

    # Left boundary: External Sources
    parts.append(boundary(36, 112, 310, 690, "External Identity & Cluster Sources", "#0284C7", "#F8FAFC", dashed=True))
    parts.append(card(66, 185, 250, 155, "#007DC1", "Okta Identity", "Users, groups, MFA, OIDC, logs", logo("okta", 191, 238, 60, 60)))
    parts.append(card(66, 485, 250, 155, "#326CE5", "Kubernetes Clusters", "RBAC, OIDC flags, audit logs", logo("kubernetes", 191, 538, 60, 60)))

    # Center Trust Boundary: ClaimBridge Local Engine
    parts.append(boundary(470, 112, 680, 690, "ClaimBridge Local Engine (Read-Only Trust Boundary)", "#1E3A8A", "#F8FAFC", dashed=False))

    # Inner sub-boundaries
    parts.append(boundary(498, 156, 624, 210, "Access-Path & Posture Analysis", "#2563EB", "#FFFFFF", dashed=True))
    parts.append(card(524, 192, 260, 150, "#2563EB", "Access-Path Graph", "Maps OIDC claims to RBAC", generic_icon_graph(654, 240)))
    parts.append(card(836, 192, 260, 150, "#0D9488", "Posture Auditor", "MFA gaps, stale users, OIDC", generic_icon_shield(966, 240)))

    parts.append(boundary(498, 412, 624, 210, "Cross-Layer Correlation & Detections", "#D97706", "#FFFFFF", dashed=True))
    parts.append(card(524, 448, 260, 150, "#D97706", "Log Correlator", "Joins Okta and K8s logs", generic_icon_correlate(654, 496)))
    parts.append(card(836, 448, 260, 150, "#0F766E", "Sigma Validator", "Tests rules and runs pySigma", logo("sigma", 966, 496, 56, 56)))

    # Audit trail at bottom of local engine
    parts.append(card(635, 650, 350, 125, "#475569", "Hash-Chained Audit", "SHA-256 tamper-evident local state", generic_icon_chain(810, 688)))

    # Right column: Export & Analyst Interfaces
    parts.append(boundary(1276, 112, 348, 690, "SIEM Export & Analyst Interfaces", "#0F766E", "#F8FAFC", dashed=True))

    siem_icons = (
        logo("sentinel", 1396, 224, 52, 52)
        + f'<text x="1396" y="264" text-anchor="middle" font-family="{FONT}" font-size="12" fill="{SUB}">Sentinel</text>'
        + logo("splunk", 1504, 224, 56, 52)
        + f'<text x="1504" y="264" text-anchor="middle" font-family="{FONT}" font-size="12" fill="{SUB}">Splunk</text>'
    )
    parts.append(card(1306, 175, 288, 165, "#0F766E", "SIEM & RBAC Export", "KQL, SPL, YAML remediations", siem_icons))

    ws_icons = (
        generic_icon_dashboard(1396, 446)
        + f'<text x="1396" y="484" text-anchor="middle" font-family="{FONT}" font-size="12" fill="{SUB}">CLI &amp; UI</text>'
        + logo("gemini", 1504, 446, 48, 48)
        + f'<text x="1504" y="484" text-anchor="middle" font-family="{FONT}" font-size="12" fill="{SUB}">Gemini</text>'
    )
    parts.append(card(1306, 395, 288, 165, "#2563EB", "Analyst Workspace", "Dashboard, CLI, Gemini assistant", ws_icons))

    parts.append(card(1306, 615, 288, 155, "#1E293B", "MCP Server", "Local stdio for AI clients", logo("mcp", 1450, 668, 56, 56)))

    # Arrows with numbered flow steps (1..7)
    # 1: Okta -> Access-Path Graph
    parts.append(arrow_line([(316, 235), (524, 235)], "Users, groups, OIDC", (408, 215), (408, 235, 1)))
    # 2: Kubernetes -> Access-Path Graph
    parts.append(arrow_line([(316, 520), (424, 520), (424, 295), (524, 295)], "RBAC & OIDC flags", (424, 382), (424, 336, 2)))
    # 3: Access-Path Graph -> Posture Auditor
    parts.append(arrow_line([(784, 267), (836, 267)], "", None, (810, 267, 3)))
    # 4: Okta + K8s logs -> Log Correlator
    parts.append(arrow_line([(316, 290), (376, 290), (376, 495), (524, 495)], "Okta System Logs", (408, 474), None))
    parts.append(arrow_line([(316, 565), (524, 565)], "K8s Audit Logs", (408, 592), (408, 565, 4)))
    # 5: Log Correlator -> Sigma Validator
    parts.append(arrow_line([(784, 523), (836, 523)], "", None, (810, 523, 5)))
    # 6: Posture Auditor & Sigma Validator -> SIEM & RBAC Export
    parts.append(arrow_line([(1096, 248), (1306, 248)], "YAML & posture", (1214, 228), (1214, 248, 6)))
    parts.append(arrow_line([(1096, 488), (1206, 488), (1206, 295), (1306, 295)], "Validated KQL/SPL", (1214, 378), None))
    # 7: Local Engine -> Analyst Workspace & MCP Server
    parts.append(arrow_line([(1096, 540), (1232, 540), (1232, 478), (1306, 478)], "Findings & alerts", (1214, 564), (1180, 540, 7)))
    parts.append(arrow_line([(985, 712), (1306, 712)], "Read-only / stdio", (1214, 692), None))

    # Internal audit trail feeds
    parts.append(arrow_line([(654, 598), (654, 650)], "", None, None, "#94A3B8"))
    parts.append(arrow_line([(966, 598), (966, 650)], "", None, None, "#94A3B8"))

    # Footer note
    parts.append(
        f'<text x="{W / 2}" y="{H - 22}" text-anchor="middle" font-family="{FONT}" font-size="13" fill="{SUB}">'
        'All analysis runs locally without modifying Okta policies or Kubernetes clusters. Exports require explicit operator review.</text>'
    )
    parts.append("</svg>")
    return "\n".join(parts)


def main() -> None:
    svg = build_svg()
    svg_path = os.path.join(HERE, "architecture.svg")
    png_path = os.path.join(HERE, "architecture.png")
    with open(svg_path, "w", encoding="utf-8") as fh:
        fh.write(svg)
    cairosvg.svg2png(bytestring=svg.encode("utf-8"), write_to=png_path, output_width=W * 2, output_height=H * 2)
    print(f"Rendered {svg_path} and {png_path}")


if __name__ == "__main__":
    main()
