"""Command-line interface for ClaimBridge."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .assistant import ask_assistant
from .mcp_server import main as mcp_main
from .models import to_dict
from .ui import serve_ui
from .workspace import Workspace


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="claimbridge",
        description="Okta-to-Kubernetes identity access-path auditor and cross-layer log correlator.",
    )
    p.add_argument("--workspace", default="", help="Workspace directory (default: ~/.claimbridge)")
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="Load the bundled Meridian Cloud demo workspace and run a full audit")

    p_okta = sub.add_parser("ingest-okta", help="Ingest Okta users/groups/OIDC/logs from live API or JSON snapshot")
    p_okta.add_argument("--file", default="", help="Path to offline Okta snapshot JSON")
    p_okta.add_argument("--logs", default="", help="Path to offline Okta System Log JSON/JSONL")
    p_okta.add_argument("--live", action="store_true", help="Pull directly from Okta REST API using OKTA_ORG_URL & OKTA_API_TOKEN")
    p_okta.add_argument("--since", default="", help="ISO timestamp filter for live Okta System Logs")

    p_pull = sub.add_parser("okta", help="Okta operations")
    okta_sub = p_pull.add_subparsers(dest="okta_command", required=True)
    p_okta_pull = okta_sub.add_parser("pull", help="Pull users, groups, apps, factors, roles, OIDC claims, and System Log from live Okta")
    p_okta_pull.add_argument("--since", default="", help="ISO timestamp; only System Log events published after this time")
    p_okta_pull.add_argument("--save-snapshot", default="", help="Write the raw live snapshot JSON (contains no API token) to this path")

    p_k8s = sub.add_parser("ingest-k8s", help="Ingest Kubernetes RBAC and kube-apiserver OIDC manifests")
    p_k8s.add_argument("path", help="Path to YAML/JSON manifest file or directory")
    p_k8s.add_argument("--cluster", default="prod-us-east-1", help="Cluster name")
    p_k8s.add_argument("--env", default="production", help="Cluster environment (production/staging/dev)")

    p_k8s_log = sub.add_parser("ingest-k8s-audit", help="Ingest Kubernetes audit.k8s.io/v1 JSONL logs")
    p_k8s_log.add_argument("path", help="Path to audit JSONL/JSON file")
    p_k8s_log.add_argument("--cluster", default="prod-us-east-1", help="Default cluster name")

    p_audit = sub.add_parser("audit", help="Run access-path graph, posture audit, log correlation, and Sigma validation")
    p_audit.add_argument("--window", type=int, default=30, help="Correlation window in minutes (default: 30)")
    p_audit.add_argument("--json", action="store_true", dest="as_json", help="Print JSON output")
    p_audit.add_argument("--live", action="store_true", help="Pull fresh data from the live Okta org before auditing")
    p_audit.add_argument("--since", default="", help="ISO timestamp filter for live Okta System Logs (with --live)")

    p_corr = sub.add_parser("correlate", help="Show correlated Okta <-> Kubernetes incidents")
    p_corr.add_argument("--json", action="store_true", dest="as_json")

    p_det = sub.add_parser("detections", help="List validated Sigma rules and Sentinel KQL / Splunk SPL outputs")
    p_det.add_argument("--json", action="store_true", dest="as_json")

    p_exp = sub.add_parser("export", help="Export JSON reports, validated Sigma/KQL/SPL rules, and RBAC YAML remediations")
    p_exp.add_argument("output_dir", help="Destination directory")

    sub.add_parser("verify-audit", help="Verify the SHA-256 hash-chained audit trail")

    p_agent = sub.add_parser("agent", help="Ask the built-in AI assistant about the workspace")
    p_agent.add_argument("question", help="Analyst question")
    p_agent.add_argument("--offline", action="store_true", help="Force deterministic offline mode")

    p_ui = sub.add_parser("ui", help="Launch the local ClaimBridge React dashboard")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=8475)
    p_ui.add_argument("--demo", action="store_true", help="Load the demo workspace if empty before starting")
    p_ui.add_argument(
        "--workspaces",
        default="",
        help="Directory holding named workspaces (<dir>/<name>/state.json) to offer in the dashboard switcher",
    )
    p_ui.add_argument("--kubeconfig", default="", help="Kubeconfig used for read-only Verify fix checks (default: kubectl's normal kubeconfig)")
    p_ui.add_argument("--kube-context", action="append", default=[], metavar="CLUSTER=CONTEXT", help="Map a ClaimBridge cluster name to a kubeconfig context; repeat for multiple clusters")
    p_ui.add_argument("--okta-token-file", default="", help="Private file containing the Okta API token for read-only Verify fix checks")
    p_ui.add_argument("--default-workspace", default="", help="Named workspace shown first when --workspaces is used")
    p_ui.add_argument("--poll-interval", type=int, default=20, help="Seconds between live Okta log and Kubernetes RBAC syncs (0 disables background sync)")
    p_ui.add_argument("--okta-full-interval", type=int, default=180, help="Seconds between full Okta directory, group, and OIDC claim refreshes")
    p_ui.add_argument("--k8s-audit-log", default="", help="Optional Kubernetes audit log JSONL path to poll read-only for new events")

    p_mcp = sub.add_parser("mcp", help="Run the local stdio MCP server for AI assistants")
    p_mcp.add_argument("--read-only", action="store_true", help="Disable state-changing MCP tools")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ws = Workspace(args.workspace or None)

    if args.command == "demo":
        s = ws.load_demo()
        c = s["counts"]
        print(f"Loaded demo workspace: {s['organization']}")
        print(
            f"Users: {c['users']} | Clusters: {c['clusters']} | Access Paths: {c['access_paths']} | "
            f"Posture Findings: {c['findings']} | Correlated Incidents: {c['incidents']} | "
            f"Validated Rules: {c['detections_validated']}/{c['detections_total']}"
        )
        return 0

    if args.command == "okta":
        if args.okta_command == "pull":
            res = ws.ingest_okta_live(since=args.since or None)
            if args.save_snapshot and ws.last_live_snapshot is not None:
                Path(args.save_snapshot).write_text(json.dumps(ws.last_live_snapshot, indent=2), encoding="utf-8")
                res["snapshot_saved"] = args.save_snapshot
            print(json.dumps(res, indent=2))
            return 0

    if args.command == "ingest-okta":
        if args.live:
            res = ws.ingest_okta_live(since=args.since or None)
            print(json.dumps(res, indent=2))
            return 0
        if args.file:
            res = ws.ingest_okta_snapshot(Path(args.file))
            print(json.dumps(res, indent=2))
            return 0
        if args.logs:
            count = ws.ingest_okta_logs(Path(args.logs))
            print(f"Ingested {count} Okta System Log event(s).")
            return 0
        print("Specify --live, --file <snapshot.json>, or --logs <logs.jsonl>", file=sys.stderr)
        return 2

    if args.command == "ingest-k8s":
        res = ws.ingest_k8s_manifests(Path(args.path), cluster=args.cluster, environment=args.env)
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "ingest-k8s-audit":
        count = ws.ingest_k8s_audit(Path(args.path), cluster=args.cluster)
        print(f"Ingested {count} Kubernetes audit event(s).")
        return 0

    if args.command == "audit":
        live_res = None
        if args.live:
            live_res = ws.ingest_okta_live(since=args.since or None)
        s = ws.run_full_audit(window_minutes=args.window)
        if live_res is not None:
            s["live_pull"] = live_res
        if args.as_json:
            print(json.dumps(s, indent=2))
        else:
            c = s["counts"]
            print(f"ClaimBridge Audit — {s['organization']}")
            print(f"  Access Paths:       {c['access_paths']} ({c['privileged_users']} privileged users)")
            print(f"  MFA Posture Gaps:   {c['privileged_users_without_fido2']} privileged users without FIDO2/WebAuthn")
            print(f"  Posture Findings:   {c['findings']}")
            print(f"  Correlated Alerts:  {c['incidents']}")
            print(f"  Sigma Validated:    {c['detections_validated']}/{c['detections_total']}")
            print(f"  Audit Chain Valid:  {s['audit_chain']['valid']} ({s['audit_chain']['entries']} entries)")
        return 0

    if args.command == "correlate":
        if args.as_json:
            print(json.dumps(to_dict(ws.incidents), indent=2))
        else:
            for inc in ws.incidents:
                print(f"[{inc.severity.upper()}] {inc.id} ({inc.rule_id}) {inc.title}")
                print(f"  {inc.summary}")
        return 0

    if args.command == "detections":
        if args.as_json:
            print(json.dumps(to_dict(ws.detections), indent=2))
        else:
            for d in ws.detections:
                status = "VALIDATED" if d.validated else "FAILED"
                print(f"{d.id} [{status}] ({d.layer}, {d.converter_used}) {d.title} — attack {d.attack_passed}/{d.attack_total}, benign {d.benign_passed}/{d.benign_total}")
        return 0

    if args.command == "export":
        res = ws.export_bundle(Path(args.output_dir))
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "verify-audit":
        res = ws.audit.verify()
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 1

    if args.command == "agent":
        res = ask_assistant(ws, args.question, use_llm=not args.offline)
        print(f"[{res['provider']}:{res['model']}]\n{res['answer']}")
        return 0

    if args.command == "ui":
        if args.demo and not ws.users:
            ws.load_demo()
        from .verification import VerificationSources

        contexts: dict[str, str] = {}
        for mapping in args.kube_context:
            cluster, sep, context = mapping.partition("=")
            if not sep or not cluster or not context:
                parser.error("--kube-context must be CLUSTER=CONTEXT")
            contexts[cluster] = context
        sources = VerificationSources(kubeconfig=args.kubeconfig, kube_contexts=contexts, okta_token_file=args.okta_token_file)
        serve_ui(ws, host=args.host, port=args.port, workspaces_dir=args.workspaces or None, default_workspace=args.default_workspace, verification_sources=sources, poll_interval=args.poll_interval, okta_full_interval=args.okta_full_interval, k8s_audit_log=args.k8s_audit_log)
        return 0

    if args.command == "mcp":
        mcp_argv = []
        if args.workspace:
            mcp_argv.extend(["--workspace", args.workspace])
        if args.read_only:
            mcp_argv.append("--read-only")
        return mcp_main(mcp_argv)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
