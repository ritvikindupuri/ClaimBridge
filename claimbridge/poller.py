"""Background near-real-time poller for live Okta and Kubernetes workspaces."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from .correlator import correlate_logs
from .detections import build_and_validate_detections
from .graph import analyze_access_paths
from .k8s_connector import load_k8s_audit_logs
from .models import K8sRole, K8sRoleBinding, OktaLogEvent, to_dict
from .okta_connector import OktaClient, normalize_okta_snapshot
from .verification import StrictOktaClient, VerificationError, VerificationSources, read_kubernetes
from .workspace import Workspace


class RateLimitError(Exception):
    """Raised when Okta returns HTTP 429 Too Many Requests."""

    def __init__(self, message: str, retry_after: float = 0.0) -> None:
        super().__init__(message)
        self.retry_after = max(0.0, float(retry_after))


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: datetime | None = None) -> str:
    return (dt or _utc_now()).isoformat()


def _parse_retry_after(exc: urllib.error.HTTPError) -> float:
    headers = exc.headers or {}
    retry_after = headers.get("Retry-After") or headers.get("retry-after")
    if retry_after:
        try:
            return max(1.0, float(retry_after))
        except ValueError:
            pass
    reset = headers.get("X-Rate-Limit-Reset") or headers.get("x-rate-limit-reset")
    if reset:
        try:
            delta = float(reset) - time.time()
            if delta > 0:
                return delta
        except ValueError:
            pass
    return 0.0


def _sanitize_http_error(exc: urllib.error.HTTPError, service: str) -> str:
    if exc.code == 401:
        return f"{service} authentication failed (HTTP 401) — check API token expiration"
    if exc.code == 403:
        return f"{service} denied read access (HTTP 403) — check token permissions"
    if exc.code == 429:
        return f"{service} rate limit reached (HTTP 429) — backing off automatically"
    return f"{service} API returned HTTP {exc.code}"


def resolve_okta_credentials(ws: Workspace, sources: VerificationSources) -> tuple[str, str]:
    if not ws.live_meta or ws.live_meta.get("source") != "okta_live_api":
        raise VerificationError("Workspace is not configured for live Okta")
    expected = str(ws.live_meta.get("org_url") or "").rstrip("/")
    env_url = os.environ.get("OKTA_ORG_URL", "").strip().rstrip("/")
    if env_url and not env_url.startswith(("http://", "https://")):
        env_url = "https://" + env_url
    if env_url and expected and env_url.lower() != expected.lower():
        raise VerificationError("OKTA_ORG_URL does not match the Okta organization in this workspace")
    token = os.environ.get("OKTA_API_TOKEN", "").strip()
    if sources.okta_token_file:
        try:
            token = Path(sources.okta_token_file).expanduser().read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise VerificationError("Could not read the configured Okta token file") from exc
    if not expected or not token:
        raise VerificationError("Okta API token is missing — set OKTA_API_TOKEN or --okta-token-file")
    return expected, token


def fetch_okta_logs_since(ws: Workspace, sources: VerificationSources, since: str) -> list[dict[str, Any]]:
    org_url, token = resolve_okta_credentials(ws, sources)
    client = OktaClient(org_url=org_url, api_token=token)
    path = "/api/v1/logs?limit=200"
    if since:
        path += "&since=" + urllib.parse.quote(since, safe="")
    try:
        return client._paginate(path, max_pages=5)
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            raise RateLimitError(_sanitize_http_error(exc, "Okta"), retry_after=_parse_retry_after(exc)) from exc
        raise VerificationError(_sanitize_http_error(exc, "Okta")) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise VerificationError(f"Unable to reach Okta API ({type(exc).__name__})") from exc


def fetch_okta_directory(ws: Workspace, sources: VerificationSources) -> dict[str, Any]:
    org_url, token = resolve_okta_credentials(ws, sources)
    client = StrictOktaClient(org_url=org_url, api_token=token)
    try:
        snap = client.fetch_snapshot()
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            raise RateLimitError(_sanitize_http_error(exc, "Okta"), retry_after=_parse_retry_after(exc)) from exc
        raise VerificationError(_sanitize_http_error(exc, "Okta")) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise VerificationError(f"Unable to reach Okta API ({type(exc).__name__})") from exc
    if client.warnings or snap.get("warnings"):
        raise VerificationError("Okta returned incomplete directory data")
    return snap


def workspace_fingerprint(ws: Workspace) -> str:
    """Deterministic hash of workspace inputs used to detect real state changes."""
    payload = {
        "users": to_dict(ws.users),
        "groups": to_dict(ws.groups),
        "group_rules": to_dict(ws.group_rules),
        "oidc_configs": to_dict(ws.oidc_configs),
        "okta_logs": to_dict(ws.okta_logs),
        "roles": to_dict(ws.roles),
        "bindings": to_dict(ws.bindings),
        "k8s_logs": to_dict(ws.k8s_logs),
    }
    raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _okta_log_key(ev: OktaLogEvent) -> tuple[str, ...]:
    if ev.uuid:
        return ("uuid", ev.uuid)
    return ("sig", ev.published, ev.event_type, ev.actor_email, ev.target_email, ev.target_group)


@dataclass
class SourceState:
    status: str = "pending"  # pending, ok, delayed, error
    last_success_at: str = ""
    last_success_ts: float = 0.0
    last_attempt_at: str = ""
    error: str = ""
    rate_limited: bool = False
    backoff_until: float = 0.0
    consecutive_rate_limits: int = 0
    interval_seconds: int = 20
    last_full_refresh_ts: float = 0.0


@dataclass
class WorkspaceSyncState:
    okta: SourceState = field(default_factory=SourceState)
    kubernetes: SourceState = field(default_factory=SourceState)
    version: int = 0
    recent_changes: list[dict[str, Any]] = field(default_factory=list)


class BackgroundPoller:
    """Near-real-time read-only background poller for live workspaces."""

    def __init__(
        self,
        workspaces: dict[str, Workspace],
        sources: VerificationSources,
        lock: threading.RLock,
        poll_interval: int = 20,
        okta_full_interval: int = 180,
        k8s_audit_log: str = "",
        okta_logs_fetcher: Callable[[Workspace, VerificationSources, str], list[dict[str, Any]]] | None = None,
        okta_directory_fetcher: Callable[[Workspace, VerificationSources], dict[str, Any]] | None = None,
        k8s_fetcher: Callable[[VerificationSources, str], tuple[list[K8sRole], list[K8sRoleBinding], str]] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.workspaces = workspaces
        self.sources = sources
        self.lock = lock
        self.poll_interval = max(0, int(poll_interval))
        self.okta_full_interval = max(30, int(okta_full_interval))
        self.k8s_audit_log = k8s_audit_log
        self._fetch_okta_logs = okta_logs_fetcher or fetch_okta_logs_since
        self._fetch_okta_directory = okta_directory_fetcher or fetch_okta_directory
        self._fetch_k8s = k8s_fetcher or read_kubernetes
        self._clock = clock

        self._states: dict[str, WorkspaceSyncState] = {}
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

        for name, ws in self.workspaces.items():
            if self._is_live(ws):
                st = WorkspaceSyncState(
                    okta=SourceState(interval_seconds=max(1, self.poll_interval or 20)),
                    kubernetes=SourceState(interval_seconds=max(1, self.poll_interval or 20)),
                )
                self._states[name] = st

    @staticmethod
    def _is_live(ws: Workspace) -> bool:
        return bool(ws.live_meta and ws.live_meta.get("source") == "okta_live_api")

    def start(self) -> None:
        if self.poll_interval <= 0 or not self._states:
            return
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="claimbridge-poller", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _loop(self) -> None:
        # Short initial delay so HTTP server binds before first poll runs.
        if self._stop_event.wait(0.4):
            return
        first_run = True
        while not self._stop_event.is_set():
            for name in list(self._states.keys()):
                if self._stop_event.is_set():
                    break
                try:
                    self.poll_once(name, force_full_okta=first_run)
                except Exception:
                    # Never let an unexpected error terminate the background thread.
                    pass
            first_run = False
            if self._stop_event.wait(self.poll_interval):
                break

    def _apply_rate_limit(self, src: SourceState, err: RateLimitError, now_ts: float) -> None:
        src.consecutive_rate_limits += 1
        backoff = err.retry_after if err.retry_after > 0 else min(300.0, 30.0 * (2 ** (src.consecutive_rate_limits - 1)))
        src.rate_limited = True
        src.backoff_until = now_ts + backoff
        src.status = "delayed"
        src.error = f"Okta rate limit reached — retrying in {int(round(backoff))}s"

    def poll_once(self, name: str, force_full_okta: bool = False) -> dict[str, Any]:
        ws = self.workspaces.get(name)
        if ws is None or not self._is_live(ws):
            return {"mode": "offline", "changed": False}

        st = self._states.setdefault(
            name,
            WorkspaceSyncState(
                okta=SourceState(interval_seconds=max(1, self.poll_interval or 20)),
                kubernetes=SourceState(interval_seconds=max(1, self.poll_interval or 20)),
            ),
        )
        now_ts = self._clock()
        now_iso = _utc_iso(datetime.fromtimestamp(now_ts, tz=timezone.utc))

        # Gather inputs outside the lock when making network/kubectl calls,
        # then apply atomically under self.lock.
        with self.lock:
            clusters = [c.cluster_name for c in ws.clusters]
            latest_log_ts = max((ev.published for ev in ws.okta_logs if ev.published), default="")
            since_cursor = latest_log_ts or str(ws.live_meta.get("pulled_at") or "")

        # 1. Poll Okta (logs cursor + periodic full directory refresh)
        okta_logs_raw: list[dict[str, Any]] | None = None
        okta_dir_snap: dict[str, Any] | None = None
        okta_ok = False
        need_full = force_full_okta or (now_ts - st.okta.last_full_refresh_ts >= self.okta_full_interval)

        if st.okta.rate_limited and now_ts < st.okta.backoff_until:
            remaining = max(1, int(round(st.okta.backoff_until - now_ts)))
            st.okta.status = "delayed"
            st.okta.error = f"Okta rate limit backoff ({remaining}s remaining)"
        else:
            st.okta.last_attempt_at = now_iso
            try:
                okta_logs_raw = self._fetch_okta_logs(ws, self.sources, since_cursor)
                if need_full:
                    okta_dir_snap = self._fetch_okta_directory(ws, self.sources)
                    st.okta.last_full_refresh_ts = now_ts
                st.okta.status = "ok"
                st.okta.last_success_at = now_iso
                st.okta.last_success_ts = now_ts
                st.okta.error = ""
                st.okta.rate_limited = False
                st.okta.backoff_until = 0.0
                st.okta.consecutive_rate_limits = 0
                okta_ok = True
            except RateLimitError as exc:
                self._apply_rate_limit(st.okta, exc, now_ts)
            except (VerificationError, Exception) as exc:
                st.okta.status = "error"
                st.okta.error = str(exc) or "Okta sync failed"

        # 2. Poll Kubernetes RBAC (+ optional audit log file)
        k8s_results: dict[str, tuple[list[K8sRole], list[K8sRoleBinding], str]] = {}
        k8s_ok = False
        st.kubernetes.last_attempt_at = now_iso
        k8s_errors: list[str] = []
        if not clusters:
            st.kubernetes.status = "ok"
            st.kubernetes.last_success_at = now_iso
            st.kubernetes.last_success_ts = now_ts
            st.kubernetes.error = ""
            k8s_ok = True
        else:
            for cluster in clusters:
                try:
                    k8s_results[cluster] = self._fetch_k8s(self.sources, cluster)
                except (VerificationError, Exception) as exc:
                    k8s_errors.append(str(exc) or f"Kubernetes sync failed for {cluster}")
            if k8s_errors:
                st.kubernetes.status = "error"
                st.kubernetes.error = "; ".join(k8s_errors)
            else:
                st.kubernetes.status = "ok"
                st.kubernetes.last_success_at = now_iso
                st.kubernetes.last_success_ts = now_ts
                st.kubernetes.error = ""
                k8s_ok = True

        # 3. Merge into workspace under lock and detect changes
        changed = False
        changed_ids: list[str] = []
        auto_resolved: list[str] = []

        with self.lock:
            before_fp = workspace_fingerprint(ws)

            if okta_dir_snap is not None:
                users, groups, rules, oidc, _ = normalize_okta_snapshot(okta_dir_snap)
                ws.users = users
                ws.groups = groups
                ws.group_rules = rules
                if oidc:
                    ws.oidc_configs = oidc
                ws.live_meta["users"] = len(users)
                ws.live_meta["groups"] = len(groups)
                ws.live_meta["oidc_apps"] = len(ws.oidc_configs)

            if okta_logs_raw:
                _, _, _, _, new_events = normalize_okta_snapshot({"logs": okta_logs_raw})
                existing_keys = {_okta_log_key(ev) for ev in ws.okta_logs}
                added = [ev for ev in new_events if _okta_log_key(ev) not in existing_keys]
                if added:
                    ws.okta_logs.extend(added)
                    ws.okta_logs.sort(key=lambda e: e.published)
                    ws.live_meta["logs"] = len(ws.okta_logs)

            if k8s_ok and k8s_results:
                for cluster, (roles, bindings, _ctx) in k8s_results.items():
                    ws.roles = [r for r in ws.roles if r.cluster != cluster] + roles
                    ws.bindings = [b for b in ws.bindings if b.cluster != cluster] + bindings

            if self.k8s_audit_log:
                audit_path = Path(self.k8s_audit_log).expanduser()
                if audit_path.is_file():
                    default_cluster = clusters[0] if clusters else "cluster"
                    try:
                        parsed = load_k8s_audit_logs(audit_path, default_cluster=default_cluster)
                        existing_ids = {
                            ev.audit_id or f"{ev.timestamp}:{ev.username}:{ev.verb}:{ev.resource}:{ev.object_name}"
                            for ev in ws.k8s_logs
                        }
                        added_k8s = [
                            ev for ev in parsed
                            if (ev.audit_id or f"{ev.timestamp}:{ev.username}:{ev.verb}:{ev.resource}:{ev.object_name}") not in existing_ids
                        ]
                        if added_k8s:
                            ws.k8s_logs.extend(added_k8s)
                            ws.k8s_logs.sort(key=lambda e: e.timestamp)
                    except Exception:
                        pass

            after_fp = workspace_fingerprint(ws)
            if after_fp != before_fp:
                changed = True
                checked_sources = []
                if okta_ok:
                    checked_sources.append({"source": "Okta", "detail": f"Live sync ({len(ws.users)} users, {len(ws.groups)} groups)"})
                if k8s_ok:
                    checked_sources.append({"source": "Kubernetes", "detail": f"Live RBAC sync ({len(ws.bindings)} bindings)"})

                old_path_ids = {p.id for p in ws.access_paths}
                old_findings = {f.id: f for f in ws.findings}
                old_incidents = {i.id: i for i in ws.incidents}

                ws.access_paths, new_findings = analyze_access_paths(
                    ws.users,
                    ws.groups,
                    ws.group_rules,
                    ws.oidc_configs,
                    ws.clusters,
                    ws.roles,
                    ws.bindings,
                )
                new_finding_ids = {f.id for f in new_findings}
                for f in new_findings:
                    old = old_findings.get(f.id)
                    if old is not None:
                        if old.status == "resolved":
                            ws.audit.append("finding.reopened", {"id": f.id, "reason": "sync_condition_present"})
                            changed_ids.append(f.id)
                        else:
                            f.verification = old.verification
                    else:
                        changed_ids.append(f.id)

                # Auto-resolve previously open findings whose condition is now gone
                for old_id, old_f in old_findings.items():
                    if old_id not in new_finding_ids:
                        if old_f.status != "resolved":
                            old_f.status = "resolved"
                            old_f.verification = {
                                "checked_at": now_iso,
                                "result": "fixed",
                                "message": "Auto-resolved during live background sync; condition is no longer present.",
                                "checked": checked_sources,
                            }
                            auto_resolved.append(old_id)
                            changed_ids.append(old_id)
                        new_findings.append(old_f)
                ws.findings = new_findings

                new_incidents = correlate_logs(
                    ws.okta_logs,
                    ws.k8s_logs,
                    ws.users,
                    ws.clusters,
                    window_minutes=ws.window_minutes,
                )
                new_incident_ids = {i.id for i in new_incidents}
                for inc in new_incidents:
                    old = old_incidents.get(inc.id)
                    if old is None:
                        changed_ids.append(inc.id)
                        continue
                    old_events = {json.dumps(e, sort_keys=True) for e in old.timeline}
                    has_new_events = any(json.dumps(e, sort_keys=True) not in old_events for e in inc.timeline)
                    if has_new_events:
                        changed_ids.append(inc.id)
                        if old.status != "open":
                            ws.audit.append(
                                "incident.status",
                                {"incident_id": inc.id, "previous_status": old.status, "status": "open", "reason": "new_events"},
                            )
                    else:
                        inc.status = old.status if old.status != "resolved" or old.verification.get("result") == "fixed" else "open"
                        inc.verification = old.verification

                for old_id, old_inc in old_incidents.items():
                    if old_id not in new_incident_ids:
                        if old_inc.status != "resolved":
                            old_inc.status = "resolved"
                            old_inc.verification = {
                                "checked_at": now_iso,
                                "result": "fixed",
                                "message": "Auto-resolved during live background sync; condition is no longer present.",
                                "checked": checked_sources,
                            }
                            auto_resolved.append(old_id)
                            changed_ids.append(old_id)
                        new_incidents.append(old_inc)
                ws.incidents = new_incidents
                ws.detections = build_and_validate_detections()

                for p in ws.access_paths:
                    if p.id not in old_path_ids:
                        changed_ids.append(p.id)

                ws.live_meta["pulled_at"] = now_iso
                ws.audit.append(
                    "sync.changed",
                    {
                        "okta_ok": okta_ok,
                        "k8s_ok": k8s_ok,
                        "access_paths": len(ws.access_paths),
                        "findings": len(ws.findings),
                        "incidents": len(ws.incidents),
                        "auto_resolved": auto_resolved,
                    },
                )
                ws.save()
                st.version += 1
                st.recent_changes = [{"id": cid, "at": now_iso} for cid in changed_ids[:30]]

        return {
            "mode": "live",
            "changed": changed,
            "changed_ids": changed_ids,
            "auto_resolved": auto_resolved,
            "okta_ok": okta_ok,
            "k8s_ok": k8s_ok,
        }

    def status_for(self, name: str, ws: Workspace) -> dict[str, Any]:
        if not self._is_live(ws):
            return {
                "mode": "offline",
                "overall": "offline",
                "label": "Offline sample data",
                "version": 0,
                "last_synced_at": "",
                "recent_changes": [],
                "sources": {},
            }

        st = self._states.get(name)
        if st is None:
            return {
                "mode": "live",
                "overall": "syncing",
                "label": "Syncing...",
                "version": 0,
                "last_synced_at": str(ws.live_meta.get("pulled_at") or ""),
                "recent_changes": [],
                "sources": {},
            }

        now_ts = self._clock()
        sources_out: dict[str, Any] = {}
        effective_statuses: list[str] = []
        last_success_candidates: list[str] = []

        for key, src in (("okta", st.okta), ("kubernetes", st.kubernetes)):
            eff = src.status
            err = src.error
            if eff == "ok" and src.last_success_ts > 0:
                stale_threshold = max(2 * src.interval_seconds + 15, 45)
                if now_ts - src.last_success_ts > stale_threshold:
                    eff = "delayed"
                    age_s = int(now_ts - src.last_success_ts)
                    err = f"Last successful sync was {age_s}s ago"
            elif src.rate_limited and now_ts < src.backoff_until:
                eff = "delayed"
            if src.last_success_at:
                last_success_candidates.append(src.last_success_at)
            effective_statuses.append(eff)
            sources_out[key] = {
                "name": "Okta" if key == "okta" else "Kubernetes",
                "status": eff,
                "last_success_at": src.last_success_at,
                "last_attempt_at": src.last_attempt_at,
                "error": err,
                "rate_limited": src.rate_limited and now_ts < src.backoff_until,
                "interval_seconds": src.interval_seconds,
            }

        if "error" in effective_statuses:
            overall = "error"
            label = "Not synced"
        elif "delayed" in effective_statuses:
            overall = "delayed"
            label = "Delayed"
        elif "ok" in effective_statuses:
            overall = "live"
            label = "Live"
        else:
            overall = "syncing"
            label = "Syncing..."

        # Use the oldest successful timestamp among sources if all succeeded, or latest available
        last_synced = max(last_success_candidates) if last_success_candidates else str(ws.live_meta.get("pulled_at") or "")
        return {
            "mode": "live",
            "overall": overall,
            "label": label,
            "version": st.version,
            "last_synced_at": last_synced,
            "recent_changes": st.recent_changes,
            "sources": sources_out,
        }
