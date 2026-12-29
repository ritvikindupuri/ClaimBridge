"""Okta REST API client and offline snapshot/log loader."""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .models import (
    OktaGroup,
    OktaGroupRule,
    OktaLogEvent,
    OktaMfaFactor,
    OktaOidcConfig,
    OktaUser,
)


_NEXT_LINK_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


class OktaClient:
    """Read-only Okta REST API client using SSWS token auth."""

    def __init__(
        self,
        org_url: str | None = None,
        api_token: str | None = None,
        timeout: int = 15,
    ) -> None:
        raw_url = (org_url or os.environ.get("OKTA_ORG_URL", "")).strip().rstrip("/")
        if raw_url and not raw_url.startswith(("http://", "https://")):
            raw_url = f"https://{raw_url}"
        self.org_url = raw_url
        self.api_token = (api_token or os.environ.get("OKTA_API_TOKEN", "")).strip()
        self.timeout = timeout
        self.request_count = 0
        self.warnings: list[str] = []

    @property
    def configured(self) -> bool:
        return bool(self.org_url and self.api_token)

    def _get_json(self, path_or_url: str) -> tuple[Any, dict[str, str]]:
        if path_or_url.startswith(("http://", "https://")):
            url = path_or_url
        else:
            url = f"{self.org_url}{path_or_url}"
        req = urllib.request.Request(
            url,
            headers={
                "Authorization": f"SSWS {self.api_token}",
                "Accept": "application/json",
                "User-Agent": "ClaimBridge/0.1.0",
            },
            method="GET",
        )
        self.request_count += 1
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = resp.read().decode("utf-8")
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return json.loads(body), headers

    def _paginate(self, path: str, max_pages: int = 20) -> list[dict[str, Any]]:
        """Follow RFC 5988 Link rel="next" pages.

        The Okta System Log API always returns a rel="next" polling link, so an empty
        page marks the end of the currently available results and stops pagination.
        """
        results: list[dict[str, Any]] = []
        next_url: str | None = path
        seen: set[str] = set()
        pages = 0
        while next_url and pages < max_pages and next_url not in seen:
            seen.add(next_url)
            data, headers = self._get_json(next_url)
            page_items: list[dict[str, Any]] = []
            if isinstance(data, list):
                page_items = [d for d in data if isinstance(d, dict)]
            elif isinstance(data, dict):
                page_items = [data]
            results.extend(page_items)
            pages += 1
            if not page_items:
                break
            link = headers.get("link", "")
            m = _NEXT_LINK_RE.search(link)
            next_url = m.group(1) if m else None
        return results

    def _optional(self, path: str, label: str, max_pages: int = 20) -> list[dict[str, Any]]:
        try:
            return self._paginate(path, max_pages=max_pages)
        except urllib.error.HTTPError as exc:
            self.warnings.append(f"{label}: HTTP {exc.code}")
            return []
        except (urllib.error.URLError, TimeoutError) as exc:
            self.warnings.append(f"{label}: {type(exc).__name__}")
            return []

    def fetch_snapshot(self, since: str | None = None, log_limit: int = 1000) -> dict[str, Any]:
        """Pull users, factors, admin roles, groups, group rules, apps, OIDC claims, and System Log."""
        if not self.configured:
            raise ValueError("OKTA_ORG_URL and OKTA_API_TOKEN are required for live Okta ingestion")
        self.request_count = 0
        self.warnings = []

        raw_users = self._paginate("/api/v1/users?limit=200")
        # Deactivated users are hidden from the default listing; pull them explicitly so
        # stale Kubernetes bindings for deprovisioned identities are still evaluated.
        known_ids = {u.get("id") for u in raw_users}
        for status in ("DEPROVISIONED", "SUSPENDED"):
            extra = self._optional(
                "/api/v1/users?limit=200&filter=" + urllib.parse.quote('status eq "' + status + '"'),
                f"users[{status}]",
            )
            for u in extra:
                if u.get("id") not in known_ids:
                    raw_users.append(u)
                    known_ids.add(u.get("id"))

        raw_groups = self._paginate("/api/v1/groups?limit=200")
        raw_rules = self._optional("/api/v1/groups/rules?limit=200", "group rules")

        group_members: dict[str, list[str]] = {}
        for g in raw_groups:
            gid = g.get("id", "")
            if not gid:
                continue
            members = self._optional(f"/api/v1/groups/{gid}/users?limit=200", f"group members {gid}")
            group_members[gid] = [
                (m.get("profile", {}).get("email") or m.get("profile", {}).get("login") or m.get("id", ""))
                for m in members
            ]

        user_factors: dict[str, list[dict[str, Any]]] = {}
        user_roles: dict[str, list[dict[str, Any]]] = {}
        for u in raw_users:
            uid = u.get("id", "")
            if not uid:
                continue
            user_factors[uid] = self._optional(f"/api/v1/users/{uid}/factors", f"factors {uid}")
            user_roles[uid] = self._optional(f"/api/v1/users/{uid}/roles", f"roles {uid}")

        raw_apps = self._optional("/api/v1/apps?limit=200", "apps")
        app_groups: dict[str, list[str]] = {}
        for a in raw_apps:
            aid = a.get("id", "")
            if aid and a.get("signOnMode") == "OPENID_CONNECT":
                assigned = self._optional(f"/api/v1/apps/{aid}/groups?limit=200", f"app groups {aid}")
                app_groups[aid] = [str(x.get("id") or "") for x in assigned]

        raw_auth_servers = self._optional("/api/v1/authorizationServers", "authorization servers")
        auth_server_claims: dict[str, list[dict[str, Any]]] = {}
        auth_server_policies: dict[str, list[dict[str, Any]]] = {}
        for srv in raw_auth_servers:
            sid = str(srv.get("id") or "")
            if not sid:
                continue
            auth_server_claims[sid] = self._optional(
                f"/api/v1/authorizationServers/{sid}/claims", f"claims {sid}"
            )
            policies = self._optional(f"/api/v1/authorizationServers/{sid}/policies", f"policies {sid}")
            for pol in policies:
                pid = str(pol.get("id") or "")
                if pid:
                    pol["_rules"] = self._optional(
                        f"/api/v1/authorizationServers/{sid}/policies/{pid}/rules", f"policy rules {pid}"
                    )
            auth_server_policies[sid] = policies

        log_query = f"/api/v1/logs?limit={log_limit}"
        if since:
            log_query += f"&since={urllib.parse.quote(since)}"
        raw_logs = self._optional(log_query, "system log", max_pages=50)
        deduped: list[dict[str, Any]] = []
        seen_uuids: set[str] = set()
        for ev in raw_logs:
            key = str(ev.get("uuid") or "")
            if key and key in seen_uuids:
                continue
            seen_uuids.add(key)
            deduped.append(ev)

        return {
            "source": "okta_live_api",
            "org_url": self.org_url,
            "pulled_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
            "since": since or "",
            "api_calls": self.request_count,
            "warnings": list(self.warnings),
            "raw_users": raw_users,
            "raw_groups": raw_groups,
            "group_members": group_members,
            "raw_rules": raw_rules,
            "user_factors": user_factors,
            "user_roles": user_roles,
            "raw_apps": raw_apps,
            "app_groups": app_groups,
            "raw_auth_servers": raw_auth_servers,
            "auth_server_claims": auth_server_claims,
            "auth_server_policies": auth_server_policies,
            "raw_logs": deduped,
        }


def parse_okta_log_event(raw: dict[str, Any]) -> OktaLogEvent:
    """Parse either an official Okta System Log JSON event or a normalized event dict."""
    if "eventType" in raw:
        actor = raw.get("actor") or {}
        targets = raw.get("target") or []
        client = raw.get("client") or {}
        geo = client.get("geographicalContext") or {}
        outcome = (raw.get("outcome") or {}).get("result", "SUCCESS")

        target_email = ""
        target_group = ""
        target_app = ""
        for t in targets:
            ttype = (t.get("type") or "").lower()
            if ttype == "user" and not target_email:
                target_email = t.get("alternateId") or t.get("displayName") or ""
            elif ttype in {"usergroup", "group"} and not target_group:
                target_group = t.get("displayName") or t.get("alternateId") or ""
            elif ttype in {"appinstance", "app"} and not target_app:
                target_app = t.get("displayName") or t.get("alternateId") or ""

        return OktaLogEvent(
            uuid=str(raw.get("uuid") or ""),
            published=str(raw.get("published") or ""),
            event_type=str(raw.get("eventType") or ""),
            actor_email=str(actor.get("alternateId") or ""),
            actor_name=str(actor.get("displayName") or ""),
            target_email=target_email,
            target_group=target_group,
            target_app=target_app,
            outcome=str(outcome),
            client_ip=str(client.get("ipAddress") or ""),
            city=str(geo.get("city") or ""),
            country=str(geo.get("country") or ""),
            display_message=str(raw.get("displayMessage") or ""),
            raw=raw,
        )

    return OktaLogEvent(
        uuid=str(raw.get("uuid") or ""),
        published=str(raw.get("published") or ""),
        event_type=str(raw.get("event_type") or ""),
        actor_email=str(raw.get("actor_email") or ""),
        actor_name=str(raw.get("actor_name") or ""),
        target_email=str(raw.get("target_email") or ""),
        target_group=str(raw.get("target_group") or ""),
        target_app=str(raw.get("target_app") or ""),
        outcome=str(raw.get("outcome") or "SUCCESS"),
        client_ip=str(raw.get("client_ip") or ""),
        city=str(raw.get("city") or ""),
        country=str(raw.get("country") or ""),
        display_message=str(raw.get("display_message") or ""),
        raw=raw.get("raw") or {},
    )



def _minutes(value: Any, unit: Any) -> int | None:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    u = str(unit or "MINUTES").upper()
    if u.startswith("HOUR"):
        return n * 60
    if u.startswith("DAY"):
        return n * 1440
    return n


def _token_lifetimes(policies: list[dict[str, Any]]) -> tuple[int | None, int | None]:
    """Return (access_token_minutes, id_token_minutes) from the default ACTIVE policy rule."""
    access: int | None = None
    ident: int | None = None
    for pol in policies:
        if str(pol.get("status") or "ACTIVE").upper() != "ACTIVE":
            continue
        for rule in pol.get("_rules") or []:
            if str(rule.get("status") or "ACTIVE").upper() != "ACTIVE":
                continue
            token = ((rule.get("actions") or {}).get("token") or {})
            a = _minutes(token.get("accessTokenLifetimeMinutes"), "MINUTES")
            i = token.get("idTokenLifetimeMinutes")
            if i is None:
                lifetime = token.get("maxSessionLifetimeMinutes")
                i_min = _minutes(lifetime, "MINUTES")
            else:
                i_min = _minutes(i, "MINUTES")
            if a is not None and access is None:
                access = a
            if i_min is not None and ident is None:
                ident = i_min
    return access, ident


def _oidc_configs_from_live(data: dict[str, Any], group_id_to_name: dict[str, str]) -> list[OktaOidcConfig]:
    """Build OIDC claim configs from live authorization servers, their groups claims, and OIDC apps.

    Groups claims live on the authorization server (claimType IDENTITY = ID token,
    RESOURCE = access token). Each custom OIDC app integration is paired with the
    groups claim so the dashboard names the Kubernetes application.
    """
    configs: list[OktaOidcConfig] = []
    claims_map: dict[str, list[dict[str, Any]]] = data.get("auth_server_claims") or {}
    policies_map: dict[str, list[dict[str, Any]]] = data.get("auth_server_policies") or {}
    apps = [
        a
        for a in (data.get("raw_apps") or [])
        if a.get("signOnMode") == "OPENID_CONNECT"
        and str(a.get("name") or "") not in {"saasure", "okta_enduser", "okta_browser_plugin", "okta_iga"}
        and not str(a.get("name") or "").startswith("okta_")
        and str(a.get("name") or "") != "flow"
    ]
    servers = data.get("raw_auth_servers") or []
    for srv in servers:
        sid = str(srv.get("id") or "default")
        claims = claims_map.get(sid)
        access_min, id_min = _token_lifetimes(policies_map.get(sid) or [])
        group_claims = [
            c for c in (claims or [])
            if str(c.get("valueType") or "").upper() == "GROUPS" and str(c.get("status") or "ACTIVE").upper() == "ACTIVE"
        ]
        if claims is None and "auth_server_claims" not in data:
            # Older snapshots without claim detail: keep previous behavior.
            group_claims = []
            claims = []
        chosen = sorted(group_claims, key=lambda c: 0 if str(c.get("claimType")).upper() == "IDENTITY" else 1)
        targets = apps or [None]
        if not chosen:
            for app in targets:
                label = str((app or {}).get("label") or srv.get("name") or "Okta Auth Server")
                configs.append(
                    OktaOidcConfig(
                        app_name=label,
                        issuer_url=str(srv.get("issuer") or ""),
                        auth_server_id=sid,
                        client_id=str(((app or {}).get("credentials") or {}).get("oauthClient", {}).get("client_id") or srv.get("client_id") or ""),
                        groups_claim_name="(no groups claim configured)",
                        groups_claim_filter_type="NONE",
                        groups_claim_filter_value="(none)",
                        access_token_lifetime_minutes=access_min or int(srv.get("access_token_lifetime_minutes") or 60),
                        id_token_lifetime_minutes=id_min or int(srv.get("id_token_lifetime_minutes") or 60),
                    )
                )
            continue
        claim = chosen[0]
        for app in targets:
            label = str((app or {}).get("label") or srv.get("name") or "Okta Auth Server")
            configs.append(
                OktaOidcConfig(
                    app_name=label,
                    issuer_url=str(srv.get("issuer") or ""),
                    auth_server_id=sid,
                    client_id=str(((app or {}).get("credentials") or {}).get("oauthClient", {}).get("client_id") or ""),
                    groups_claim_name=str(claim.get("name") or "groups"),
                    groups_claim_filter_type=str(claim.get("group_filter_type") or "REGEX"),
                    groups_claim_filter_value=str(claim.get("value") or ""),
                    access_token_lifetime_minutes=access_min or 60,
                    id_token_lifetime_minutes=id_min or 60,
                    require_phishing_resistant_mfa=False,
                    cluster_targets=[],
                )
            )
    return configs


def normalize_okta_snapshot(
    data: dict[str, Any],
) -> tuple[list[OktaUser], list[OktaGroup], list[OktaGroupRule], list[OktaOidcConfig], list[OktaLogEvent]]:
    """Normalize either a live Okta API snapshot or ClaimBridge JSON snapshot into models."""
    users: list[OktaUser] = []
    groups: list[OktaGroup] = []
    rules: list[OktaGroupRule] = []
    oidc_configs: list[OktaOidcConfig] = []
    logs: list[OktaLogEvent] = []

    if "raw_users" in data:
        group_members_map: dict[str, list[str]] = data.get("group_members") or {}
        group_id_to_name: dict[str, str] = {}
        user_to_groups: dict[str, list[str]] = {}

        for g in data.get("raw_groups") or []:
            gid = str(g.get("id") or "")
            gname = str((g.get("profile") or {}).get("name") or gid)
            group_id_to_name[gid] = gname
            members = list(group_members_map.get(gid, []))
            for m in members:
                user_to_groups.setdefault(m.lower(), []).append(gname)
            groups.append(
                OktaGroup(
                    id=gid,
                    name=gname,
                    description=str((g.get("profile") or {}).get("description") or ""),
                    group_type=str(g.get("type") or "OKTA_GROUP"),
                    members=members,
                )
            )

        factors_map: dict[str, list[dict[str, Any]]] = data.get("user_factors") or {}
        roles_map: dict[str, list[dict[str, Any]]] = data.get("user_roles") or {}
        for u in data.get("raw_users") or []:
            uid = str(u.get("id") or "")
            prof = u.get("profile") or {}
            email = str(prof.get("email") or prof.get("login") or "")
            login = str(prof.get("login") or email)
            display = f"{prof.get('firstName', '')} {prof.get('lastName', '')}".strip() or email
            raw_factors = factors_map.get(uid, [])
            mfa = [
                OktaMfaFactor(
                    factor_type=str(f.get("factorType") or f.get("factor_type") or ""),
                    provider=str(f.get("provider") or "OKTA"),
                    status=str(f.get("status") or "ACTIVE"),
                    authenticator_name=str(f.get("vendorName") or f.get("authenticator_name") or ""),
                )
                for f in raw_factors
            ]
            assigned_roles = [
                r for r in roles_map.get(uid, []) if str(r.get("status") or "ACTIVE").upper() == "ACTIVE"
            ]
            users.append(
                OktaUser(
                    id=uid,
                    email=email,
                    login=login,
                    display_name=display,
                    status=str(u.get("status") or "ACTIVE"),
                    department=str(prof.get("department") or ""),
                    title=str(prof.get("title") or ""),
                    groups=sorted(set(user_to_groups.get(email.lower(), []))),
                    mfa_factors=mfa,
                    last_login=str(u.get("lastLogin") or ""),
                    is_okta_admin=bool(u.get("is_okta_admin", False)) or bool(assigned_roles),
                )
            )

        for r in data.get("raw_rules") or []:
            target_ids = list((r.get("actions") or {}).get("assignUserToGroups", {}).get("groupIds") or [])
            rules.append(
                OktaGroupRule(
                    id=str(r.get("id") or ""),
                    name=str(r.get("name") or ""),
                    status=str(r.get("status") or "ACTIVE"),
                    expression=str(((r.get("conditions") or {}).get("expression") or {}).get("value") or ""),
                    target_group_ids=target_ids,
                    target_group_names=[group_id_to_name.get(gid, gid) for gid in target_ids],
                )
            )

        oidc_configs.extend(_oidc_configs_from_live(data, group_id_to_name))

        for raw_ev in data.get("raw_logs") or []:
            logs.append(parse_okta_log_event(raw_ev))

        return users, groups, rules, oidc_configs, logs

    # Normalized ClaimBridge JSON schema
    for u in data.get("users") or []:
        mfa = [
            OktaMfaFactor(
                factor_type=str(f.get("factor_type") or f.get("factorType") or ""),
                provider=str(f.get("provider") or "OKTA"),
                status=str(f.get("status") or "ACTIVE"),
                authenticator_name=str(f.get("authenticator_name") or ""),
            )
            for f in (u.get("mfa_factors") or [])
        ]
        users.append(
            OktaUser(
                id=str(u.get("id") or ""),
                email=str(u.get("email") or ""),
                login=str(u.get("login") or u.get("email") or ""),
                display_name=str(u.get("display_name") or u.get("email") or ""),
                status=str(u.get("status") or "ACTIVE"),
                department=str(u.get("department") or ""),
                title=str(u.get("title") or ""),
                groups=list(u.get("groups") or []),
                mfa_factors=mfa,
                last_login=str(u.get("last_login") or ""),
                is_okta_admin=bool(u.get("is_okta_admin", False)),
            )
        )

    for g in data.get("groups") or []:
        groups.append(
            OktaGroup(
                id=str(g.get("id") or ""),
                name=str(g.get("name") or ""),
                description=str(g.get("description") or ""),
                group_type=str(g.get("group_type") or "OKTA_GROUP"),
                members=list(g.get("members") or []),
            )
        )

    for r in data.get("group_rules") or []:
        rules.append(
            OktaGroupRule(
                id=str(r.get("id") or ""),
                name=str(r.get("name") or ""),
                status=str(r.get("status") or "ACTIVE"),
                expression=str(r.get("expression") or ""),
                target_group_ids=list(r.get("target_group_ids") or []),
                target_group_names=list(r.get("target_group_names") or []),
            )
        )

    for c in data.get("oidc_configs") or []:
        oidc_configs.append(
            OktaOidcConfig(
                app_name=str(c.get("app_name") or ""),
                issuer_url=str(c.get("issuer_url") or ""),
                auth_server_id=str(c.get("auth_server_id") or "default"),
                client_id=str(c.get("client_id") or ""),
                groups_claim_name=str(c.get("groups_claim_name") or "groups"),
                groups_claim_filter_type=str(c.get("groups_claim_filter_type") or "REGEX"),
                groups_claim_filter_value=str(c.get("groups_claim_filter_value") or ".*"),
                access_token_lifetime_minutes=int(c.get("access_token_lifetime_minutes") or 60),
                id_token_lifetime_minutes=int(c.get("id_token_lifetime_minutes") or 60),
                require_phishing_resistant_mfa=bool(c.get("require_phishing_resistant_mfa", False)),
                cluster_targets=list(c.get("cluster_targets") or []),
            )
        )

    for ev in data.get("logs") or []:
        logs.append(parse_okta_log_event(ev))

    return users, groups, rules, oidc_configs, logs


def load_okta_logs_jsonl(path: Path) -> list[OktaLogEvent]:
    events: list[OktaLogEvent] = []
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return events
    if text.startswith("["):
        for item in json.loads(text):
            events.append(parse_okta_log_event(item))
        return events
    for line in text.splitlines():
        line = line.strip()
        if line:
            events.append(parse_okta_log_event(json.loads(line)))
    return events
