"""Sigma detection rules, built-in validation engine, and pySigma KQL/SPL conversion."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import yaml

from .models import DetectionRule


@dataclass
class RuleTemplate:
    id: str
    title: str
    layer: str
    severity: str
    mitre_techniques: list[str]
    description: str
    sigma_yaml: str
    fallback_kql: str
    fallback_spl: str
    attack_events: list[dict[str, Any]]
    benign_events: list[dict[str, Any]]


RULE_TEMPLATES: list[RuleTemplate] = [
    RuleTemplate(
        id="CB-SIG-001",
        title="Okta MFA Push Fatigue Denial Burst",
        layer="okta",
        severity="high",
        mitre_techniques=["T1621"],
        description="Detects Okta Verify MFA push denials indicative of push-bombing against privileged users.",
        sigma_yaml="""title: Okta MFA Push Fatigue Denial Burst
id: 7a6e8d21-1c4f-4a02-9b11-100000000001
status: test
description: Detects Okta Verify push denials often preceding MFA fatigue compromise.
logsource:
    product: okta
    service: okta
detection:
    selection:
        eventtype:
            - 'user.mfa.okta_verify.deny_push'
        outcome.result: 'FAILURE'
    condition: selection
level: high
tags:
    - attack.credential_access
    - attack.t1621
""",
        fallback_kql="Okta_CL | where eventType_s == 'user.mfa.okta_verify.deny_push' and outcome_result_s == 'FAILURE'",
        fallback_spl='sourcetype="OktaIM2:log" eventType="user.mfa.okta_verify.deny_push" outcome.result="FAILURE"',
        attack_events=[
            {"eventtype": "user.mfa.okta_verify.deny_push", "outcome.result": "FAILURE", "actor": "alex@meridiancloud.io"},
            {"eventtype": "user.mfa.okta_verify.deny_push", "outcome.result": "FAILURE", "actor": "priya@meridiancloud.io"},
        ],
        benign_events=[
            {"eventtype": "user.authentication.auth_via_mfa", "outcome.result": "SUCCESS", "actor": "alex@meridiancloud.io"},
            {"eventtype": "user.session.start", "outcome.result": "SUCCESS", "actor": "maya@meridiancloud.io"},
        ],
    ),
    RuleTemplate(
        id="CB-SIG-002",
        title="Okta Privileged Kubernetes Group Membership Grant",
        layer="okta",
        severity="high",
        mitre_techniques=["T1098"],
        description="Detects a user being added to a Kubernetes-mapped Okta group.",
        sigma_yaml="""title: Okta Privileged Kubernetes Group Membership Grant
id: 7a6e8d21-1c4f-4a02-9b11-100000000002
status: test
description: Detects additions to Okta groups prefixed with k8s- or cluster-admin.
logsource:
    product: okta
    service: okta
detection:
    selection:
        eventtype: 'group.user_membership.add'
        target.displayName|contains:
            - 'k8s-'
            - 'cluster-admin'
    condition: selection
level: high
tags:
    - attack.persistence
    - attack.t1098
""",
        fallback_kql="Okta_CL | where eventType_s == 'group.user_membership.add' and (target_displayName_s contains 'k8s-' or target_displayName_s contains 'cluster-admin')",
        fallback_spl='sourcetype="OktaIM2:log" eventType="group.user_membership.add" (target.displayName="*k8s-*" OR target.displayName="*cluster-admin*")',
        attack_events=[
            {"eventtype": "group.user_membership.add", "target.displayName": "k8s-prod-cluster-admins"},
            {"eventtype": "group.user_membership.add", "target.displayName": "k8s-prod-exec"},
        ],
        benign_events=[
            {"eventtype": "group.user_membership.add", "target.displayName": "all-hands-slack"},
            {"eventtype": "group.user_membership.remove", "target.displayName": "k8s-prod-cluster-admins"},
        ],
    ),
    RuleTemplate(
        id="CB-SIG-003",
        title="Okta New MFA Factor Activated",
        layer="okta",
        severity="medium",
        mitre_techniques=["T1098.005"],
        description="Detects activation of a new MFA factor on an Okta account, which attackers use to persist access.",
        sigma_yaml="""title: Okta New MFA Factor Activated
id: 7a6e8d21-1c4f-4a02-9b11-100000000003
status: test
description: Detects activation of a new MFA factor in Okta System Logs.
logsource:
    product: okta
    service: okta
detection:
    selection:
        eventtype: 'user.mfa.factor.activate'
        outcome.result: 'SUCCESS'
    condition: selection
level: medium
tags:
    - attack.persistence
    - attack.t1098.005
""",
        fallback_kql="Okta_CL | where eventType_s == 'user.mfa.factor.activate' and outcome_result_s == 'SUCCESS'",
        fallback_spl='sourcetype="OktaIM2:log" eventType="user.mfa.factor.activate" outcome.result="SUCCESS"',
        attack_events=[
            {"eventtype": "user.mfa.factor.activate", "outcome.result": "SUCCESS", "actor": "devon@meridiancloud.io"},
        ],
        benign_events=[
            {"eventtype": "user.mfa.factor.activate", "outcome.result": "FAILURE", "actor": "devon@meridiancloud.io"},
            {"eventtype": "user.authentication.sso", "outcome.result": "SUCCESS", "actor": "devon@meridiancloud.io"},
        ],
    ),
    RuleTemplate(
        id="CB-SIG-004",
        title="Okta OIDC Authorization Server Claim Modified",
        layer="okta",
        severity="high",
        mitre_techniques=["T1556"],
        description="Detects modifications to Okta OIDC authorization server claims or sign-on policies.",
        sigma_yaml="""title: Okta OIDC Authorization Server Claim Modified
id: 7a6e8d21-1c4f-4a02-9b11-100000000004
status: test
description: Detects edits to OIDC authorization server claims or sign-on policies.
logsource:
    product: okta
    service: okta
detection:
    selection:
        eventtype:
            - 'oauth2.as.claim.update'
            - 'oauth2.claim.created'
            - 'oauth2.claim.updated'
            - 'application.policy.sign_on.update'
    condition: selection
level: high
tags:
    - attack.defense_evasion
    - attack.t1556
""",
        fallback_kql="Okta_CL | where eventType_s in ('oauth2.as.claim.update', 'oauth2.claim.created', 'oauth2.claim.updated', 'application.policy.sign_on.update')",
        fallback_spl='sourcetype="OktaIM2:log" (eventType="oauth2.as.claim.update" OR eventType="oauth2.claim.created" OR eventType="oauth2.claim.updated" OR eventType="application.policy.sign_on.update")',
        attack_events=[
            {"eventtype": "oauth2.as.claim.update", "actor": "admin@meridiancloud.io"},
            {"eventtype": "oauth2.claim.created", "actor": "admin@meridiancloud.io"},
            {"eventtype": "oauth2.claim.updated", "actor": "admin@meridiancloud.io"},
            {"eventtype": "application.policy.sign_on.update", "actor": "admin@meridiancloud.io"},
        ],
        benign_events=[
            {"eventtype": "policy.evaluate_sign_on", "actor": "maya@meridiancloud.io"},
        ],
    ),
    RuleTemplate(
        id="CB-SIG-005",
        title="Kubernetes Pod Exec by OIDC User",
        layer="kubernetes",
        severity="high",
        mitre_techniques=["T1609"],
        description="Detects interactive kubectl exec sessions launched by an OIDC-authenticated user.",
        sigma_yaml="""title: Kubernetes Pod Exec by OIDC User
id: 7a6e8d21-1c4f-4a02-9b11-100000000005
status: test
description: Detects pods/exec requests (create or get) by OIDC users in Kubernetes audit logs.
logsource:
    product: kubernetes
    service: audit
detection:
    selection:
        verb:
            - 'create'
            - 'get'
        objectRef.resource: 'pods'
        objectRef.subresource: 'exec'
        user.username|startswith: 'oidc:'
    condition: selection
level: high
tags:
    - attack.execution
    - attack.t1609
""",
        fallback_kql="AKSAudit | where Verb in ('create', 'get') and ObjectRef.resource == 'pods' and ObjectRef.subresource == 'exec' and User.username startswith 'oidc:'",
        fallback_spl='sourcetype="kube:apiserver-audit" (verb="create" OR verb="get") objectRef.resource="pods" objectRef.subresource="exec" user.username="oidc:*"',
        attack_events=[
            {"verb": "create", "objectRef.resource": "pods", "objectRef.subresource": "exec", "user.username": "oidc:alex.rivera@meridiancloud.io"},
            {"verb": "get", "objectRef.resource": "pods", "objectRef.subresource": "exec", "user.username": "oidc:alex.rivera@meridiancloud.io"},
        ],
        benign_events=[
            {"verb": "get", "objectRef.resource": "pods", "objectRef.subresource": "log", "user.username": "oidc:alex.rivera@meridiancloud.io"},
            {"verb": "create", "objectRef.resource": "pods", "objectRef.subresource": "exec", "user.username": "system:serviceaccount:kube-system:debugger"},
            {"verb": "get", "objectRef.resource": "pods", "objectRef.subresource": "", "user.username": "oidc:alex.rivera@meridiancloud.io"},
            {"verb": "get", "objectRef.resource": "pods", "objectRef.subresource": "exec", "user.username": "system:serviceaccount:kube-system:debugger"},
        ],
    ),
    RuleTemplate(
        id="CB-SIG-006",
        title="Kubernetes Secrets Bulk List by OIDC Identity",
        layer="kubernetes",
        severity="high",
        mitre_techniques=["T1552.007"],
        description="Detects an OIDC-authenticated user listing secrets in a Kubernetes cluster.",
        sigma_yaml="""title: Kubernetes Secrets Bulk List by OIDC Identity
id: 7a6e8d21-1c4f-4a02-9b11-100000000006
status: test
description: Detects OIDC users listing Kubernetes secrets.
logsource:
    product: kubernetes
    service: audit
detection:
    selection:
        verb:
            - 'list'
            - 'get'
        objectRef.resource: 'secrets'
        user.username|startswith: 'oidc:'
    condition: selection
level: high
tags:
    - attack.credential_access
    - attack.t1552.007
""",
        fallback_kql="AKSAudit | where Verb in ('list', 'get') and ObjectRef.resource == 'secrets' and User.username startswith 'oidc:'",
        fallback_spl='sourcetype="kube:apiserver-audit" (verb="list" OR verb="get") objectRef.resource="secrets" user.username="oidc:*"',
        attack_events=[
            {"verb": "list", "objectRef.resource": "secrets", "user.username": "oidc:alex.rivera@meridiancloud.io"},
            {"verb": "get", "objectRef.resource": "secrets", "user.username": "oidc:devon.brooks@meridiancloud.io"},
        ],
        benign_events=[
            {"verb": "list", "objectRef.resource": "configmaps", "user.username": "oidc:alex.rivera@meridiancloud.io"},
            {"verb": "get", "objectRef.resource": "secrets", "user.username": "system:serviceaccount:cert-manager:cert-manager"},
        ],
    ),
    RuleTemplate(
        id="CB-SIG-007",
        title="Kubernetes ClusterRoleBinding Created or Patched by OIDC User",
        layer="kubernetes",
        severity="critical",
        mitre_techniques=["T1098", "T1611"],
        description="Detects creation or modification of a ClusterRoleBinding by an OIDC-authenticated user.",
        sigma_yaml="""title: Kubernetes ClusterRoleBinding Created or Patched by OIDC User
id: 7a6e8d21-1c4f-4a02-9b11-100000000007
status: test
description: Detects OIDC users creating or patching ClusterRoleBindings.
logsource:
    product: kubernetes
    service: audit
detection:
    selection:
        verb:
            - 'create'
            - 'patch'
            - 'update'
        objectRef.resource: 'clusterrolebindings'
        user.username|startswith: 'oidc:'
    condition: selection
level: critical
tags:
    - attack.privilege_escalation
    - attack.t1098
""",
        fallback_kql="AKSAudit | where Verb in ('create', 'patch', 'update') and ObjectRef.resource == 'clusterrolebindings' and User.username startswith 'oidc:'",
        fallback_spl='sourcetype="kube:apiserver-audit" (verb="create" OR verb="patch" OR verb="update") objectRef.resource="clusterrolebindings" user.username="oidc:*"',
        attack_events=[
            {"verb": "create", "objectRef.resource": "clusterrolebindings", "user.username": "oidc:marcus.cole@meridiancloud.io"},
            {"verb": "patch", "objectRef.resource": "clusterrolebindings", "user.username": "oidc:alex.rivera@meridiancloud.io"},
        ],
        benign_events=[
            {"verb": "list", "objectRef.resource": "clusterrolebindings", "user.username": "oidc:maya.patel@meridiancloud.io"},
            {"verb": "update", "objectRef.resource": "clusterrolebindings", "user.username": "system:kube-controller-manager"},
        ],
    ),
    RuleTemplate(
        id="CB-SIG-008",
        title="Cross-Layer Post-Grant Privileged Pod Creation",
        layer="cross_layer",
        severity="critical",
        mitre_techniques=["T1611", "T1078.004"],
        description="Detects creation of a privileged pod by an OIDC user in Kubernetes audit logs.",
        sigma_yaml="""title: Cross-Layer Post-Grant Privileged Pod Creation
id: 7a6e8d21-1c4f-4a02-9b11-100000000008
status: test
description: Detects OIDC users creating pods with privileged securityContext.
logsource:
    product: kubernetes
    service: audit
detection:
    selection:
        verb: 'create'
        objectRef.resource: 'pods'
        requestObject.privileged: 'true'
        user.username|startswith: 'oidc:'
    condition: selection
level: critical
tags:
    - attack.privilege_escalation
    - attack.t1611
""",
        fallback_kql="AKSAudit | where Verb == 'create' and ObjectRef.resource == 'pods' and tostring(RequestObject.spec.containers) contains '\"privileged\":true' and User.username startswith 'oidc:'",
        fallback_spl='sourcetype="kube:apiserver-audit" verb="create" objectRef.resource="pods" requestObject.privileged="true" user.username="oidc:*"',
        attack_events=[
            {"verb": "create", "objectRef.resource": "pods", "requestObject.privileged": "true", "user.username": "oidc:alex.rivera@meridiancloud.io"},
        ],
        benign_events=[
            {"verb": "create", "objectRef.resource": "pods", "requestObject.privileged": "false", "user.username": "oidc:alex.rivera@meridiancloud.io"},
            {"verb": "get", "objectRef.resource": "pods", "requestObject.privileged": "true", "user.username": "oidc:maya.patel@meridiancloud.io"},
        ],
    ),
]


def _match_field_value(actual: Any, expected: Any, modifier: str | None) -> bool:
    act_str = str(actual) if actual is not None else ""
    candidates = expected if isinstance(expected, list) else [expected]
    for cand in candidates:
        cand_str = str(cand)
        if modifier == "contains":
            if cand_str.lower() in act_str.lower():
                return True
        elif modifier == "startswith":
            if act_str.lower().startswith(cand_str.lower()):
                return True
        elif modifier == "endswith":
            if act_str.lower().endswith(cand_str.lower()):
                return True
        else:
            if act_str.lower() == cand_str.lower():
                return True
    return False


def evaluate_sigma_yaml(sigma_yaml: str, event: dict[str, Any]) -> bool:
    """Evaluate a Sigma rule's selection block against a flat event dict."""
    doc = yaml.safe_load(sigma_yaml)
    detection = (doc or {}).get("detection") or {}
    selection = detection.get("selection") or {}
    if not isinstance(selection, dict) or not selection:
        return False
    for raw_key, expected in selection.items():
        if "|" in raw_key:
            field_name, modifier = raw_key.split("|", 1)
        else:
            field_name, modifier = raw_key, None
        if field_name not in event:
            return False
        if not _match_field_value(event[field_name], expected, modifier):
            return False
    return True


def _convert_with_pysigma(sigma_yaml: str, fallback_kql: str, fallback_spl: str) -> tuple[str, str, str]:
    try:
        from sigma.collection import SigmaCollection
        from sigma.backends.kusto import KustoBackend
        from sigma.backends.splunk import SplunkBackend

        coll = SigmaCollection.from_yaml(sigma_yaml)
        kql_list = KustoBackend().convert(coll)
        spl_list = SplunkBackend().convert(coll)
        kql = kql_list[0] if kql_list else fallback_kql
        spl = spl_list[0] if spl_list else fallback_spl
        return str(kql), str(spl), "pySigma"
    except Exception:
        return fallback_kql, fallback_spl, "builtin"


def build_and_validate_detections() -> list[DetectionRule]:
    """Build, validate against attack/benign fixtures, and convert all detection rules."""
    rules: list[DetectionRule] = []
    for tpl in RULE_TEMPLATES:
        attack_passed = sum(1 for ev in tpl.attack_events if evaluate_sigma_yaml(tpl.sigma_yaml, ev))
        benign_passed = sum(1 for ev in tpl.benign_events if not evaluate_sigma_yaml(tpl.sigma_yaml, ev))
        kql, spl, converter = _convert_with_pysigma(tpl.sigma_yaml, tpl.fallback_kql, tpl.fallback_spl)
        validated = (
            attack_passed == len(tpl.attack_events)
            and benign_passed == len(tpl.benign_events)
            and bool(kql.strip())
            and bool(spl.strip())
        )
        rules.append(
            DetectionRule(
                id=tpl.id,
                title=tpl.title,
                layer=tpl.layer,
                severity=tpl.severity,
                mitre_techniques=list(tpl.mitre_techniques),
                description=tpl.description,
                sigma_yaml=tpl.sigma_yaml,
                sentinel_kql=kql,
                splunk_spl=spl,
                validated=validated,
                attack_passed=attack_passed,
                attack_total=len(tpl.attack_events),
                benign_passed=benign_passed,
                benign_total=len(tpl.benign_events),
                converter_used=converter,
            )
        )
    return rules


def _flatten_okta_event(ev: Any) -> dict[str, Any]:
    raw = ev.raw if isinstance(getattr(ev, "raw", None), dict) else {}
    outcome = raw.get("outcome") if isinstance(raw.get("outcome"), dict) else {}
    return {
        "eventtype": ev.event_type,
        "eventType": ev.event_type,
        "outcome.result": outcome.get("result", ev.outcome),
        "target.displayName": ev.target_group or ev.target_app or ev.target_email,
        "actor": ev.actor_email,
    }


def _flatten_k8s_event(ev: Any) -> dict[str, Any]:
    summary = ev.request_object_summary or {}
    privileged = summary.get("privileged")
    return {
        "verb": ev.verb,
        "objectRef.resource": ev.resource,
        "objectRef.subresource": ev.subresource,
        "user.username": ev.username,
        "requestObject.privileged": "true" if privileged else "false",
    }


def evaluate_workspace_sigma_hits(okta_logs: list[Any], k8s_logs: list[Any]) -> list[dict[str, Any]]:
    """Run each Sigma rule's selection against the events currently loaded in a workspace."""
    okta_flat = [_flatten_okta_event(e) for e in okta_logs]
    k8s_flat = [_flatten_k8s_event(e) for e in k8s_logs]
    hits: list[dict[str, Any]] = []
    for tpl in RULE_TEMPLATES:
        pool = okta_flat if tpl.layer == "okta" else k8s_flat
        matched = [e for e in pool if evaluate_sigma_yaml(tpl.sigma_yaml, e)]
        subjects = sorted(
            {
                str(e.get("user.username") or e.get("target.displayName") or e.get("actor") or "")
                for e in matched
            }
        )
        hits.append(
            {
                "id": tpl.id,
                "title": tpl.title,
                "layer": tpl.layer,
                "matches": len(matched),
                "subjects": subjects,
            }
        )
    return hits
