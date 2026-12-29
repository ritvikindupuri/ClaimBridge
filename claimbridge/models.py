"""Core data models for ClaimBridge."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class OktaMfaFactor:
    factor_type: str  # webauthn, fido2, push, sms, call, token:software:totp, email
    provider: str = "OKTA"
    status: str = "ACTIVE"
    authenticator_name: str = ""

    @property
    def is_phishing_resistant(self) -> bool:
        return self.status.upper() == "ACTIVE" and self.factor_type.lower() in {
            "webauthn",
            "fido2",
            "smart_card_idp",
            "signed_nonce",
        }


@dataclass
class OktaUser:
    id: str
    email: str
    login: str
    display_name: str
    status: str = "ACTIVE"  # ACTIVE, SUSPENDED, DEPROVISIONED, STAGED, LOCKED_OUT
    department: str = ""
    title: str = ""
    groups: list[str] = field(default_factory=list)
    mfa_factors: list[OktaMfaFactor] = field(default_factory=list)
    last_login: str = ""
    is_okta_admin: bool = False

    @property
    def has_phishing_resistant_mfa(self) -> bool:
        return any(f.is_phishing_resistant for f in self.mfa_factors)

    @property
    def active_factor_types(self) -> list[str]:
        return sorted({f.factor_type for f in self.mfa_factors if f.status.upper() == "ACTIVE"})

    @property
    def mfa_posture(self) -> str:
        active = self.active_factor_types
        if not active:
            return "none"
        if self.has_phishing_resistant_mfa:
            return "phishing_resistant"
        if "push" in active or "token:software:totp" in active:
            return "push_or_totp"
        return "weak_sms_or_email"


@dataclass
class OktaGroup:
    id: str
    name: str
    description: str = ""
    group_type: str = "OKTA_GROUP"
    members: list[str] = field(default_factory=list)  # user emails or IDs


@dataclass
class OktaGroupRule:
    id: str
    name: str
    status: str = "ACTIVE"
    expression: str = ""
    target_group_ids: list[str] = field(default_factory=list)
    target_group_names: list[str] = field(default_factory=list)


@dataclass
class OktaOidcConfig:
    app_name: str
    issuer_url: str
    auth_server_id: str = "default"
    client_id: str = ""
    groups_claim_name: str = "groups"
    groups_claim_filter_type: str = "REGEX"  # REGEX, STARTS_WITH, EQUALS, CONTAINS
    groups_claim_filter_value: str = ".*"
    access_token_lifetime_minutes: int = 60
    id_token_lifetime_minutes: int = 60
    require_phishing_resistant_mfa: bool = False
    cluster_targets: list[str] = field(default_factory=list)


@dataclass
class OktaLogEvent:
    uuid: str
    published: str
    event_type: str
    actor_email: str
    actor_name: str = ""
    target_email: str = ""
    target_group: str = ""
    target_app: str = ""
    outcome: str = "SUCCESS"
    client_ip: str = ""
    city: str = ""
    country: str = ""
    display_message: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class K8sOidcClusterConfig:
    cluster_name: str
    environment: str = "production"  # production, staging, dev
    issuer_url: str = ""
    client_id: str = ""
    username_claim: str = "email"
    username_prefix: str = "oidc:"
    groups_claim: str = "groups"
    groups_prefix: str = "oidc:"


@dataclass
class K8sPolicyRule:
    api_groups: list[str] = field(default_factory=list)
    resources: list[str] = field(default_factory=list)
    verbs: list[str] = field(default_factory=list)
    resource_names: list[str] = field(default_factory=list)


@dataclass
class K8sRole:
    cluster: str
    kind: str  # ClusterRole or Role
    name: str
    namespace: str = ""
    rules: list[K8sPolicyRule] = field(default_factory=list)


@dataclass
class K8sSubject:
    kind: str  # Group, User, ServiceAccount
    name: str
    namespace: str = ""


@dataclass
class K8sRoleBinding:
    cluster: str
    kind: str  # ClusterRoleBinding or RoleBinding
    name: str
    namespace: str = ""
    role_ref_kind: str = "ClusterRole"
    role_ref_name: str = ""
    subjects: list[K8sSubject] = field(default_factory=list)


@dataclass
class K8sAuditEvent:
    audit_id: str
    timestamp: str
    cluster: str
    username: str
    groups: list[str] = field(default_factory=list)
    verb: str = ""
    resource: str = ""
    subresource: str = ""
    namespace: str = ""
    object_name: str = ""
    response_code: int = 200
    source_ip: str = ""
    user_agent: str = ""
    request_object_summary: dict[str, Any] = field(default_factory=dict)


@dataclass
class AccessPath:
    id: str
    user_email: str
    user_name: str
    user_status: str
    mfa_posture: str
    okta_group: str
    group_rule: str
    oidc_app: str
    oidc_claim_value: str
    cluster: str
    environment: str
    binding_kind: str
    binding_name: str
    namespace: str
    role_kind: str
    role_name: str
    capabilities: list[str] = field(default_factory=list)
    risk_level: str = "medium"  # critical, high, medium, low
    risk_score: int = 50
    flags: list[str] = field(default_factory=list)
    remediation_yaml: str = ""
    okta_recommendation: str = ""


@dataclass
class PostureFinding:
    id: str
    category: str  # mfa_gap, stale_access, broad_oidc_claim, excessive_privilege, token_lifetime
    severity: str  # critical, high, medium, low
    title: str
    description: str
    cluster: str = ""
    subject: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    remediation: str = ""
    remediation_yaml: str = ""
    status: str = "open"  # open, resolved after a live verification
    verification: dict[str, Any] = field(default_factory=dict)


@dataclass
class CorrelatedIncident:
    id: str
    rule_id: str
    title: str
    severity: str  # critical, high, medium, low
    status: str = "open"  # open, acknowledged, resolved
    actor_email: str = ""
    target_email: str = ""
    cluster: str = ""
    first_seen: str = ""
    last_seen: str = ""
    window_seconds: int = 0
    mitre_techniques: list[str] = field(default_factory=list)
    summary: str = ""
    timeline: list[dict[str, Any]] = field(default_factory=list)
    recommended_actions: list[str] = field(default_factory=list)
    verification: dict[str, Any] = field(default_factory=dict)


@dataclass
class DetectionRule:
    id: str
    title: str
    layer: str  # okta, kubernetes, cross_layer
    severity: str
    mitre_techniques: list[str] = field(default_factory=list)
    description: str = ""
    sigma_yaml: str = ""
    sentinel_kql: str = ""
    splunk_spl: str = ""
    validated: bool = False
    attack_passed: int = 0
    attack_total: int = 0
    benign_passed: int = 0
    benign_total: int = 0
    converter_used: str = "builtin"


def to_dict(obj: Any) -> Any:
    if hasattr(obj, "__dataclass_fields__"):
        return asdict(obj)
    if isinstance(obj, list):
        return [to_dict(x) for x in obj]
    if isinstance(obj, dict):
        return {k: to_dict(v) for k, v in obj.items()}
    return obj
