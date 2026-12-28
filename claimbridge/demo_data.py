"""Realistic bundled demo workspace (Meridian Cloud) and real-world K8s RBAC benchmark manifests."""

from __future__ import annotations

from typing import Any


def build_meridian_demo_payload() -> dict[str, Any]:
    """Return a rich, realistic Okta + Kubernetes snapshot for Meridian Cloud."""
    users = [
        {
            "id": "00u101",
            "email": "maya.patel@meridiancloud.io",
            "login": "maya.patel@meridiancloud.io",
            "display_name": "Maya Patel",
            "status": "ACTIVE",
            "department": "Platform Engineering",
            "title": "Principal SRE",
            "groups": ["k8s-prod-cluster-admins", "k8s-staging-admins", "engineering-all"],
            "mfa_factors": [
                {"factor_type": "webauthn", "provider": "FIDO", "status": "ACTIVE", "authenticator_name": "YubiKey 5C"},
                {"factor_type": "push", "provider": "OKTA", "status": "ACTIVE", "authenticator_name": "Okta Verify"},
            ],
            "last_login": "2026-12-27T14:12:00Z",
            "is_okta_admin": True,
        },
        {
            "id": "00u102",
            "email": "alex.rivera@meridiancloud.io",
            "login": "alex.rivera@meridiancloud.io",
            "display_name": "Alex Rivera",
            "status": "ACTIVE",
            "department": "Infrastructure",
            "title": "Senior DevOps Engineer",
            "groups": ["k8s-prod-cluster-admins", "k8s-prod-exec", "engineering-all"],
            "mfa_factors": [
                {"factor_type": "push", "provider": "OKTA", "status": "ACTIVE", "authenticator_name": "Okta Verify Push"},
            ],
            "last_login": "2026-12-27T15:01:00Z",
            "is_okta_admin": False,
        },
        {
            "id": "00u103",
            "email": "priya.nair@meridiancloud.io",
            "login": "priya.nair@meridiancloud.io",
            "display_name": "Priya Nair",
            "status": "ACTIVE",
            "department": "Payments",
            "title": "Staff Backend Engineer",
            "groups": ["k8s-prod-exec", "k8s-payments-secrets", "engineering-all"],
            "mfa_factors": [
                {"factor_type": "sms", "provider": "OKTA", "status": "ACTIVE", "authenticator_name": "SMS Authentication"},
            ],
            "last_login": "2026-12-27T13:45:00Z",
            "is_okta_admin": False,
        },
        {
            "id": "00u104",
            "email": "devon.brooks@meridiancloud.io",
            "login": "devon.brooks@meridiancloud.io",
            "display_name": "Devon Brooks",
            "status": "ACTIVE",
            "department": "Data Platform",
            "title": "ML Infrastructure Engineer",
            "groups": ["k8s-prod-secrets-readers", "k8s-staging-admins", "engineering-all"],
            "mfa_factors": [
                {"factor_type": "token:software:totp", "provider": "OKTA", "status": "ACTIVE", "authenticator_name": "Okta Verify TOTP"},
            ],
            "last_login": "2026-12-27T16:10:00Z",
            "is_okta_admin": False,
        },
        {
            "id": "00u105",
            "email": "jordan.kim@meridiancloud.io",
            "login": "jordan.kim@meridiancloud.io",
            "display_name": "Jordan Kim",
            "status": "ACTIVE",
            "department": "Security Engineering",
            "title": "Cloud Security Architect",
            "groups": ["k8s-prod-readonly", "k8s-staging-admins", "security-team"],
            "mfa_factors": [
                {"factor_type": "fido2", "provider": "FIDO", "status": "ACTIVE", "authenticator_name": "Touch ID Passkey"},
            ],
            "last_login": "2026-12-27T15:30:00Z",
            "is_okta_admin": True,
        },
        {
            "id": "00u106",
            "email": "marcus.cole@meridiancloud.io",
            "login": "marcus.cole@meridiancloud.io",
            "display_name": "Marcus Cole",
            "status": "ACTIVE",
            "department": "IT Operations",
            "title": "IAM Administrator",
            "groups": ["okta-helpdesk-admins", "k8s-prod-readonly"],
            "mfa_factors": [
                {"factor_type": "push", "provider": "OKTA", "status": "ACTIVE", "authenticator_name": "Okta Verify Push"},
            ],
            "last_login": "2026-12-27T14:50:00Z",
            "is_okta_admin": True,
        },
        {
            "id": "00u107",
            "email": "tessa.lin@meridiancloud.io",
            "login": "tessa.lin@meridiancloud.io",
            "display_name": "Tessa Lin",
            "status": "SUSPENDED",
            "department": "Contractors",
            "title": "Former K8s Migration Consultant",
            "groups": ["k8s-prod-exec", "engineering-all"],
            "mfa_factors": [
                {"factor_type": "push", "provider": "OKTA", "status": "ACTIVE", "authenticator_name": "Okta Verify Push"},
            ],
            "last_login": "2026-12-26T19:00:00Z",
            "is_okta_admin": False,
        },
        {
            "id": "00u108",
            "email": "omar.hassan@meridiancloud.io",
            "login": "omar.hassan@meridiancloud.io",
            "display_name": "Omar Hassan",
            "status": "DEPROVISIONED",
            "department": "Platform Engineering",
            "title": "Former SRE",
            "groups": ["k8s-staging-admins"],
            "mfa_factors": [],
            "last_login": "2026-11-12T10:15:00Z",
            "is_okta_admin": False,
        },
        {
            "id": "00u109",
            "email": "hannah.cho@meridiancloud.io",
            "login": "hannah.cho@meridiancloud.io",
            "display_name": "Hannah Cho",
            "status": "ACTIVE",
            "department": "Product Engineering",
            "title": "Software Engineer",
            "groups": ["engineering-all", "k8s-prod-readonly"],
            "mfa_factors": [
                {"factor_type": "webauthn", "provider": "FIDO", "status": "ACTIVE", "authenticator_name": "YubiKey 5 Nano"},
            ],
            "last_login": "2026-12-27T11:20:00Z",
            "is_okta_admin": False,
        },
        {
            "id": "00u110",
            "email": "carlos.mendez@meridiancloud.io",
            "login": "carlos.mendez@meridiancloud.io",
            "display_name": "Carlos Mendez",
            "status": "ACTIVE",
            "department": "Release Engineering",
            "title": "CI/CD Engineer",
            "groups": ["k8s-staging-admins", "engineering-all"],
            "mfa_factors": [],
            "last_login": "2026-12-27T12:05:00Z",
            "is_okta_admin": False,
        },
    ]

    groups = [
        {"id": "00g01", "name": "k8s-prod-cluster-admins", "description": "Full production cluster administrators", "members": ["maya.patel@meridiancloud.io", "alex.rivera@meridiancloud.io"]},
        {"id": "00g02", "name": "k8s-prod-exec", "description": "Production pod debugging and exec", "members": ["alex.rivera@meridiancloud.io", "priya.nair@meridiancloud.io", "tessa.lin@meridiancloud.io"]},
        {"id": "00g03", "name": "k8s-payments-secrets", "description": "Payments namespace secrets operators", "members": ["priya.nair@meridiancloud.io"]},
        {"id": "00g04", "name": "k8s-prod-secrets-readers", "description": "Secret inspection for ML pipelines", "members": ["devon.brooks@meridiancloud.io"]},
        {"id": "00g05", "name": "k8s-staging-admins", "description": "Staging cluster administrators", "members": ["maya.patel@meridiancloud.io", "devon.brooks@meridiancloud.io", "jordan.kim@meridiancloud.io", "omar.hassan@meridiancloud.io", "carlos.mendez@meridiancloud.io"]},
        {"id": "00g06", "name": "k8s-prod-readonly", "description": "Read-only observability access", "members": ["jordan.kim@meridiancloud.io", "marcus.cole@meridiancloud.io", "hannah.cho@meridiancloud.io"]},
        {"id": "00g07", "name": "engineering-all", "description": "All engineering staff", "members": ["maya.patel@meridiancloud.io", "alex.rivera@meridiancloud.io", "priya.nair@meridiancloud.io", "devon.brooks@meridiancloud.io", "tessa.lin@meridiancloud.io", "hannah.cho@meridiancloud.io", "carlos.mendez@meridiancloud.io"]},
    ]

    group_rules = [
        {
            "id": "0pr01",
            "name": "Auto-assign Infrastructure to k8s-prod-exec",
            "status": "ACTIVE",
            "expression": 'user.department == "Infrastructure" OR user.title == "Staff Backend Engineer"',
            "target_group_ids": ["00g02"],
            "target_group_names": ["k8s-prod-exec"],
        },
        {
            "id": "0pr02",
            "name": "Auto-assign Engineering to engineering-all",
            "status": "ACTIVE",
            "expression": 'String.stringContains(user.email, "@meridiancloud.io")',
            "target_group_ids": ["00g07"],
            "target_group_names": ["engineering-all"],
        },
    ]

    oidc_configs = [
        {
            "app_name": "Kubernetes Prod OIDC (EKS)",
            "issuer_url": "https://meridiancloud.okta.com/oauth2/ausk8sprod01",
            "auth_server_id": "ausk8sprod01",
            "client_id": "0oa9prod8821",
            "groups_claim_name": "groups",
            "groups_claim_filter_type": "REGEX",
            "groups_claim_filter_value": ".*",
            "access_token_lifetime_minutes": 480,
            "id_token_lifetime_minutes": 480,
            "require_phishing_resistant_mfa": False,
            "cluster_targets": ["prod-us-east-1"],
        },
        {
            "app_name": "Kubernetes Staging OIDC (GKE)",
            "issuer_url": "https://meridiancloud.okta.com/oauth2/ausk8sstg02",
            "auth_server_id": "ausk8sstg02",
            "client_id": "0oa9stg4410",
            "groups_claim_name": "groups",
            "groups_claim_filter_type": "REGEX",
            "groups_claim_filter_value": "^k8s-",
            "access_token_lifetime_minutes": 60,
            "id_token_lifetime_minutes": 60,
            "require_phishing_resistant_mfa": False,
            "cluster_targets": ["staging-us-west-2"],
        },
    ]

    clusters = [
        {
            "cluster_name": "prod-us-east-1",
            "environment": "production",
            "issuer_url": "https://meridiancloud.okta.com/oauth2/ausk8sprod01",
            "client_id": "0oa9prod8821",
            "username_claim": "email",
            "username_prefix": "oidc:",
            "groups_claim": "groups",
            "groups_prefix": "oidc:",
        },
        {
            "cluster_name": "staging-us-west-2",
            "environment": "staging",
            "issuer_url": "https://meridiancloud.okta.com/oauth2/ausk8sstg02",
            "client_id": "0oa9stg4410",
            "username_claim": "email",
            "username_prefix": "oidc:",
            "groups_claim": "groups",
            "groups_prefix": "oidc:",
        },
    ]

    roles = [
        {
            "cluster": "prod-us-east-1",
            "kind": "ClusterRole",
            "name": "cluster-admin",
            "namespace": "",
            "rules": [{"api_groups": ["*"], "resources": ["*"], "verbs": ["*"]}],
        },
        {
            "cluster": "prod-us-east-1",
            "kind": "ClusterRole",
            "name": "prod-pod-debugger",
            "namespace": "",
            "rules": [
                {"api_groups": [""], "resources": ["pods", "pods/log"], "verbs": ["get", "list", "watch"]},
                {"api_groups": [""], "resources": ["pods/exec", "pods/attach"], "verbs": ["create", "get"]},
            ],
        },
        {
            "cluster": "prod-us-east-1",
            "kind": "Role",
            "name": "payments-secrets-admin",
            "namespace": "payments",
            "rules": [
                {"api_groups": [""], "resources": ["secrets"], "verbs": ["get", "list", "watch", "update", "patch"]},
                {"api_groups": [""], "resources": ["pods"], "verbs": ["get", "list", "create"]},
            ],
        },
        {
            "cluster": "prod-us-east-1",
            "kind": "ClusterRole",
            "name": "ml-secrets-reader",
            "namespace": "",
            "rules": [
                {"api_groups": [""], "resources": ["secrets"], "verbs": ["get", "list"]},
            ],
        },
        {
            "cluster": "prod-us-east-1",
            "kind": "ClusterRole",
            "name": "view",
            "namespace": "",
            "rules": [
                {"api_groups": [""], "resources": ["pods", "services", "deployments", "events"], "verbs": ["get", "list", "watch"]},
            ],
        },
        {
            "cluster": "staging-us-west-2",
            "kind": "ClusterRole",
            "name": "cluster-admin",
            "namespace": "",
            "rules": [{"api_groups": ["*"], "resources": ["*"], "verbs": ["*"]}],
        },
    ]

    bindings = [
        {
            "cluster": "prod-us-east-1",
            "kind": "ClusterRoleBinding",
            "name": "okta-prod-cluster-admins",
            "namespace": "",
            "role_ref_kind": "ClusterRole",
            "role_ref_name": "cluster-admin",
            "subjects": [{"kind": "Group", "name": "oidc:k8s-prod-cluster-admins"}],
        },
        {
            "cluster": "prod-us-east-1",
            "kind": "ClusterRoleBinding",
            "name": "okta-prod-pod-exec",
            "namespace": "",
            "role_ref_kind": "ClusterRole",
            "role_ref_name": "prod-pod-debugger",
            "subjects": [{"kind": "Group", "name": "oidc:k8s-prod-exec"}],
        },
        {
            "cluster": "prod-us-east-1",
            "kind": "RoleBinding",
            "name": "okta-payments-secrets",
            "namespace": "payments",
            "role_ref_kind": "Role",
            "role_ref_name": "payments-secrets-admin",
            "subjects": [{"kind": "Group", "name": "oidc:k8s-payments-secrets"}],
        },
        {
            "cluster": "prod-us-east-1",
            "kind": "ClusterRoleBinding",
            "name": "okta-ml-secrets-readers",
            "namespace": "",
            "role_ref_kind": "ClusterRole",
            "role_ref_name": "ml-secrets-reader",
            "subjects": [{"kind": "Group", "name": "oidc:k8s-prod-secrets-readers"}],
        },
        {
            "cluster": "prod-us-east-1",
            "kind": "ClusterRoleBinding",
            "name": "okta-prod-readonly",
            "namespace": "",
            "role_ref_kind": "ClusterRole",
            "role_ref_name": "view",
            "subjects": [{"kind": "Group", "name": "oidc:k8s-prod-readonly"}],
        },
        {
            "cluster": "prod-us-east-1",
            "kind": "ClusterRoleBinding",
            "name": "legacy-contractor-direct-admin",
            "namespace": "",
            "role_ref_kind": "ClusterRole",
            "role_ref_name": "prod-pod-debugger",
            "subjects": [{"kind": "User", "name": "oidc:tessa.lin@meridiancloud.io"}],
        },
        {
            "cluster": "staging-us-west-2",
            "kind": "ClusterRoleBinding",
            "name": "okta-staging-admins",
            "namespace": "",
            "role_ref_kind": "ClusterRole",
            "role_ref_name": "cluster-admin",
            "subjects": [{"kind": "Group", "name": "oidc:k8s-staging-admins"}],
        },
    ]

    # Realistic Okta System Log events (correlated with K8s Audit Log below)
    okta_logs = [
        # Scenario 1: MFA fatigue against Alex Rivera -> rogue group add -> prod pods/exec & secrets list
        {"uuid": "ok-001", "published": "2026-12-27T14:58:10Z", "event_type": "system.push.send_factor_verify_push", "actor_email": "alex.rivera@meridiancloud.io", "target_email": "alex.rivera@meridiancloud.io", "outcome": "SUCCESS", "client_ip": "185.220.101.44", "city": "Frankfurt", "country": "Germany", "display_message": "Send Okta Verify push notification"},
        {"uuid": "ok-002", "published": "2026-12-27T14:58:32Z", "event_type": "user.mfa.okta_verify.deny_push", "actor_email": "alex.rivera@meridiancloud.io", "target_email": "alex.rivera@meridiancloud.io", "outcome": "FAILURE", "client_ip": "185.220.101.44", "city": "Frankfurt", "country": "Germany", "display_message": "User denied Okta Verify push"},
        {"uuid": "ok-003", "published": "2026-12-27T14:58:55Z", "event_type": "system.push.send_factor_verify_push", "actor_email": "alex.rivera@meridiancloud.io", "target_email": "alex.rivera@meridiancloud.io", "outcome": "SUCCESS", "client_ip": "185.220.101.44", "city": "Frankfurt", "country": "Germany", "display_message": "Send Okta Verify push notification"},
        {"uuid": "ok-004", "published": "2026-12-27T14:59:18Z", "event_type": "user.mfa.okta_verify.deny_push", "actor_email": "alex.rivera@meridiancloud.io", "target_email": "alex.rivera@meridiancloud.io", "outcome": "FAILURE", "client_ip": "185.220.101.44", "city": "Frankfurt", "country": "Germany", "display_message": "User denied Okta Verify push"},
        {"uuid": "ok-005", "published": "2026-12-27T14:59:41Z", "event_type": "system.push.send_factor_verify_push", "actor_email": "alex.rivera@meridiancloud.io", "target_email": "alex.rivera@meridiancloud.io", "outcome": "SUCCESS", "client_ip": "185.220.101.44", "city": "Frankfurt", "country": "Germany", "display_message": "Send Okta Verify push notification (approved on 5th prompt)"},
        {"uuid": "ok-006", "published": "2026-12-27T15:01:05Z", "event_type": "group.user_membership.add", "actor_email": "marcus.cole@meridiancloud.io", "target_email": "alex.rivera@meridiancloud.io", "target_group": "k8s-prod-cluster-admins", "outcome": "SUCCESS", "client_ip": "185.220.101.44", "city": "Frankfurt", "country": "Germany", "display_message": "Add user to group k8s-prod-cluster-admins"},

        # Scenario 2: New MFA factor enrolled for Devon Brooks -> immediate secrets read in prod
        {"uuid": "ok-007", "published": "2026-12-27T16:08:00Z", "event_type": "user.mfa.factor.activate", "actor_email": "devon.brooks@meridiancloud.io", "target_email": "devon.brooks@meridiancloud.io", "outcome": "SUCCESS", "client_ip": "91.198.174.192", "city": "Amsterdam", "country": "Netherlands", "display_message": "Activate new Okta Verify TOTP factor"},

        # Scenario 3: OIDC claim filter widened on Kubernetes Prod OIDC -> ClusterRoleBinding patch
        {"uuid": "ok-008", "published": "2026-12-27T16:40:00Z", "event_type": "oauth2.as.claim.update", "actor_email": "marcus.cole@meridiancloud.io", "target_app": "Kubernetes Prod OIDC (EKS)", "outcome": "SUCCESS", "client_ip": "198.51.100.77", "city": "Chicago", "country": "United States", "display_message": "Updated groups claim filter regex to .*"},

        # Scenario 4: Tessa Lin suspended in Okta -> still runs kubectl exec on prod using lingering 480-min OIDC token
        {"uuid": "ok-009", "published": "2026-12-27T17:10:00Z", "event_type": "user.lifecycle.suspend", "actor_email": "maya.patel@meridiancloud.io", "target_email": "tessa.lin@meridiancloud.io", "outcome": "SUCCESS", "client_ip": "10.20.4.12", "city": "Indianapolis", "country": "United States", "display_message": "Suspend Okta user tessa.lin@meridiancloud.io"},

        # Normal benign Okta events
        {"uuid": "ok-010", "published": "2026-12-27T11:20:00Z", "event_type": "user.authentication.sso", "actor_email": "hannah.cho@meridiancloud.io", "target_app": "Kubernetes Prod OIDC (EKS)", "outcome": "SUCCESS", "client_ip": "73.112.44.9", "city": "Indianapolis", "country": "United States", "display_message": "User single sign on to app"},
        {"uuid": "ok-011", "published": "2026-12-27T14:12:00Z", "event_type": "user.authentication.auth_via_mfa", "actor_email": "maya.patel@meridiancloud.io", "target_email": "maya.patel@meridiancloud.io", "outcome": "SUCCESS", "client_ip": "10.20.4.12", "city": "Indianapolis", "country": "United States", "display_message": "Authentication of user via FIDO2 WebAuthn"},
    ]

    k8s_logs = [
        # Correlated with Scenario 1 (Alex Rivera)
        {"audit_id": "k8s-001", "timestamp": "2026-12-27T15:04:12Z", "cluster": "prod-us-east-1", "username": "oidc:alex.rivera@meridiancloud.io", "groups": ["oidc:k8s-prod-cluster-admins", "oidc:k8s-prod-exec"], "verb": "create", "resource": "pods", "subresource": "exec", "namespace": "payments", "object_name": "checkout-api-7f8d9c-x2p9q", "response_code": 101, "source_ip": "185.220.101.44", "user_agent": "kubectl/v1.31.2"},
        {"audit_id": "k8s-002", "timestamp": "2026-12-27T15:05:40Z", "cluster": "prod-us-east-1", "username": "oidc:alex.rivera@meridiancloud.io", "groups": ["oidc:k8s-prod-cluster-admins"], "verb": "list", "resource": "secrets", "subresource": "", "namespace": "payments", "object_name": "", "response_code": 200, "source_ip": "185.220.101.44", "user_agent": "kubectl/v1.31.2"},
        {"audit_id": "k8s-003", "timestamp": "2026-12-27T15:07:15Z", "cluster": "prod-us-east-1", "username": "oidc:alex.rivera@meridiancloud.io", "groups": ["oidc:k8s-prod-cluster-admins"], "verb": "create", "resource": "pods", "subresource": "", "namespace": "kube-system", "object_name": "diag-host-shell", "response_code": 201, "source_ip": "185.220.101.44", "user_agent": "kubectl/v1.31.2", "request_object_summary": {"kind": "Pod", "privileged": True, "hostPID": True}},

        # Correlated with Scenario 2 (Devon Brooks)
        {"audit_id": "k8s-004", "timestamp": "2026-12-27T16:12:30Z", "cluster": "prod-us-east-1", "username": "oidc:devon.brooks@meridiancloud.io", "groups": ["oidc:k8s-prod-secrets-readers"], "verb": "list", "resource": "secrets", "subresource": "", "namespace": "ml-inference", "object_name": "", "response_code": 200, "source_ip": "91.198.174.192", "user_agent": "kubectl/v1.30.4"},
        {"audit_id": "k8s-005", "timestamp": "2026-12-27T16:13:05Z", "cluster": "prod-us-east-1", "username": "oidc:devon.brooks@meridiancloud.io", "groups": ["oidc:k8s-prod-secrets-readers"], "verb": "get", "resource": "secrets", "subresource": "", "namespace": "ml-inference", "object_name": "openai-prod-credentials", "response_code": 200, "source_ip": "91.198.174.192", "user_agent": "kubectl/v1.30.4"},

        # Correlated with Scenario 3 (OIDC claim update -> ClusterRoleBinding patch)
        {"audit_id": "k8s-006", "timestamp": "2026-12-27T16:46:20Z", "cluster": "prod-us-east-1", "username": "oidc:marcus.cole@meridiancloud.io", "groups": ["oidc:k8s-prod-readonly", "oidc:engineering-all"], "verb": "patch", "resource": "clusterrolebindings", "subresource": "", "namespace": "", "object_name": "okta-prod-cluster-admins", "response_code": 200, "source_ip": "198.51.100.77", "user_agent": "kubectl/v1.31.1"},

        # Correlated with Scenario 4 (Suspended Tessa Lin still active in K8s)
        {"audit_id": "k8s-007", "timestamp": "2026-12-27T17:24:18Z", "cluster": "prod-us-east-1", "username": "oidc:tessa.lin@meridiancloud.io", "groups": ["oidc:k8s-prod-exec"], "verb": "create", "resource": "pods", "subresource": "exec", "namespace": "payments", "object_name": "ledger-worker-5c4b-9km2t", "response_code": 101, "source_ip": "203.0.113.55", "user_agent": "kubectl/v1.29.8"},

        # Benign everyday K8s audit events
        {"audit_id": "k8s-008", "timestamp": "2026-12-27T11:25:10Z", "cluster": "prod-us-east-1", "username": "oidc:hannah.cho@meridiancloud.io", "groups": ["oidc:k8s-prod-readonly"], "verb": "list", "resource": "pods", "subresource": "", "namespace": "app-prod", "object_name": "", "response_code": 200, "source_ip": "73.112.44.9", "user_agent": "kubectl/v1.31.2"},
        {"audit_id": "k8s-009", "timestamp": "2026-12-27T14:15:00Z", "cluster": "prod-us-east-1", "username": "oidc:maya.patel@meridiancloud.io", "groups": ["oidc:k8s-prod-cluster-admins"], "verb": "get", "resource": "deployments", "subresource": "", "namespace": "payments", "object_name": "checkout-api", "response_code": 200, "source_ip": "10.20.4.12", "user_agent": "kubectl/v1.31.2"},
    ]

    return {
        "organization": "Meridian Cloud",
        "okta": {
            "users": users,
            "groups": groups,
            "group_rules": group_rules,
            "oidc_configs": oidc_configs,
            "logs": okta_logs,
        },
        "kubernetes": {
            "clusters": clusters,
            "roles": roles,
            "bindings": bindings,
            "audit_logs": k8s_logs,
        },
    }
