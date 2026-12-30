export interface SourceSyncStatus {
  name: string;
  status: "ok" | "delayed" | "error" | "pending";
  last_success_at: string;
  last_attempt_at: string;
  error: string;
  rate_limited: boolean;
  interval_seconds: number;
}

export interface SyncStatus {
  mode: "live" | "offline";
  overall: "live" | "delayed" | "error" | "syncing" | "offline";
  label: string;
  version: number;
  last_synced_at: string;
  recent_changes: { id: string; at: string }[];
  sources: Record<string, SourceSyncStatus>;
}

export interface WorkspaceOption {
  name: string;
  organization: string;
  live: boolean;
  updated_at: string;
}

export interface Summary {
  organization: string;
  updated_at: string;
  window_minutes: number;
  counts: {
    users: number;
    groups: number;
    clusters: number;
    okta_logs: number;
    k8s_logs: number;
    access_paths: number;
    privileged_users: number;
    privileged_users_without_fido2: number;
    findings: number;
    incidents: number;
    unresolved_incidents?: number;
    resolved_incidents?: number;
    unresolved_findings?: number;
    resolved_findings?: number;
    detections_total: number;
    detections_validated: number;
  };
  mfa_posture: Record<string, number>;
  capabilities: Record<string, number>;
  findings_by_severity: Record<string, number>;
  incidents_by_severity: Record<string, number>;
  unresolved_incidents_by_severity?: Record<string, number>;
  unresolved_findings_by_severity?: Record<string, number>;
  cluster_risk: Record<
    string,
    {
      paths: number;
      privileged_paths: number;
      findings: number;
      incidents: number;
      unresolved_incidents?: number;
      unresolved_findings?: number;
    }
  >;
  audit_chain: { valid: boolean; entries: number; head_hash?: string };
}

export interface OidcConfig {
  app_name: string;
  issuer_url: string;
  groups_claim_name: string;
  groups_claim_filter_type: string;
  groups_claim_filter_value: string;
  id_token_lifetime_minutes: number;
  cluster_targets: string[];
}

export interface AccessPath {
  id: string;
  user_email: string;
  user_name: string;
  user_status: string;
  mfa_posture: string;
  okta_group: string;
  oidc_claim_value: string;
  cluster: string;
  environment: string;
  binding_kind: string;
  binding_name: string;
  namespace: string;
  role_name: string;
  capabilities: string[];
  risk_level: string;
  risk_score: number;
  flags: string[];
  remediation_yaml: string;
  okta_recommendation: string;
}

export interface Verification {
  checked_at: string;
  result: "fixed" | "still_present" | "error";
  message: string;
  checked: { source: string; detail: string }[];
}

export interface PostureFinding {
  id: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  cluster: string;
  subject: string;
  remediation: string;
  remediation_yaml?: string;
  evidence?: Record<string, unknown>;
  status?: string;
  verification?: Partial<Verification>;
}

export interface TimelineEvent {
  layer: string;
  timestamp: string;
  event_type: string;
  actor: string;
  target: string;
  outcome: string;
  ip: string;
  summary: string;
}

export interface Incident {
  id: string;
  rule_id: string;
  title: string;
  severity: string;
  status: string;
  actor_email: string;
  target_email: string;
  cluster: string;
  first_seen: string;
  last_seen: string;
  window_seconds: number;
  mitre_techniques: string[];
  summary: string;
  timeline: TimelineEvent[];
  recommended_actions: string[];
  verification?: Partial<Verification>;
}

export interface DetectionRule {
  id: string;
  title: string;
  layer: string;
  severity: string;
  mitre_techniques: string[];
  description: string;
  sigma_yaml: string;
  sentinel_kql: string;
  splunk_spl: string;
  validated: boolean;
}

export interface AuditEntry {
  timestamp: string;
  action: string;
  details: Record<string, unknown>;
  prev_hash: string;
  hash: string;
}
