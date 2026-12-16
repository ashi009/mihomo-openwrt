export interface ConfigSummary {
  name: string;
  path: string;
}

export interface AuditSummary {
  total_rules: number;
  total_providers: number;
  domain_providers: number;
  ipcidr_providers: number;
  classical_providers: number;
  shadowing_pairs: number;
  shadowed_entries: number;
  dns_bypass_blocked: number;
  non_mrs_providers: number;
}

export interface ShadowFinding {
  earlier_index: number;
  earlier_rule: string;
  earlier_target: string;
  earlier_final: string;
  later_index: number;
  later_rule: string;
  later_target: string;
  later_final: string;
  count: number;
  samples: string[];
}

export interface DNSBypassAudit {
  enabled: boolean;
  barrier_index: number;
  barrier_rule?: string;
  barrier_behavior?: string;
  blocked_direct_rules?: string[];
}

export interface ProviderMRSStatus {
  name: string;
  total_rules: number;
  classification: string;
  type_counts: Record<string, number>;
  unsupported_samples?: string[];
}

export interface AuditReport {
  summary: AuditSummary;
  shadowing?: ShadowFinding[];
  dns_bypass?: DNSBypassAudit;
  non_mrs?: ProviderMRSStatus[];
}

export interface ConfigMetrics {
  rule_count: number;
  provider_count: number;
  domain_providers: number;
  ipcidr_providers: number;
  classical_providers: number;
  dns_bypass_barrier?: string;
}

export interface TransitionBucket {
  from: string;
  to: string;
  count: number;
  samples: string[];
}

export interface DiffSlice {
  total_probes: number;
  unchanged_probes: number;
  route_changes?: TransitionBucket[];
  dns_bypass_changes?: TransitionBucket[];
  dns_policy_changes?: TransitionBucket[];
}

export interface DiffReport {
  metrics_a: ConfigMetrics;
  metrics_b: ConfigMetrics;
  total_probes: number;
  unchanged_probes: number;
  route_changes?: TransitionBucket[];
  dns_bypass_changes?: TransitionBucket[];
  dns_policy_changes?: TransitionBucket[];
  baseline_diff?: DiffSlice;
}

export interface Query {
  host: string;
  ip?: string;
  port?: number;
  network?: string;
  select_overrides?: Record<string, string>;
}

export interface MatchInfo {
  index: number;
  rule: string;
  rule_type: string;
  provider?: string;
  entry?: string;
  target: string;
}

export interface Result {
  query: Query;
  matched: boolean;
  match?: MatchInfo;
  target_chain?: string[];
  final_outbound?: string;
  all_matches?: MatchInfo[];
  dns_bypass_enabled: boolean;
  dns_bypass_direct: boolean;
  dns_bypass_decided: boolean;
  dns_bypass_barrier?: string;
  dns_policy?: string;
  dns_servers?: string[];
}

export interface Assertion {
  name: string;
  host: string;
  ip?: string;
  port?: number;
  network?: string;
  select?: Record<string, string>;
  expect_target?: string;
  expect_final?: string;
  expect_provider?: string;
  expect_dns_bypass_direct?: boolean;
  expect_dns_bypass_decided?: boolean;
  expect_dns_policy?: string;
}

export interface AssertionFailure {
  name: string;
  host: string;
  field: string;
  want: string;
  got: string;
}

export interface AssertionStatus {
  assertion: Assertion;
  passed: boolean;
  failures?: AssertionFailure[];
  result: Result;
}

export interface ManifestSource {
  name: string;
  url: string;
  format?: string;
  intent?: string;
}

export interface ManifestSet {
  name: string;
  behavior: string;
  intent?: string;
  inputs?: string[];
  inline?: string[];
  excludes?: string[];
  exclude_inline?: string[];
  file?: string;
  bytes?: number;
  sha256?: string;
  count?: number;
  pruned_or_merged?: number;
  dropped_counts?: Record<string, number>;
}

export interface ManifestView {
  generated_at?: string;
  sources?: ManifestSource[];
  sets?: ManifestSet[];
}

export interface OverviewResponse {
  config_a?: ConfigSummary;
  config_b: ConfigSummary;
  audit_a?: AuditReport;
  audit_b: AuditReport;
  diff?: DiffReport;
  manifest?: ManifestView;
  assertions?: AssertionStatus[];
}

export interface SimRequest {
  host: string;
  ip?: string;
  port?: number;
  network?: string;
  all?: boolean;
  select?: Record<string, string>;
}

export interface SimResponse {
  a?: Result;
  b: Result;
}
