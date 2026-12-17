// Types mirroring the actual backend contracts (trace_soc/schema.py, docs/api_contracts.md)

export interface NormalizedEvent {
  event_uid: string
  event_time_utc: string
  original_timestamp: string
  ingested_at_utc: string
  source: 'collector' | 'upload' | 'wazuh'
  host: string
  channel: string
  provider: string | null
  event_id: number
  record_id: number
  data: Record<string, unknown>
  raw_sha256: string
  truncated: boolean
  raw: string
  logon_type: number | null
  sid: string | null
  ingest_batch_id: string | null
}

export interface CompactEvent {
  event_uid: string
  event_time_utc: string
  ingested_at_utc: string
  source: 'collector' | 'upload' | 'wazuh'
  host: string
  channel: string
  provider: string | null
  event_id: number
  record_id: number
  sid: string | null
  logon_type: number | null
  truncated: boolean
  ingest_batch_id: string | null
  short_description: string
  user: string | null
  process: string | null
  parent_process: string | null
  network_summary: string | null
  domain: string | null
  file_hash: string | null
  data_preview: Record<string, unknown>
}

export interface CompactEventSearchResponse {
  events: CompactEvent[]
  next_cursor: string | null
  total_matching: number
  total_stored: number
}

export interface EventSearchResponse {
  events: NormalizedEvent[]
  next_cursor: string | null
  total_matching: number
}

export interface DetectionFinding {
  alert_uid: string
  rule_id: string
  title: string
  severity: 'informational' | 'low' | 'medium' | 'high' | 'critical'
  confidence: number
  description: string
  host: string
  first_seen_utc: string
  last_seen_utc: string
  event_uids: string[]
  tags: string[]
  correlation: boolean
}

export interface EvaluationCoverage {
  window_start_utc: string
  window_end_utc: string
  total_eligible_events: number
  evaluated_events: number
  skipped_events: number
  truncated: boolean
  rules_loaded: number
  rules_executed: number
  rule_ids_executed: string[]
  applicable_rule_ids: string[]
  applicable_rules_count: number
  matches: number
  execution_status: 'complete' | 'incomplete' | 'failed'
  observed_channels: string[]
  configured_channels: string[]
  channels_without_events: string[]
  unavailable_channels: string[]
  collector_statuses: { collector_id: string; host: string; status: string; last_seen_utc: string; last_error: string | null; lag_events: number }[]
  evaluation_latency_ms: number
}

export interface FindingEvidenceItem {
  event_uid: string
  event_id: number
  record_id?: number
  event_time_utc: string
  host: string
  provider: string | null
  channel: string
  sid?: string | null
  user?: string | null
  process?: string | null
  parent_process?: string | null
  command_line?: string | null
  network_summary?: string | null
  source_ip?: string | null
  destination_ip?: string | null
  destination_port?: string | null
  domain?: string | null
  file_path?: string | null
  hashes?: { algorithm: string; value: string; label: string }[]
  registry_key?: string | null
  short_description?: string
}

export interface FindingItem {
  finding: DetectionFinding
  status: string
  verdict?: string
  related_user: string | null
  related_process: string | null
  evidence: FindingEvidenceItem[]
  recommendations: string[]
  plain_title?: string
  what_happened?: string
  why_it_matters?: string
  affected_system?: { host?: string; user?: string | null; process?: string | null; users?: string[]; processes?: string[] }
  confidence_explanation?: string
  recommended_next_step?: string
  mitre_techniques?: string[]
  correlation_refs?: string[]
  related_finding_uids?: string[]
}

export interface FindingPage {
  items: FindingItem[]
  total_matching: number
  next_cursor: string | null
  evaluation: EvaluationCoverage
}

export interface AlertItem extends DetectionFinding {
  status: 'new' | 'acknowledged' | 'investigating' | 'resolved' | 'escalated'
  verdict: 'unreviewed' | 'true_positive' | 'false_positive'
  history: { status?: string; verdict?: string; at_utc: string; actor: string }[]
}

export interface ThreatCaseItem {
  case_id: string
  classification: string
  severity: string
  confidence: number
  host: string
  status: 'open' | 'investigating' | 'contained' | 'resolved' | 'closed'
  alert_ids: string[]
  evidence_event_uids: string[]
  first_seen_utc: string
  last_seen_utc: string
  notes: { text: string; at_utc: string; actor: string }[]
  history: { status: string; at_utc: string; actor: string }[]
  mitre: string[]
}

export interface DetectionAnalyticsResponse {
  evaluation: EvaluationCoverage
  severity_counts: Record<string, number>
  rule_matches: Record<string, number>
  events_per_second: number
  correlated_findings: number
  rules: { rule_id: string; title: string; type: string }[]
  alert_counts_by_status: Record<string, number>
  case_counts_by_status: Record<string, number>
  alert_case_trends: { bucket_utc: string; alerts: number; cases: number }[]
  alert_feedback_counts: { unreviewed: number; true_positive: number; false_positive: number }
  false_positive_feedback: 'not_implemented' | 'available'
}

export interface ReportSummary {
  report_id: string
  report_type: string
  title: string
  created_at_utc: string
  start_time_utc: string
  end_time_utc: string
  evidence_count: number
  findings_count: number
  host?: string | null
}

export interface AttackGraphNode {
  id: string
  label: string
  type: 'user' | 'process' | 'file' | 'hash' | 'registry' | 'network' | 'remote_host' | 'host' | 'domain' | 'alert' | 'incident' | 'event'
  state: 'observed' | 'suspicious' | 'confirmed' | 'unknown'
  first_seen_utc: string
  last_seen_utc: string
  evidence_event_uids: string[]
  metadata: Record<string, string>
}

export interface AttackGraphEdge {
  id: string
  source: string
  target: string
  label: string
  timestamp_utc: string
  state: 'observed' | 'suspicious' | 'confirmed' | 'unknown'
  origin: 'directly_observed' | 'deterministic_rule_match' | 'deterministic_correlation' | 'ai_inferred'
  explanation?: string
  evidence_event_uids: string[]
}

export interface AttackGraphData {
  nodes: AttackGraphNode[]
  edges: AttackGraphEdge[]
  total_nodes_available?: number
  events_used: number
  truncated: boolean
  relationship_policy: string
  evaluation: EvaluationCoverage
}

export interface AttackGraphEvidenceResponse {
  events: CompactEvent[]
  related_alerts: { alert_uid: string; title: string; severity: string; status: string; rule_id: string }[]
  related_cases: { case_id: string; classification: string; severity: string; status: string }[]
  fallback_notice?: string
}

export interface FilterChip {
  key: string
  label: string
  value: string
  exact: boolean
}

export interface SearchParseResponse {
  raw_query: string
  module: string
  filters: Record<string, unknown>
  chips: FilterChip[]
  notes: string[]
  ambiguities: string[]
}

export interface SearchSuggestionItem {
  value: string
  label: string
  category: string
  insert_text: string
}

export interface SearchSuggestionsResponse {
  module: string
  facets: Record<string, unknown>
  suggestions: SearchSuggestionItem[]
  hints: string[]
}

export interface AssistantContext {
  generated_at_utc: string
  page: string
  event_count: number | null
  alert_count: number | null
  finding_count: number | null
  open_case_count: number | null
  collector_count: number | null
  online_collector_count: number | null
  latest_event_time_utc: string | null
  backend_status: string
  telemetry_notes: string[]
  message: string
  actions: string[]
}

export interface AssistantEvidence {
  event_uid: string
  event_id: number
  event_time_utc: string
  host: string
  channel: string
  provider: string | null
  summary: string
}

export interface AssistantResponse {
  mode: 'deterministic_evidence' | 'ai_assisted_evidence'
  provider_configured: boolean
  ai_status: string
  ai_analysis: {
    schema_version: '1.0'
    summary: string
    severity: string
    confidence: number
    evidence_refs: string[]
    hypotheses: string[]
    next_steps: string[]
    uncertainty: string[]
    suspicious_behaviors: string[]
    related_entities: string[]
    timeline: string[]
    attack_patterns: string[]
    mitre_mappings: string[]
    investigation_recommendations: string[]
    containment_recommendations: string[]
    data_coverage: string[]
  } | null
  summary: string
  severity: string
  confidence: number
  evidence: AssistantEvidence[]
  findings: DetectionFinding[]
  uncertainty: string[]
  evaluation: {
    total_eligible_events: number
    evaluated_events: number
    skipped_events: number
    truncated: boolean
    rules_loaded: number
    rules_executed: number
    applicable_rules: string[]
    applicable_rules_count: number
    findings_total: number
    findings_returned: number
    evidence_available: number
    evidence_used: number
    ai_context_limit: number
    ai_context_evidence_used: number
    latency_ms: number
  }
  generated_at_utc: string
}

export interface AssistantStatus {
  provider: string
  configured: boolean
  model: string | null
  mode: string
}

export interface EventChannelCount {
  channel: string
  count: number
}

export interface EventIdCount {
  event_id: number
  count: number
}

export interface EventHostCount {
  host: string
  count: number
}

export interface EventTimeBucket {
  bucket_utc: string
  count: number
}

export interface EventSummaryResponse {
  total_events: number
  recent_15m_events: number
  recent_1h_events: number
  quarantined_count: number
  latest_event_time_utc: string | null
  latest_ingested_at_utc: string | null
  channels: EventChannelCount[]
  top_event_ids: EventIdCount[]
  active_hosts: EventHostCount[]
  hourly_volume: EventTimeBucket[]
}

export interface HealthResponse {
  status: string
  ready?: boolean
  version: string
  database: string
  wal_mode: boolean
  migration_version?: string | null
  collector_auth_configured?: boolean
  ingest_available?: boolean
  sse_available?: boolean
}

export interface ChannelCheckpointStatus {
  channel: string
  last_record_id: number
  latest_channel_record_id: number | null
  lag_events: number | null
  last_poll_utc: string | null
}

export interface CollectorResourceUsage {
  cpu_time_seconds: number | null
  working_set_mb: number | null
  private_memory_mb: number | null
  uptime_seconds: number | null
  events_sent_session: number | null
  last_successful_tx_utc: string | null
  process_priority: string | null
}

export interface CollectorNotice {
  notice_uid: string
  collector_id: string
  host: string
  channel: string
  notice_type: string
  previous_checkpoint: number | null
  observed_record_id: number | null
  reason: string
  details: string | null
  noticed_at_utc: string
  received_at_utc: string
}

export interface CollectorStatus {
  collector_id: string
  host: string
  status: string
  collector_version: string
  last_seen_utc: string
  lag_seconds: number
  total_lag_events: number
  channels: ChannelCheckpointStatus[]
  last_error: string | null
  resource_usage?: CollectorResourceUsage | null
  recent_notices: CollectorNotice[]
}

export interface QuarantinedEvent {
  quarantine_uid: string
  batch_id: string
  collector_id: string
  channel_hint: string
  record_id_hint: number
  raw_payload: string
  raw_sha256: string
  error_code: string
  error_detail: string
  quarantined_at_utc: string
  status: 'quarantined' | 'resolved' | 'discarded'
}
