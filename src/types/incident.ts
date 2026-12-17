export type IncidentSeverity = 'critical' | 'high' | 'medium' | 'low';

export type IncidentStatus =
  | 'open'
  | 'investigating'
  | 'contained'
  | 'resolved'
  | 'closed';

export type InvestigationStatus =
  | 'pending'
  | 'in_progress'
  | 'completed'
  | 'failed';

export type LogFormatType =
  | 'auto'
  | 'ssh_auth'
  | 'firewall'
  | 'web_access'
  | 'windows_event';

export type RemediationOutcome =
  | 'successful'
  | 'partial'
  | 'failed'
  | 'inconclusive';

export type FindingSource =
  | 'current_evidence'
  | 'log_detection'
  | 'historical_memory'
  | 'ai_hypothesis';

export interface Investigation {
  id: string;
  incident_id: string;
  status: InvestigationStatus;
  summary: string | null;
  analyst_notes: string | null;
  attack_category?: string | null;
  observed_indicators?: string[];
  investigation_steps?: string[];
  root_cause?: string | null;
  confirmed_findings?: string[];
  ai_hypotheses?: string[];
  remediation_performed?: string | null;
  remediation_outcome?: string | null;
  analyst_validated?: boolean;
  hindsight_bank_id?: string | null;
  hindsight_document_id?: string | null;
  hindsight_memory_id: string | null;
  hindsight_operation_id?: string | null;
  memory_retained_at?: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface Incident {
  id: string;
  title: string;
  description: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  source: string;
  detected_at: string;
  created_at: string;
}

export interface IncidentDetail extends Incident {
  investigations: Investigation[];
}

export interface IncidentCreatePayload {
  title: string;
  description: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  source: string;
  detected_at?: string;
}

export interface IncidentListResponse {
  items: Incident[];
  total: number;
}

export interface DeleteIncidentResponse {
  deleted: boolean;
  id: string;
}

export interface HindsightReadiness {
  status: 'not_integrated' | 'disabled' | 'configured' | 'connected' | 'error';
  enabled: boolean;
  ready_for_integration: boolean;
  bank_id?: string;
  note: string;
}

export interface HealthResponse {
  status: 'healthy' | 'degraded';
  service: string;
  environment: string;
  database: 'connected' | 'error';
  hindsight_memory: HindsightReadiness;
  timestamp: string;
}

export interface NormalizedLogEvent {
  id: string;
  incident_id: string;
  event_ref: string;
  log_format: string;
  timestamp: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  port: number | null;
  username: string | null;
  hostname: string | null;
  action: string;
  outcome: string;
  status_code: number | null;
  event_id: string | null;
  sanitized_message: string;
}

export interface DetectionFinding {
  id: string;
  incident_id: string;
  rule_id: string;
  rule_name: string;
  timestamp: string | null;
  source_ip: string | null;
  username: string | null;
  evidence_refs: string[];
  severity: IncidentSeverity;
  confidence: number;
  mitre_technique_id: string | null;
  mitre_tactic: string | null;
  description: string;
}

export interface ExtractedIndicators {
  ip_addresses: string[];
  usernames: string[];
  ports: number[];
  timestamps: string[];
  affected_hosts: string[];
}

export interface LogIngestPayload {
  raw_logs: string;
  log_format: LogFormatType;
  replace_existing?: boolean;
}

export interface LogIngestResponse {
  incident_id: string;
  events_ingested: number;
  detections_triggered: number;
  prompt_injection_patterns_neutralized: number;
  extracted_indicators: ExtractedIndicators;
  events: NormalizedLogEvent[];
  detections: DetectionFinding[];
}

export interface AttributedFinding {
  statement: string;
  source: FindingSource;
  evidence_refs: string[];
}

export interface TimelineEventItem {
  timestamp: string | null;
  event_ref: string;
  source_type: string;
  actor: string | null;
  summary: string;
  outcome: string;
}

export interface HistoricalComparisonItem {
  memory_id: string;
  document_id: string | null;
  historical_summary: string;
  historical_root_cause: string | null;
  historical_remediation: string | null;
  historical_outcome: string | null;
  relevance_explanation: string;
  shared_indicators: string[];
  unique_differences: string[];
  similarity_score: number | null;
}

export interface InvestigationRecommendation {
  title: string;
  category: 'investigation' | 'containment' | 'hardening';
  description: string;
  rationale: string;
  source: FindingSource;
  historical_basis: string | null;
  requires_analyst_approval: boolean;
  is_disruptive: boolean;
}

export interface StructuredInvestigationReport {
  incident_id: string;
  investigation_id: string;
  executive_summary: string;
  attack_category: string;
  indicators: ExtractedIndicators;
  patterns_and_relationships: string[];
  confirmed_evidence: AttributedFinding[];
  ai_hypotheses: AttributedFinding[];
  historical_confirmed_facts: AttributedFinding[];
  investigation_steps: string[];
  proposed_root_cause: string;
  confidence_level: 'high' | 'medium' | 'low';
  confidence_score: number;
  confidence_explanation: string;
  uncertainty_notes: string[];
  historical_comparison: HistoricalComparisonItem[];
  recommendations: InvestigationRecommendation[];
  used_historical_memory: boolean;
  memory_status: 'used' | 'none_found' | 'unavailable' | 'disabled';
  memory_warning: string | null;
  llm_provider: string;
  llm_model: string;
  generated_at: string;
}

export interface InvestigationWorkflow {
  id: string;
  incident_id: string;
  status: InvestigationStatus;
  summary: string | null;
  attack_category: string | null;
  observed_indicators: string[];
  investigation_steps: string[];
  root_cause: string | null;
  confirmed_findings: string[];
  ai_hypotheses: string[];
  remediation_performed: string | null;
  remediation_outcome: string | null;
  analyst_validated: boolean;
  analyst_notes: string | null;
  used_historical_memory: boolean;
  memory_status: string | null;
  memory_warning: string | null;
  confidence_level: string | null;
  confidence_score: number | null;
  confidence_explanation: string | null;
  historical_matches: HistoricalComparisonItem[];
  recommendations: InvestigationRecommendation[];
  event_timeline: TimelineEventItem[];
  detections: DetectionFinding[];
  log_events: NormalizedLogEvent[];
  report: StructuredInvestigationReport | null;
  llm_provider: string | null;
  llm_model: string | null;
  duration_ms: number | null;
  historical_memories_retrieved: number;
  useful_historical_matches: number;
  steps_recommended_count: number;
  steps_reused_from_history: number;
  historical_recommendations_useful: boolean | null;
  recommendations_accepted_count: number | null;
  disruptive_actions_approved: boolean;
  hindsight_bank_id: string | null;
  hindsight_document_id: string | null;
  hindsight_memory_id: string | null;
  hindsight_operation_id: string | null;
  memory_retained_at: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface StartInvestigationPayload {
  raw_logs?: string | null;
  log_format: LogFormatType;
  additional_context?: string | null;
  use_hindsight_memory: boolean;
}

export interface InvestigationValidationPayload {
  attack_category: string;
  root_cause: string;
  confirmed_findings: string[];
  investigation_steps: string[];
  observed_indicators: string[];
  remediation_performed: string;
  remediation_outcome: RemediationOutcome;
  analyst_notes?: string | null;
  historical_recommendations_useful?: boolean | null;
  useful_historical_matches?: number | null;
  recommendations_accepted_count?: number | null;
  disruptive_actions_approved: boolean;
  retain_in_memory: boolean;
  overwrite_memory?: boolean;
}

export interface RemediationOutcomePayload {
  remediation_performed: string;
  remediation_outcome: RemediationOutcome;
  disruptive_actions_approved: boolean;
  analyst_notes?: string | null;
  retain_if_validated?: boolean;
}

export interface RetainIncidentResponse {
  retained: boolean;
  duplicate_prevented: boolean;
  incident_id: string;
  investigation_id: string;
  bank_id: string;
  document_id: string;
  hindsight_memory_id: string | null;
  operation_id: string | null;
  items_count: number;
  retained_at: string | null;
  note: string;
}

export interface ValidationApiResponse {
  investigation: InvestigationWorkflow;
  memory_retention: RetainIncidentResponse | null;
  retention_warning?: string | null;
}

export interface MemoryHealthResponse {
  status: 'disabled' | 'connected' | 'error';
  enabled: boolean;
  configured: boolean;
  reachable: boolean;
  bank_id: string;
  api_version: string | null;
  features: string[];
  note: string;
  checked_at: string;
}

export interface ReflectFactItem {
  id: string | null;
  text: string;
  type: string | null;
  context: string | null;
}

export interface ReflectIncidentsResponse {
  bank_id: string;
  query: string;
  summary: string;
  based_on: ReflectFactItem[];
  generated_at: string;
}

export interface InvestigationMetrics {
  total_investigations: number;
  validated_investigations: number;
  investigations_with_memory: number;
  investigations_without_memory: number;
  avg_duration_ms: number | null;
  avg_duration_with_memory_ms: number | null;
  avg_duration_without_memory_ms: number | null;
  avg_historical_memories_retrieved: number | null;
  historical_memory_relevance_rate: number | null;
  recommendation_acceptance_rate: number | null;
  successful_remediation_rate: number | null;
  avg_steps_reused_from_history: number | null;
}

export interface EvaluationCaseResult {
  case_id: string;
  title: string;
  attack_category: string;
  mode: 'baseline_no_memory' | 'memory_assisted';
  duration_ms: number;
  historical_memories_retrieved: number;
  steps_recommended: number;
  steps_reused_from_history: number;
  detections_triggered: number;
  used_historical_memory: boolean;
}

export interface EvaluationRunResponse {
  dataset_name: string;
  cases_per_mode: number;
  baseline_avg_duration_ms: number;
  memory_assisted_avg_duration_ms: number;
  duration_delta_ms: number;
  baseline_avg_steps_reused: number;
  memory_assisted_avg_steps_reused: number;
  memory_assisted_avg_memories_retrieved: number;
  cases: EvaluationCaseResult[];
  limitations: string[];
  executed_at: string;
}
