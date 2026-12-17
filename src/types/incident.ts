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
  is_demo?: boolean;
  demo_scenario_key?: string | null;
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

export type MemoryRelevanceClass =
  | 'relevant'
  | 'partially_relevant'
  | 'irrelevant';

export interface MemoryQualityFeedbackItem {
  memory_id: string;
  document_id?: string | null;
  classification: MemoryRelevanceClass;
  notes?: string | null;
}

export interface EvidenceValidationSummary {
  validated: boolean;
  total_confirmed_checked: number;
  valid_findings_count: number;
  flagged_or_demoted_count: number;
  rejected_evidence_refs: string[];
  fabricated_indicators_detected: string[];
  traceable_evidence_coverage: number;
  notes: string[];
}

export interface HistoricalComparisonItem {
  memory_id: string;
  document_id: string | null;
  historical_summary: string;
  historical_root_cause: string | null;
  historical_remediation: string | null;
  historical_outcome: string | null;
  retrieval_reason?: string | null;
  relevance_explanation: string;
  shared_indicators: string[];
  unique_differences: string[];
  applicability_assessment?: string | null;
  verification_needed?: string[];
  similarity_score: number | null;
  analyst_classification?: MemoryRelevanceClass | null;
  analyst_feedback_notes?: string | null;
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
  evidence_validation?: EvidenceValidationSummary | null;
  prompt_injection_attempts_count?: number;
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
  memory_feedback?: MemoryQualityFeedbackItem[];
  evidence_validation?: EvidenceValidationSummary | null;
  prompt_injection_attempts_count?: number;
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
  memory_feedback?: MemoryQualityFeedbackItem[];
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

export interface MemoryEffectivenessModeResult {
  mode: 'baseline_no_memory' | 'memory_assisted';
  investigation_id: string;
  duration_ms: number;
  memories_retrieved: number;
  relevant_memories: number;
  steps_recommended: number;
  steps_reused_from_history: number;
  recommendations_accepted: number | null;
  analyst_validated: boolean;
  remediation_outcome: string | null;
  evidence_coverage: number;
  memory_status: string;
  memory_warning: string | null;
  recommendations: InvestigationRecommendation[];
}

export interface MemoryEffectivenessComparisonResponse {
  incident_id: string;
  incident_title: string;
  baseline: MemoryEffectivenessModeResult;
  memory_assisted: MemoryEffectivenessModeResult;
  duration_difference_ms: number;
  steps_reused_difference: number;
  memories_retrieved_difference: number;
  evidence_coverage_difference: number;
  hindsight_status_note: string | null;
  methodology_notes: string[];
  executed_at: string;
}

export interface ConfusionMatrixCounts {
  tp: number;
  fp: number;
  tn: number;
  fn: number;
}

export interface AccuracyEvaluationCaseResult {
  case_id: string;
  label: string;
  expected_malicious: boolean;
  predicted_malicious: boolean;
  expected_severity_band: string;
  actual_max_severity: string;
  false_positive: boolean;
  false_negative: boolean;
  detections_triggered: string[];
  confidence_probability: number;
  explanation: string;
}

export interface AccuracyEvaluationResponse {
  dataset_name: string;
  total_cases: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_count: number;
  false_negative_count: number;
  brier_score: number;
  confusion_matrix: ConfusionMatrixCounts;
  cases: AccuracyEvaluationCaseResult[];
  limitations: string[];
  evaluated_at: string;
}

export interface DemoScenarioSpec {
  key: 'incident_a' | 'incident_b';
  title: string;
  severity: string;
  source: string;
  target_host: string;
  attacker_ip: string;
  target_port: number;
  target_username: string;
  log_format: string;
  sample_logs: string;
  suggested_root_cause: string;
  suggested_remediation: string;
}

export interface DemoStateResponse {
  specs: DemoScenarioSpec[];
  incident_a_id: string | null;
  incident_a_investigation_id: string | null;
  incident_a_validated: boolean;
  incident_a_retained_doc_id: string | null;
  incident_b_id: string | null;
  incident_b_investigation_id: string | null;
  incident_b_used_memory: boolean;
}

export interface DemoIncidentCreateResponse {
  incident: Incident;
  events_ingested: number;
  detections_created: number;
}

export interface DemoResetResponse {
  deleted_demo_incidents: number;
  preserved_operational_incidents: number;
  hindsight_bank_untouched: boolean;
  note: string;
}
