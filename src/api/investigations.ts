import {apiRequest} from './client';
import type {
  AccuracyEvaluationResponse,
  DemoIncidentCreateResponse,
  DemoResetResponse,
  DemoStateResponse,
  EvaluationRunResponse,
  HistoricalComparisonItem,
  InvestigationMetrics,
  InvestigationWorkflow,
  InvestigationValidationPayload,
  LogIngestPayload,
  LogIngestResponse,
  MemoryEffectivenessComparisonResponse,
  MemoryHealthResponse,
  ReflectIncidentsResponse,
  RemediationOutcomePayload,
  StartInvestigationPayload,
  StructuredInvestigationReport,
  ValidationApiResponse,
} from '../types/incident';

export function ingestIncidentLogs(
  incidentId: string,
  payload: LogIngestPayload,
): Promise<LogIngestResponse> {
  return apiRequest<LogIngestResponse>(
    `/api/logs/incidents/${encodeURIComponent(incidentId)}/ingest`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
  );
}

export function fetchIncidentLogs(incidentId: string): Promise<LogIngestResponse> {
  return apiRequest<LogIngestResponse>(
    `/api/logs/incidents/${encodeURIComponent(incidentId)}`,
  );
}

export function startInvestigation(
  incidentId: string,
  payload: StartInvestigationPayload,
): Promise<InvestigationWorkflow> {
  return apiRequest<InvestigationWorkflow>(
    `/api/investigations/incidents/${encodeURIComponent(incidentId)}/start`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
  );
}

export function fetchInvestigation(
  investigationId: string,
): Promise<InvestigationWorkflow> {
  return apiRequest<InvestigationWorkflow>(
    `/api/investigations/${encodeURIComponent(investigationId)}`,
  );
}

export function fetchInvestigationReport(
  investigationId: string,
): Promise<StructuredInvestigationReport> {
  return apiRequest<StructuredInvestigationReport>(
    `/api/investigations/${encodeURIComponent(investigationId)}/report`,
  );
}

export function fetchInvestigationMemories(
  investigationId: string,
): Promise<HistoricalComparisonItem[]> {
  return apiRequest<HistoricalComparisonItem[]>(
    `/api/investigations/${encodeURIComponent(investigationId)}/memories`,
  );
}

export function validateInvestigation(
  investigationId: string,
  payload: InvestigationValidationPayload,
): Promise<ValidationApiResponse> {
  return apiRequest<ValidationApiResponse>(
    `/api/investigations/${encodeURIComponent(investigationId)}/validate`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
  );
}

export function recordRemediationOutcome(
  investigationId: string,
  payload: RemediationOutcomePayload,
): Promise<ValidationApiResponse> {
  return apiRequest<ValidationApiResponse>(
    `/api/investigations/${encodeURIComponent(investigationId)}/remediation`,
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
  );
}

export function fetchMemoryHealth(): Promise<MemoryHealthResponse> {
  return apiRequest<MemoryHealthResponse>('/api/memory/health');
}

export function reflectOnMemories(payload: {
  query: string;
  incident_id?: string;
  context?: string;
  budget?: 'low' | 'mid' | 'high';
}): Promise<ReflectIncidentsResponse> {
  return apiRequest<ReflectIncidentsResponse>('/api/memory/reflect', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function fetchInvestigationMetrics(): Promise<InvestigationMetrics> {
  return apiRequest<InvestigationMetrics>('/api/metrics/investigations');
}

export function runBaselineVsMemoryEvaluation(): Promise<EvaluationRunResponse> {
  return apiRequest<EvaluationRunResponse>('/api/metrics/evaluations/run', {
    method: 'POST',
  });
}

export function runIncidentMemoryEffectiveness(
  incidentId: string,
): Promise<MemoryEffectivenessComparisonResponse> {
  return apiRequest<MemoryEffectivenessComparisonResponse>(
    `/api/metrics/memory-effectiveness/${encodeURIComponent(incidentId)}`,
    {method: 'POST'},
  );
}

export function fetchAccuracyEvaluation(): Promise<AccuracyEvaluationResponse> {
  return apiRequest<AccuracyEvaluationResponse>(
    '/api/metrics/accuracy-evaluation',
  );
}

export function fetchDemoState(): Promise<DemoStateResponse> {
  return apiRequest<DemoStateResponse>('/api/demo/state');
}

export function createDemoIncident(
  scenarioKey: 'incident_a' | 'incident_b',
): Promise<DemoIncidentCreateResponse> {
  return apiRequest<DemoIncidentCreateResponse>(
    `/api/demo/incidents/${scenarioKey}`,
    {method: 'POST'},
  );
}

export function resetDemoScenario(): Promise<DemoResetResponse> {
  return apiRequest<DemoResetResponse>('/api/demo/reset', {
    method: 'POST',
  });
}
