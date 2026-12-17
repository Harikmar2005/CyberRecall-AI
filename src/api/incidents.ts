import {apiRequest} from './client';
import type {
  DeleteIncidentResponse,
  HealthResponse,
  Incident,
  IncidentCreatePayload,
  IncidentDetail,
  IncidentListResponse,
  IncidentSeverity,
  IncidentStatus,
} from '../types/incident';

export interface IncidentFilterParams {
  severity?: IncidentSeverity | 'all';
  status?: IncidentStatus | 'all';
  search?: string;
}

export function fetchHealth(): Promise<HealthResponse> {
  return apiRequest<HealthResponse>('/api/health');
}

export function listIncidents(
  filters: IncidentFilterParams = {},
): Promise<IncidentListResponse> {
  const params = new URLSearchParams();
  if (filters.severity && filters.severity !== 'all') {
    params.set('severity', filters.severity);
  }
  if (filters.status && filters.status !== 'all') {
    params.set('status', filters.status);
  }
  if (filters.search?.trim()) {
    params.set('search', filters.search.trim());
  }

  const query = params.toString();
  return apiRequest<IncidentListResponse>(
    `/api/incidents${query ? `?${query}` : ''}`,
  );
}

export function createIncident(
  payload: IncidentCreatePayload,
): Promise<Incident> {
  return apiRequest<Incident>('/api/incidents', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export function getIncident(incidentId: string): Promise<IncidentDetail> {
  return apiRequest<IncidentDetail>(
    `/api/incidents/${encodeURIComponent(incidentId)}`,
  );
}

export function deleteIncident(
  incidentId: string,
): Promise<DeleteIncidentResponse> {
  return apiRequest<DeleteIncidentResponse>(
    `/api/incidents/${encodeURIComponent(incidentId)}`,
    {
      method: 'DELETE',
    },
  );
}
