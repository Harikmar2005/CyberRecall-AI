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

export interface Investigation {
  id: string;
  incident_id: string;
  status: InvestigationStatus;
  summary: string | null;
  analyst_notes: string | null;
  hindsight_memory_id: string | null;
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
  status: 'not_integrated' | 'configured' | 'connected';
  enabled: boolean;
  ready_for_integration: boolean;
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
