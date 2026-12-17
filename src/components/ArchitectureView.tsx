import {RefreshCw} from 'lucide-react';
import {type ApiClientError, getApiTargetLabel} from '../api/client';
import type {HealthResponse} from '../types/incident';
import {formatUtcTimestamp} from '../utils/formatters';

interface ArchitectureViewProps {
  health: HealthResponse | null;
  healthError: string | null;
  healthApiError?: ApiClientError | null;
  loadingHealth: boolean;
  onRefreshHealth: () => void;
}

const API_ENDPOINTS = [
  {method: 'GET', path: '/health', purpose: 'Root service, SQLite, and Hindsight readiness probe'},
  {method: 'GET', path: '/api/health', purpose: 'API-prefixed service, SQLite, and Hindsight readiness probe'},
  {method: 'GET', path: '/api/incidents', purpose: 'List incidents with optional filters'},
  {method: 'POST', path: '/api/incidents', purpose: 'Create and persist a new incident'},
  {method: 'GET', path: '/api/incidents/{incident_id}', purpose: 'Fetch incident details and linked investigations'},
  {method: 'DELETE', path: '/api/incidents/{incident_id}', purpose: 'Delete incident and cascade investigations'},
  {method: 'POST', path: '/api/logs/incidents/{incident_id}/ingest', purpose: 'Ingest raw logs, normalize events, and run detection rules'},
  {method: 'GET', path: '/api/logs/incidents/{incident_id}', purpose: 'List normalized events and detection findings for an incident'},
  {method: 'POST', path: '/api/investigations/incidents/{incident_id}/start', purpose: 'Run AI Investigation Agent with optional Hindsight recall'},
  {method: 'GET', path: '/api/investigations/{investigation_id}', purpose: 'Retrieve full investigation workflow payload'},
  {method: 'GET', path: '/api/investigations/{investigation_id}/report', purpose: 'Retrieve structured investigation report'},
  {method: 'GET', path: '/api/investigations/{investigation_id}/memories', purpose: 'Retrieve recalled Hindsight comparisons for an investigation'},
  {method: 'POST', path: '/api/investigations/{investigation_id}/validate', purpose: 'Record analyst validation and retain confirmed findings in Hindsight'},
  {method: 'POST', path: '/api/investigations/{investigation_id}/remediation', purpose: 'Record remediation performed and outcome'},
  {method: 'GET', path: '/api/memory/health', purpose: 'Check live Hindsight connectivity and bank status'},
  {method: 'POST', path: '/api/memory/retain', purpose: 'Retain analyst-validated investigation into Hindsight'},
  {method: 'POST', path: '/api/memory/recall', purpose: 'Query Hindsight for similar historical investigations'},
  {method: 'POST', path: '/api/memory/reflect', purpose: 'Synthesize historical SOC trends from Hindsight'},
  {method: 'GET', path: '/api/metrics/investigations', purpose: 'Aggregate real investigation duration and reuse metrics'},
  {method: 'POST', path: '/api/metrics/evaluations/run', purpose: 'Execute repeatable baseline vs memory evaluation benchmark'},
  {method: 'POST', path: '/api/metrics/memory-effectiveness/{incident_id}', purpose: 'Side-by-side baseline vs memory-assisted comparison on one incident'},
  {method: 'GET', path: '/api/metrics/accuracy-evaluation', purpose: 'Run 8-case false-positive, precision/recall, and Brier calibration suite'},
  {method: 'GET', path: '/api/demo/state', purpose: 'Read repeatable two-incident SSH hackathon demo state'},
  {method: 'POST', path: '/api/demo/incidents/{scenario_key}', purpose: 'Create isolated Incident A or B and ingest SSH logs'},
  {method: 'POST', path: '/api/demo/reset', purpose: 'Safely delete demo incidents while preserving operational data & Hindsight'},
];

export function ArchitectureView({
  health,
  healthError,
  healthApiError,
  loadingHealth,
  onRefreshHealth,
}: ArchitectureViewProps) {
  return (
    <div className="w-full space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900">
            System Health &amp; API Surface
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Live connectivity check against the Python FastAPI, SQLite persistence, and Hindsight memory services.
          </p>
        </div>

        <button
          type="button"
          onClick={onRefreshHealth}
          disabled={loadingHealth}
          className="inline-flex items-center gap-2 px-4 py-2 min-h-[40px] rounded-md border border-slate-200 bg-white text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0"
        >
          <RefreshCw
            className={`h-4 w-4 ${loadingHealth ? 'animate-spin' : ''}`}
          />
          <span>Re-check Health</span>
        </button>
      </div>

      <section className="bg-white border border-slate-200 rounded-lg p-6">
        {healthError ? (
          <div className="text-sm text-red-700 space-y-2">
            <p className="font-semibold">
              {healthApiError?.diagnosticTitle ?? 'Backend Health Check Failed'}
            </p>
            <p className="text-slate-600">{healthError}</p>
            <dl className="pt-2 text-xs text-slate-600 space-y-1 border-t border-slate-200">
              <div>
                <dt className="inline font-medium text-slate-700">API Target: </dt>
                <dd className="inline font-mono text-slate-900 break-all">
                  {getApiTargetLabel()}
                </dd>
              </div>
              {healthApiError?.requestUrl && (
                <div>
                  <dt className="inline font-medium text-slate-700">Request URL: </dt>
                  <dd className="inline font-mono text-slate-900 break-all">
                    {healthApiError.requestUrl}
                  </dd>
                </div>
              )}
              {healthApiError?.responseSnippet && (
                <div>
                  <dt className="inline font-medium text-slate-700">Response Body: </dt>
                  <dd className="inline font-mono text-red-700 break-all">
                    {healthApiError.responseSnippet}
                  </dd>
                </div>
              )}
            </dl>
            {healthApiError?.diagnosticHint && (
              <p className="text-xs text-slate-700">{healthApiError.diagnosticHint}</p>
            )}
          </div>
        ) : health ? (
          <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-6">
            <div>
              <dt className="text-xs font-medium text-slate-500">API Status</dt>
              <dd
                className={`mt-1 text-sm font-semibold capitalize ${
                  health.status === 'healthy'
                    ? 'text-emerald-700'
                    : 'text-amber-700'
                }`}
              >
                {health.status}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">SQLite Database</dt>
              <dd
                className={`mt-1 text-sm font-semibold capitalize ${
                  health.database === 'connected'
                    ? 'text-emerald-700'
                    : 'text-red-700'
                }`}
              >
                {health.database}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Environment</dt>
              <dd className="mt-1 font-mono text-sm text-slate-900">
                {health.environment}
              </dd>
            </div>
            <div>
              <dt className="text-xs font-medium text-slate-500">Hindsight Memory</dt>
              <dd className="mt-1 text-sm font-medium text-slate-800">
                {health.hindsight_memory.status}
                {health.hindsight_memory.bank_id
                  ? ` (${health.hindsight_memory.bank_id})`
                  : ''}
              </dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="text-xs font-medium text-slate-500">Last Checked</dt>
              <dd className="mt-1 font-mono text-sm text-slate-700 tabular-nums">
                {formatUtcTimestamp(health.timestamp)}
              </dd>
            </div>
          </dl>
        ) : (
          <p className="text-sm text-slate-500">Checking backend health...</p>
        )}
      </section>

      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200">
          <h2 className="text-base font-semibold text-slate-900">
            Active Backend REST Endpoints
          </h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                <th scope="col" className="py-2.5 pl-6 pr-3 whitespace-nowrap">
                  Method
                </th>
                <th scope="col" className="py-2.5 px-3">
                  Path
                </th>
                <th scope="col" className="py-2.5 pl-3 pr-6">
                  Description
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-sm">
              {API_ENDPOINTS.map((endpoint) => (
                <tr key={`${endpoint.method}-${endpoint.path}`}>
                  <td className="py-2.5 pl-6 pr-3 font-mono text-xs font-semibold text-slate-900 whitespace-nowrap">
                    {endpoint.method}
                  </td>
                  <td className="py-2.5 px-3 font-mono text-xs text-slate-700 break-all sm:break-normal">
                    {endpoint.path}
                  </td>
                  <td className="py-2.5 pl-3 pr-6 text-slate-600">
                    {endpoint.purpose}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
