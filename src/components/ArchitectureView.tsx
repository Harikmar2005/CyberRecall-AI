import {RefreshCw} from 'lucide-react';
import type {HealthResponse} from '../types/incident';
import {formatUtcTimestamp} from '../utils/formatters';

interface ArchitectureViewProps {
  mode: 'investigations' | 'architecture';
  health: HealthResponse | null;
  healthError: string | null;
  loadingHealth: boolean;
  onRefreshHealth: () => void;
}

const API_ENDPOINTS = [
  {method: 'GET', path: '/api/health', purpose: 'Service, SQLite, and Hindsight readiness probe'},
  {method: 'GET', path: '/api/incidents', purpose: 'List incidents with optional filters'},
  {method: 'POST', path: '/api/incidents', purpose: 'Create and persist a new incident'},
  {method: 'GET', path: '/api/incidents/{incident_id}', purpose: 'Fetch incident details and linked investigations'},
  {method: 'DELETE', path: '/api/incidents/{incident_id}', purpose: 'Delete incident and cascade investigations'},
];

export function ArchitectureView({
  mode,
  health,
  healthError,
  loadingHealth,
  onRefreshHealth,
}: ArchitectureViewProps) {
  if (mode === 'investigations') {
    return (
      <div className="space-y-6 max-w-4xl">
        <div>
          <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900">
            Investigations Foundation
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            The relational Investigation schema and Hindsight memory adapter boundary are provisioned in the backend for the upcoming automated triage phase.
          </p>
        </div>

        <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
          <h2 className="text-base font-semibold text-slate-900">
            Prepared Investigation &amp; Memory Boundaries
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-2">
            <div>
              <p className="text-xs font-semibold text-slate-500">
                SQLAlchemy Investigation Model
              </p>
              <p className="mt-1.5 text-sm text-slate-700 leading-relaxed">
                Persists investigation status, summary, analyst notes, timestamps, foreign-key link to <span className="font-mono text-xs">incidents.id</span>, and a nullable <span className="font-mono text-xs">hindsight_memory_id</span> reference.
              </p>
            </div>
            <div>
              <p className="text-xs font-semibold text-slate-500">
                Hindsight Memory Status
              </p>
              <p className="mt-1.5 text-sm text-slate-700 leading-relaxed">
                {health
                  ? health.hindsight_memory.note
                  : 'Hindsight memory port is defined in backend/app/services/hindsight_memory.py and intentionally awaiting integration.'}
              </p>
            </div>
          </div>
        </section>
      </div>
    );
  }

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900">
            System Health &amp; API Surface
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Live connectivity check against the Python FastAPI and SQLite persistence layer.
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
            <p className="font-semibold">Backend Health Check Failed</p>
            <p className="text-slate-600">{healthError}</p>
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
                {health.hindsight_memory.status === 'not_integrated'
                  ? 'Not integrated (ready)'
                  : health.hindsight_memory.status}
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
            Foundation REST Endpoints
          </h2>
        </div>
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
              <th scope="col" className="py-2.5 pl-6 pr-3">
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
                <td className="py-2.5 pl-6 pr-3 font-mono text-xs font-semibold text-slate-900">
                  {endpoint.method}
                </td>
                <td className="py-2.5 px-3 font-mono text-xs text-slate-700">
                  {endpoint.path}
                </td>
                <td className="py-2.5 pl-3 pr-6 text-slate-600">
                  {endpoint.purpose}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
