import {
  AlertTriangle,
  Eye,
  FileSearch,
  RefreshCw,
  Search,
  ServerCrash,
  Trash2,
} from 'lucide-react';
import {API_BASE_URL, ApiClientError, getApiTargetLabel} from '../api/client';
import type {
  HealthResponse,
  Incident,
  IncidentSeverity,
  IncidentStatus,
} from '../types/incident';
import {
  SEVERITY_META,
  STATUS_META,
  formatUtcTimestamp,
  shortId,
} from '../utils/formatters';

interface IncidentListProps {
  incidents: Incident[];
  total: number;
  loading: boolean;
  error: string | null;
  apiError?: ApiClientError | null;
  isNetworkError: boolean;
  health: HealthResponse | null;
  healthApiError?: ApiClientError | null;
  severityFilter: IncidentSeverity | 'all';
  statusFilter: IncidentStatus | 'all';
  searchQuery: string;
  onSeverityChange: (severity: IncidentSeverity | 'all') => void;
  onStatusChange: (status: IncidentStatus | 'all') => void;
  onSearchChange: (search: string) => void;
  onRefresh: () => void;
  onSelectIncident: (incidentId: string) => void;
  onInvestigateIncident: (incidentId: string) => void;
  onDeleteIncident: (incident: Incident) => void;
  onOpenCreate: () => void;
}

const SEVERITY_OPTIONS: Array<{value: IncidentSeverity | 'all'; label: string}> = [
  {value: 'all', label: 'All'},
  {value: 'critical', label: 'Critical'},
  {value: 'high', label: 'High'},
  {value: 'medium', label: 'Medium'},
  {value: 'low', label: 'Low'},
];

const STATUS_OPTIONS: Array<{value: IncidentStatus | 'all'; label: string}> = [
  {value: 'all', label: 'All statuses'},
  {value: 'open', label: 'Open'},
  {value: 'investigating', label: 'Investigating'},
  {value: 'contained', label: 'Contained'},
  {value: 'resolved', label: 'Resolved'},
  {value: 'closed', label: 'Closed'},
];

export function IncidentList({
  incidents,
  total,
  loading,
  error,
  apiError,
  isNetworkError,
  health,
  healthApiError,
  severityFilter,
  statusFilter,
  searchQuery,
  onSeverityChange,
  onStatusChange,
  onSearchChange,
  onRefresh,
  onSelectIncident,
  onInvestigateIncident,
  onDeleteIncident,
  onOpenCreate,
}: IncidentListProps) {
  const openCount = incidents.filter(
    (item) => item.status === 'open' || item.status === 'investigating',
  ).length;
  const highSeverityCount = incidents.filter(
    (item) => item.severity === 'critical' || item.severity === 'high',
  ).length;
  const activeDiagnostic = apiError ?? healthApiError ?? null;
  const healthCategory = healthApiError?.category;

  const databaseStateLabel =
    health?.database === 'connected'
      ? 'SQLite Connected'
      : health?.database === 'error'
        ? 'Database Error'
        : healthCategory === 'http_401'
          ? 'HTTP 401 Auth Required'
          : healthCategory === 'cors_error'
            ? 'CORS Blocked'
            : healthCategory === 'backend_5xx'
              ? 'Backend 5xx Error'
              : 'Backend Unreachable';

  const databaseStateClass =
    health?.database === 'connected'
      ? 'text-emerald-700'
      : health?.database === 'error' ||
          healthCategory === 'cors_error' ||
          healthCategory === 'backend_5xx'
        ? 'text-red-700'
        : healthCategory === 'http_401'
          ? 'text-amber-700'
          : 'text-slate-600';

  return (
    <div className="w-full space-y-5">
      <div className="flex flex-col gap-1">
        <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900">
          Security Incidents
        </h1>
        <p className="text-sm text-slate-600 max-w-3xl">
          Track, inspect, and manage active security events persisted in SQLite via the FastAPI service.
        </p>
      </div>

      {/* Summary metrics strip - derived strictly from real API data */}
      <section
        aria-label="Incident summary metrics"
        className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 bg-white border border-slate-200 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200"
      >
        <div className="p-4">
          <p className="text-xs font-medium text-slate-500">Total Incidents</p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {error ? '--' : total}
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs font-medium text-slate-500">
            Active Queue (Loaded)
          </p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {error ? '--' : openCount}
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs font-medium text-slate-500">
            Critical &amp; High (Loaded)
          </p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {error ? '--' : highSeverityCount}
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs font-medium text-slate-500">Database State</p>
          <p className={`mt-1.5 text-sm font-semibold ${databaseStateClass}`}>
            {databaseStateLabel}
          </p>
        </div>
      </section>

      {/* Filter & search toolbar */}
      <section
        aria-label="Filter incidents"
        className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 bg-white border border-slate-200 rounded-lg p-3"
      >
        <div className="flex flex-col sm:flex-row sm:items-center gap-3 flex-1 min-w-0">
          <div className="relative flex-1 min-w-[200px] sm:max-w-md lg:max-w-lg">
            <Search className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search title, description, or source..."
              aria-label="Search incidents"
              className="w-full min-h-[40px] pl-9 pr-3 py-2 text-sm bg-slate-50 border border-slate-200 rounded-md text-slate-900 placeholder:text-slate-400 focus:bg-white focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
            />
          </div>

          <div
            role="group"
            aria-label="Filter by severity"
            className="flex items-center gap-1 p-1 bg-slate-100 rounded-md overflow-x-auto"
          >
            {SEVERITY_OPTIONS.map((opt) => {
              const active = severityFilter === opt.value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => onSeverityChange(opt.value)}
                  className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 ${
                    active
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <select
            value={statusFilter}
            onChange={(e) =>
              onStatusChange(e.target.value as IncidentStatus | 'all')
            }
            aria-label="Filter by status"
            className="min-h-[40px] px-3 py-2 text-sm bg-white border border-slate-200 rounded-md text-slate-700 focus:outline-none focus:ring-2 focus:ring-blue-600"
          >
            {STATUS_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="inline-flex items-center gap-2 px-3.5 py-2 min-h-[40px] text-sm font-medium text-slate-700 bg-white border border-slate-200 rounded-md hover:bg-slate-50 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
          >
            <RefreshCw
              className={`h-4 w-4 shrink-0 ${loading ? 'animate-spin' : ''}`}
            />
            <span>Refresh</span>
          </button>
        </div>
      </section>

      {/* Main data table / states */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        {error ? (
          <div className="p-8 text-center">
            <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-lg bg-red-50 text-red-700">
              {isNetworkError ? (
                <ServerCrash className="h-5 w-5" />
              ) : (
                <AlertTriangle className="h-5 w-5" />
              )}
            </div>
            <h2 className="mt-3 text-base font-semibold text-slate-900">
              {activeDiagnostic?.diagnosticTitle ??
                (isNetworkError
                  ? 'FastAPI Backend Offline'
                  : 'Unable to Load Incidents')}
            </h2>
            <p className="mt-1 text-sm text-slate-600 max-w-xl mx-auto">
              {error}
            </p>
            {(activeDiagnostic || isNetworkError) && (
              <div className="mt-4 mx-auto max-w-xl rounded-md bg-slate-50 border border-slate-200 px-4 py-3 text-left space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <span className="font-semibold text-slate-700">
                    Connection Diagnostic
                  </span>
                  {activeDiagnostic && (
                    <span className="font-mono text-slate-600">
                      {activeDiagnostic.code}
                      {activeDiagnostic.status > 0
                        ? ` (HTTP ${activeDiagnostic.status})`
                        : ''}
                    </span>
                  )}
                </div>
                <dl className="space-y-1 text-xs text-slate-600">
                  <div>
                    <dt className="inline font-medium text-slate-700">API Target: </dt>
                    <dd className="inline font-mono text-slate-900 break-all">
                      {getApiTargetLabel()}
                    </dd>
                  </div>
                  {activeDiagnostic?.requestUrl && (
                    <div>
                      <dt className="inline font-medium text-slate-700">Request URL: </dt>
                      <dd className="inline font-mono text-slate-900 break-all">
                        {activeDiagnostic.requestUrl}
                      </dd>
                    </div>
                  )}
                  {activeDiagnostic?.responseSnippet && (
                    <div>
                      <dt className="inline font-medium text-slate-700">Response Body: </dt>
                      <dd className="inline font-mono text-red-700 break-all">
                        {activeDiagnostic.responseSnippet}
                      </dd>
                    </div>
                  )}
                </dl>
                {activeDiagnostic?.diagnosticHint && (
                  <p className="text-xs text-slate-700 pt-1 border-t border-slate-200">
                    {activeDiagnostic.diagnosticHint}
                  </p>
                )}
                {!API_BASE_URL &&
                  (!activeDiagnostic ||
                    activeDiagnostic.category === 'network_error' ||
                    activeDiagnostic.category === 'backend_5xx') && (
                    <div className="pt-1">
                      <p className="text-xs font-medium text-slate-700">
                        Local development backend command:
                      </p>
                      <code className="mt-1 block font-mono text-xs text-slate-900">
                        cd backend &amp;&amp; uvicorn app.main:app --reload --port 8000
                      </code>
                    </div>
                  )}
              </div>
            )}
            <div className="mt-5">
              <button
                type="button"
                onClick={onRefresh}
                className="inline-flex items-center gap-2 px-4 py-2 min-h-[40px] rounded-md bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 transition-colors"
              >
                <RefreshCw className="h-4 w-4" />
                <span>Retry Connection</span>
              </button>
            </div>
          </div>
        ) : loading && incidents.length === 0 ? (
          <div className="divide-y divide-slate-200" aria-busy="true">
            {[0, 1, 2, 3].map((row) => (
              <div
                key={row}
                className="flex items-center justify-between gap-4 px-5 py-3.5 animate-pulse"
              >
                <div className="space-y-2 flex-1">
                  <div className="h-4 w-64 rounded bg-slate-200" />
                  <div className="h-3 w-40 rounded bg-slate-100" />
                </div>
                <div className="h-4 w-20 rounded bg-slate-200" />
                <div className="h-4 w-24 rounded bg-slate-200" />
                <div className="h-4 w-32 rounded bg-slate-100" />
              </div>
            ))}
          </div>
        ) : incidents.length === 0 ? (
          <div className="p-10 text-center">
            <h2 className="text-base font-semibold text-slate-900">
              No incidents found
            </h2>
            <p className="mt-1 text-sm text-slate-600 max-w-md mx-auto">
              {searchQuery || severityFilter !== 'all' || statusFilter !== 'all'
                ? 'No stored incidents match your current search or filter criteria.'
                : 'The SQLite incident registry is empty. Log your first security incident to test live REST persistence.'}
            </p>
            <div className="mt-5">
              <button
                type="button"
                onClick={onOpenCreate}
                className="inline-flex items-center gap-2 px-4 py-2 min-h-[40px] rounded-md bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 transition-colors"
              >
                <span>Log First Incident</span>
              </button>
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th scope="col" className="py-2.5 pl-5 pr-3">
                    Incident
                  </th>
                  <th scope="col" className="py-2.5 px-3 whitespace-nowrap">
                    Severity
                  </th>
                  <th scope="col" className="py-2.5 px-3 whitespace-nowrap">
                    Status
                  </th>
                  <th scope="col" className="py-2.5 px-3 whitespace-nowrap">
                    Source
                  </th>
                  <th
                    scope="col"
                    className="py-2.5 px-3 whitespace-nowrap text-right"
                  >
                    Detected
                  </th>
                  <th
                    scope="col"
                    className="py-2.5 pl-3 pr-5 whitespace-nowrap text-right"
                  >
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {incidents.map((incident) => {
                  const severityInfo = SEVERITY_META[incident.severity];
                  const statusInfo = STATUS_META[incident.status];

                  return (
                    <tr
                      key={incident.id}
                      onClick={() => onSelectIncident(incident.id)}
                      className="hover:bg-slate-50 transition-colors cursor-pointer"
                    >
                      <td className="py-2.5 pl-5 pr-3 max-w-[240px] sm:max-w-sm md:max-w-md lg:max-w-lg xl:max-w-2xl">
                        <div className="font-medium text-slate-900 truncate">
                          {incident.title}
                        </div>
                        <div className="mt-0.5 flex items-center gap-2 text-xs text-slate-500">
                          <span className="font-mono tabular-nums">
                            {shortId(incident.id)}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className="truncate">{incident.description}</span>
                        </div>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span className={`text-xs ${severityInfo.textClass}`}>
                          {severityInfo.label}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span className={`text-xs ${statusInfo.textClass}`}>
                          {statusInfo.label}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap text-xs text-slate-700">
                        {incident.source}
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap text-right font-mono text-xs text-slate-600 tabular-nums">
                        {formatUtcTimestamp(incident.detected_at)}
                      </td>
                      <td
                        className="py-2.5 pl-3 pr-5 whitespace-nowrap text-right"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="inline-flex items-center justify-end gap-1">
                          <button
                            type="button"
                            onClick={() => onInvestigateIncident(incident.id)}
                            aria-label={`Investigate ${incident.title}`}
                            title="Open AI Investigation Workspace"
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 min-h-[36px] rounded text-xs font-medium text-blue-700 hover:bg-blue-50 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                          >
                            <FileSearch className="h-3.5 w-3.5" />
                            <span>Investigate</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => onSelectIncident(incident.id)}
                            aria-label={`Inspect ${incident.title}`}
                            className="inline-flex items-center justify-center min-h-[36px] min-w-[36px] rounded text-slate-500 hover:text-slate-900 hover:bg-slate-100 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
                          >
                            <Eye className="h-4 w-4" />
                          </button>
                          <button
                            type="button"
                            onClick={() => onDeleteIncident(incident)}
                            aria-label={`Delete ${incident.title}`}
                            className="inline-flex items-center justify-center min-h-[36px] min-w-[36px] rounded text-slate-500 hover:text-red-700 hover:bg-red-50 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-red-600"
                          >
                            <Trash2 className="h-4 w-4" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
