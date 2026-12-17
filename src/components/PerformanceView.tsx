import {useCallback, useEffect, useState, type FormEvent} from 'react';
import {Activity, Play, RefreshCw} from 'lucide-react';
import {ApiClientError} from '../api/client';
import {
  fetchInvestigationMetrics,
  fetchMemoryHealth,
  reflectOnMemories,
  runBaselineVsMemoryEvaluation,
} from '../api/investigations';
import type {
  EvaluationRunResponse,
  InvestigationMetrics,
  MemoryHealthResponse,
  ReflectIncidentsResponse,
} from '../types/incident';
import {formatUtcTimestamp} from '../utils/formatters';

function fmtMs(value: number | null | undefined): string {
  if (value === null || value === undefined) {
    return '--';
  }
  return `${value.toFixed(1)} ms`;
}

function fmtPct(value: number | null | undefined): string {
  if (value === null || value === undefined) {
    return '--';
  }
  return `${(value * 100).toFixed(1)}%`;
}

function fmtNum(value: number | null | undefined): string {
  if (value === null || value === undefined) {
    return '--';
  }
  return value.toFixed(2);
}

export function PerformanceView() {
  const [metrics, setMetrics] = useState<InvestigationMetrics | null>(null);
  const [memoryHealth, setMemoryHealth] = useState<MemoryHealthResponse | null>(
    null,
  );
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<ApiClientError | null>(null);

  const [evalResult, setEvalResult] = useState<EvaluationRunResponse | null>(null);
  const [runningEval, setRunningEval] = useState(false);
  const [evalError, setEvalError] = useState<string | null>(null);

  const [reflectQuery, setReflectQuery] = useState(
    'Summarize recurring SSH brute-force and credential-access patterns and successful remediations.',
  );
  const [reflectResult, setReflectResult] =
    useState<ReflectIncidentsResponse | null>(null);
  const [reflecting, setReflecting] = useState(false);
  const [reflectError, setReflectError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    setApiError(null);
    try {
      const [metricsData, memData] = await Promise.all([
        fetchInvestigationMetrics(),
        fetchMemoryHealth(),
      ]);
      setMetrics(metricsData);
      setMemoryHealth(memData);
    } catch (err) {
      setApiError(err instanceof ApiClientError ? err : null);
      setError(
        err instanceof Error
          ? err.message
          : 'Failed to load investigation metrics.',
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  async function handleRunEvaluation() {
    setRunningEval(true);
    setEvalError(null);
    try {
      const data = await runBaselineVsMemoryEvaluation();
      setEvalResult(data);
    } catch (err) {
      setEvalError(
        err instanceof Error
          ? err.message
          : 'Baseline vs Memory evaluation failed.',
      );
    } finally {
      setRunningEval(false);
    }
  }

  async function handleReflect(event: FormEvent) {
    event.preventDefault();
    if (!reflectQuery.trim()) {
      return;
    }
    setReflecting(true);
    setReflectError(null);
    try {
      const data = await reflectOnMemories({
        query: reflectQuery.trim(),
        budget: 'mid',
      });
      setReflectResult(data);
    } catch (err) {
      setReflectError(
        err instanceof Error
          ? err.message
          : 'Hindsight reflect query failed.',
      );
    } finally {
      setReflecting(false);
    }
  }

  return (
    <div className="w-full space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900">
            Adaptive Response Metrics &amp; Evaluation
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Real SQLite investigation telemetry and repeatable baseline-vs-memory evaluation across the <span className="font-mono">cyberrecall-soc</span> memory bank.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadData()}
          disabled={loading}
          className="inline-flex items-center gap-2 px-4 py-2 min-h-[40px] rounded-md border border-slate-200 bg-white text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh Metrics</span>
        </button>
      </div>

      {error && (
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800 space-y-1">
          <p className="font-semibold">
            {apiError?.diagnosticTitle ?? 'Connection Error'}
          </p>
          <p>{error}</p>
          {apiError?.diagnosticHint && (
            <p className="text-xs text-red-700">{apiError.diagnosticHint}</p>
          )}
        </div>
      )}

      {/* Measured SQLite Telemetry */}
      <section
        aria-label="Measured investigation metrics"
        className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 bg-white border border-slate-200 rounded-lg divide-y sm:divide-y-0 sm:divide-x divide-slate-200"
      >
        <div className="p-4">
          <p className="text-xs font-medium text-slate-500">
            Completed / Total Investigations
          </p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {metrics
              ? `${metrics.validated_investigations} / ${metrics.total_investigations}`
              : '--'}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Validated / Recorded in SQLite
          </p>
        </div>

        <div className="p-4">
          <p className="text-xs font-medium text-slate-500">
            Avg Duration (Memory vs Baseline)
          </p>
          <p className="mt-1.5 font-mono text-lg font-semibold text-slate-900 tabular-nums">
            {metrics
              ? `${fmtMs(metrics.avg_duration_with_memory_ms)} vs ${fmtMs(metrics.avg_duration_without_memory_ms)}`
              : '--'}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {metrics
              ? `${metrics.investigations_with_memory} with memory · ${metrics.investigations_without_memory} baseline`
              : 'No runs recorded yet'}
          </p>
        </div>

        <div className="p-4">
          <p className="text-xs font-medium text-slate-500">
            Memory Relevance &amp; Step Reuse
          </p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {metrics ? fmtPct(metrics.historical_memory_relevance_rate) : '--'}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Avg steps reused:{' '}
            <span className="font-mono">
              {metrics ? fmtNum(metrics.avg_steps_reused_from_history) : '--'}
            </span>
          </p>
        </div>

        <div className="p-4">
          <p className="text-xs font-medium text-slate-500">
            Remediation Success Rate
          </p>
          <p className="mt-1.5 font-mono text-2xl font-semibold text-slate-900 tabular-nums">
            {metrics ? fmtPct(metrics.successful_remediation_rate) : '--'}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Recommendation acceptance:{' '}
            <span className="font-mono">
              {metrics ? fmtPct(metrics.recommendation_acceptance_rate) : '--'}
            </span>
          </p>
        </div>
      </section>

      {/* Repeatable Baseline vs Memory Evaluation */}
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-900">
              Baseline vs Memory-Assisted Evaluation Benchmark
            </h2>
            <p className="mt-1 text-sm text-slate-600">
              Executes the repeatable 3-case security dataset first without historical memory, then with Hindsight memory, recording actual execution times and step reuse.
            </p>
          </div>

          <button
            type="button"
            disabled={runningEval}
            onClick={() => void handleRunEvaluation()}
            className="inline-flex items-center gap-2 px-4 py-2 min-h-[40px] rounded-md bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            <Play className="h-4 w-4" />
            <span>
              {runningEval ? 'Running Benchmark...' : 'Run Evaluation Dataset'}
            </span>
          </button>
        </div>

        {evalError && (
          <div className="rounded-md border border-amber-200 bg-amber-50 p-4 text-xs text-amber-900">
            {evalError}
          </div>
        )}

        {evalResult && (
          <div className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 border border-slate-200 rounded-md p-4 bg-slate-50">
              <div>
                <p className="text-xs text-slate-500">Baseline Avg Duration</p>
                <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {fmtMs(evalResult.baseline_avg_duration_ms)}
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-500">Memory-Assisted Avg</p>
                <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {fmtMs(evalResult.memory_assisted_avg_duration_ms)}
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-500">Avg Steps Reused</p>
                <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {evalResult.baseline_avg_steps_reused.toFixed(2)} vs{' '}
                  {evalResult.memory_assisted_avg_steps_reused.toFixed(2)}
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-500">Avg Memories Retrieved</p>
                <p className="mt-1 font-mono text-base font-semibold text-slate-900 tabular-nums">
                  {evalResult.memory_assisted_avg_memories_retrieved.toFixed(2)}
                </p>
              </div>
            </div>

            <div className="overflow-x-auto border border-slate-200 rounded-md">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                    <th className="py-2.5 pl-4 pr-3">Case</th>
                    <th className="py-2.5 px-3">Mode</th>
                    <th className="py-2.5 px-3 text-right">Duration</th>
                    <th className="py-2.5 px-3 text-right">Detections</th>
                    <th className="py-2.5 px-3 text-right">Memories</th>
                    <th className="py-2.5 pl-3 pr-4 text-right">Steps Reused</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-xs">
                  {evalResult.cases.map((c, idx) => (
                    <tr key={`${c.case_id}-${c.mode}-${idx}`}>
                      <td className="py-2.5 pl-4 pr-3 text-slate-900 font-medium">
                        {c.title}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-700">
                        {c.mode}
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums">
                        {c.duration_ms} ms
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums">
                        {c.detections_triggered}
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums">
                        {c.historical_memories_retrieved}
                      </td>
                      <td className="py-2.5 pl-3 pr-4 text-right font-mono tabular-nums">
                        {c.steps_reused_from_history}/{c.steps_recommended}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="text-xs text-slate-600 space-y-1">
              <p className="font-semibold text-slate-700">
                Measured Limitations ({formatUtcTimestamp(evalResult.executed_at)})
              </p>
              <ul className="list-disc pl-5 space-y-1">
                {evalResult.limitations.map((lim, idx) => (
                  <li key={idx}>{lim}</li>
                ))}
              </ul>
            </div>
          </div>
        )}
      </section>

      {/* Live Hindsight Reflect Summary */}
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Activity className="h-5 w-5 text-slate-700" />
            <h2 className="font-display text-lg font-semibold text-slate-900">
              Hindsight Historical Reflection ({memoryHealth?.bank_id ?? 'cyberrecall-soc'})
            </h2>
          </div>
          {memoryHealth && (
            <span
              className={`text-xs font-semibold ${
                memoryHealth.status === 'connected'
                  ? 'text-emerald-700'
                  : memoryHealth.status === 'error'
                    ? 'text-red-700'
                    : 'text-slate-600'
              }`}
            >
              Status: {memoryHealth.status}
            </span>
          )}
        </div>

        {memoryHealth && (
          <p className="text-xs text-slate-600">{memoryHealth.note}</p>
        )}

        <form onSubmit={(e) => void handleReflect(e)} className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            value={reflectQuery}
            onChange={(e) => setReflectQuery(e.target.value)}
            aria-label="Hindsight reflection query"
            className="flex-1 min-h-[40px] px-3 py-2 text-sm bg-slate-50 border border-slate-200 rounded-md text-slate-900"
          />
          <button
            type="submit"
            disabled={reflecting || !reflectQuery.trim()}
            className="px-4 py-2 min-h-[40px] rounded-md border border-slate-200 bg-white text-sm font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0"
          >
            {reflecting ? 'Querying Hindsight...' : 'Reflect on SOC Memory'}
          </button>
        </form>

        {reflectError && (
          <p className="text-xs text-amber-800">{reflectError}</p>
        )}

        {reflectResult && (
          <div className="border border-slate-200 rounded-md p-4 bg-slate-50 space-y-2 text-sm">
            <p className="text-slate-900">{reflectResult.summary}</p>
            {reflectResult.based_on.length > 0 && (
              <div className="pt-2 border-t border-slate-200">
                <p className="text-xs font-semibold text-slate-600 mb-1">
                  Supporting Facts ({reflectResult.based_on.length})
                </p>
                <ul className="list-disc pl-5 text-xs text-slate-700 space-y-1">
                  {reflectResult.based_on.map((fact, idx) => (
                    <li key={fact.id ?? idx}>{fact.text}</li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}
