import {useEffect, useState} from 'react';
import {FileSearch, Trash2, X} from 'lucide-react';
import {getIncident} from '../api/incidents';
import type {IncidentDetail} from '../types/incident';
import {
  SEVERITY_META,
  STATUS_META,
  formatUtcTimestamp,
} from '../utils/formatters';

interface IncidentDetailModalProps {
  incidentId: string | null;
  onClose: () => void;
  onOpenInvestigate: (incidentId: string) => void;
  onRequestDelete: (incident: IncidentDetail) => Promise<void>;
  deleting: boolean;
}

export function IncidentDetailModal({
  incidentId,
  onClose,
  onOpenInvestigate,
  onRequestDelete,
  deleting,
}: IncidentDetailModalProps) {
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);

  useEffect(() => {
    if (!incidentId) {
      setDetail(null);
      setError(null);
      setConfirmDelete(false);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError(null);
    setConfirmDelete(false);

    getIncident(incidentId)
      .then((data) => {
        if (!cancelled) {
          setDetail(data);
        }
      })
      .catch((err: Error) => {
        if (!cancelled) {
          setError(err.message);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [incidentId]);

  if (!incidentId) {
    return null;
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="incident-detail-title"
    >
      <div className="w-full max-w-2xl bg-white border border-slate-200 rounded-lg shadow-lg overflow-hidden max-h-[90vh] flex flex-col">
        <div className="flex items-center justify-between gap-4 border-b border-slate-200 px-6 py-4">
          <div className="min-w-0">
            <h2
              id="incident-detail-title"
              className="font-display text-lg font-semibold text-slate-900 truncate"
            >
              {detail ? detail.title : 'Incident Details'}
            </h2>
            <p className="mt-0.5 font-mono text-xs text-slate-500 tabular-nums">
              {incidentId}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close incident detail dialog"
            className="inline-flex items-center justify-center min-h-[40px] min-w-[40px] rounded-md text-slate-500 hover:bg-slate-100 hover:text-slate-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-6">
          {loading ? (
            <div className="space-y-3 animate-pulse">
              <div className="h-4 w-3/4 rounded bg-slate-200" />
              <div className="h-4 w-full rounded bg-slate-100" />
              <div className="h-4 w-2/3 rounded bg-slate-100" />
            </div>
          ) : error ? (
            <div className="rounded-md bg-red-50 border border-red-200 p-4 text-sm text-red-800">
              {error}
            </div>
          ) : detail ? (
            <>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 pb-5 border-b border-slate-200">
                <div>
                  <p className="text-xs text-slate-500">Severity</p>
                  <p
                    className={`mt-1 text-sm ${SEVERITY_META[detail.severity].textClass}`}
                  >
                    {SEVERITY_META[detail.severity].label}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-500">Status</p>
                  <p
                    className={`mt-1 text-sm ${STATUS_META[detail.status].textClass}`}
                  >
                    {STATUS_META[detail.status].label}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-500">Source</p>
                  <p className="mt-1 text-sm font-medium text-slate-900">
                    {detail.source}
                  </p>
                </div>
                <div>
                  <p className="text-xs text-slate-500">Detected</p>
                  <p className="mt-1 font-mono text-xs text-slate-700 tabular-nums">
                    {formatUtcTimestamp(detail.detected_at)}
                  </p>
                </div>
              </div>

              <div>
                <h3 className="text-xs font-semibold text-slate-500">
                  Description
                </h3>
                <p className="mt-2 text-sm leading-relaxed text-slate-800 whitespace-pre-wrap">
                  {detail.description}
                </p>
              </div>

              <div className="border-t border-slate-200 pt-5">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-semibold text-slate-900">
                    Investigations
                  </h3>
                  <span className="font-mono text-xs text-slate-500 tabular-nums">
                    {detail.investigations.length} linked
                  </span>
                </div>

                {detail.investigations.length === 0 ? (
                  <p className="mt-2 text-sm text-slate-600">
                    No investigations recorded for this incident yet. Automated AI investigation and Hindsight memory recall will attach records here in the next phase.
                  </p>
                ) : (
                  <div className="mt-3 divide-y divide-slate-200 border border-slate-200 rounded-md">
                    {detail.investigations.map((inv) => (
                      <div key={inv.id} className="p-3.5 text-sm">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-xs text-slate-500 tabular-nums">
                            {inv.id}
                          </span>
                          <span className="text-xs font-medium text-slate-700 capitalize">
                            {inv.status.replace('_', ' ')}
                          </span>
                        </div>
                        {inv.summary && (
                          <p className="mt-1.5 text-slate-800">{inv.summary}</p>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </>
          ) : null}
        </div>

        <div className="flex items-center justify-between gap-4 border-t border-slate-200 bg-slate-50 px-6 py-3.5">
          {detail ? (
            confirmDelete ? (
              <div className="flex items-center gap-2">
                <span className="text-xs font-medium text-red-700">
                  Confirm permanent deletion?
                </span>
                <button
                  type="button"
                  disabled={deleting}
                  onClick={() => onRequestDelete(detail)}
                  className="px-3 py-1.5 min-h-[36px] rounded-md bg-red-600 text-white text-xs font-medium hover:bg-red-700 disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  {deleting ? 'Deleting...' : 'Delete Incident'}
                </button>
                <button
                  type="button"
                  disabled={deleting}
                  onClick={() => setConfirmDelete(false)}
                  className="px-3 py-1.5 min-h-[36px] rounded-md border border-slate-200 bg-white text-slate-700 text-xs font-medium hover:bg-slate-50 whitespace-nowrap shrink-0"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmDelete(true)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 min-h-[36px] rounded-md text-xs font-medium text-red-700 hover:bg-red-50 transition-colors whitespace-nowrap shrink-0"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>Delete</span>
              </button>
            )
          ) : (
            <div />
          )}

          <div className="flex items-center gap-2">
            {detail && (
              <button
                type="button"
                onClick={() => {
                  onClose();
                  onOpenInvestigate(detail.id);
                }}
                className="inline-flex items-center gap-1.5 px-4 py-2 min-h-[40px] rounded-md bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 whitespace-nowrap shrink-0"
              >
                <FileSearch className="h-4 w-4" />
                <span>Open Investigation Workspace</span>
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 min-h-[40px] rounded-md border border-slate-200 bg-white text-sm font-medium text-slate-700 hover:bg-slate-100 whitespace-nowrap shrink-0"
            >
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
