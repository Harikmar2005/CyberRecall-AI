import {useState, type FormEvent} from 'react';
import {X} from 'lucide-react';
import type {
  IncidentCreatePayload,
  IncidentSeverity,
  IncidentStatus,
} from '../types/incident';

interface CreateIncidentModalProps {
  open: boolean;
  submitting: boolean;
  serverError: string | null;
  onClose: () => void;
  onSubmit: (payload: IncidentCreatePayload) => Promise<void>;
}

export function CreateIncidentModal({
  open,
  submitting,
  serverError,
  onClose,
  onSubmit,
}: CreateIncidentModalProps) {
  const [title, setTitle] = useState('');
  const [source, setSource] = useState('SIEM');
  const [severity, setSeverity] = useState<IncidentSeverity>('high');
  const [status, setStatus] = useState<IncidentStatus>('open');
  const [description, setDescription] = useState('');
  const [validationError, setValidationError] = useState<string | null>(null);

  if (!open) {
    return null;
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    if (title.trim().length < 3) {
      setValidationError('Title must be at least 3 characters.');
      return;
    }
    if (source.trim().length < 2) {
      setValidationError('Source must be at least 2 characters.');
      return;
    }
    if (description.trim().length < 3) {
      setValidationError('Description must be at least 3 characters.');
      return;
    }

    setValidationError(null);
    await onSubmit({
      title: title.trim(),
      source: source.trim(),
      severity,
      status,
      description: description.trim(),
      detected_at: new Date().toISOString(),
    });
    setTitle('');
    setDescription('');
  }

  const displayedError = validationError || serverError;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="create-incident-heading"
    >
      <div className="w-full max-w-lg bg-white border border-slate-200 rounded-lg shadow-lg overflow-hidden">
        <div className="flex items-center justify-between gap-4 border-b border-slate-200 px-6 py-4">
          <h2
            id="create-incident-heading"
            className="font-display text-lg font-semibold text-slate-900"
          >
            Log Security Incident
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="inline-flex items-center justify-center min-h-[40px] min-w-[40px] rounded-md text-slate-500 hover:bg-slate-100 hover:text-slate-900"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {displayedError && (
            <div className="rounded-md bg-red-50 border border-red-200 px-3.5 py-2.5 text-sm text-red-800">
              {displayedError}
            </div>
          )}

          <div>
            <label
              htmlFor="incident-title"
              className="block text-xs font-semibold text-slate-700"
            >
              Title
            </label>
            <input
              id="incident-title"
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g., Suspicious AWS IAM AssumeRole Spike"
              className="mt-1.5 w-full min-h-[40px] px-3 py-2 text-sm bg-white border border-slate-200 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label
                htmlFor="incident-severity"
                className="block text-xs font-semibold text-slate-700"
              >
                Severity
              </label>
              <select
                id="incident-severity"
                value={severity}
                onChange={(e) =>
                  setSeverity(e.target.value as IncidentSeverity)
                }
                className="mt-1.5 w-full min-h-[40px] px-3 py-2 text-sm bg-white border border-slate-200 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="incident-status"
                className="block text-xs font-semibold text-slate-700"
              >
                Status
              </label>
              <select
                id="incident-status"
                value={status}
                onChange={(e) => setStatus(e.target.value as IncidentStatus)}
                className="mt-1.5 w-full min-h-[40px] px-3 py-2 text-sm bg-white border border-slate-200 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
              >
                <option value="open">Open</option>
                <option value="investigating">Investigating</option>
                <option value="contained">Contained</option>
                <option value="resolved">Resolved</option>
                <option value="closed">Closed</option>
              </select>
            </div>

            <div>
              <label
                htmlFor="incident-source"
                className="block text-xs font-semibold text-slate-700"
              >
                Source
              </label>
              <input
                id="incident-source"
                type="text"
                required
                value={source}
                onChange={(e) => setSource(e.target.value)}
                placeholder="SIEM, EDR, CloudTrail"
                className="mt-1.5 w-full min-h-[40px] px-3 py-2 text-sm bg-white border border-slate-200 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="incident-description"
              className="block text-xs font-semibold text-slate-700"
            >
              Description
            </label>
            <textarea
              id="incident-description"
              required
              rows={4}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Summarize observed indicators, affected hosts, and initial telemetry..."
              className="mt-1.5 w-full px-3 py-2 text-sm bg-white border border-slate-200 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>

          <div className="flex items-center justify-end gap-3 pt-2 border-t border-slate-200">
            <button
              type="button"
              onClick={onClose}
              disabled={submitting}
              className="px-4 py-2 min-h-[40px] rounded-md border border-slate-200 bg-white text-sm font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 min-h-[40px] rounded-md bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {submitting ? 'Saving...' : 'Save Incident'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
