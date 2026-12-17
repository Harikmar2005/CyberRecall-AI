import type {IncidentSeverity, IncidentStatus} from '../types/incident';

export function formatUtcTimestamp(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) {
    return iso;
  }
  return new Intl.DateTimeFormat('en-US', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
    timeZone: 'UTC',
  }).format(date) + ' UTC';
}

export function shortId(id: string): string {
  return id.length > 8 ? id.slice(0, 8) : id;
}

export const SEVERITY_META: Record<
  IncidentSeverity,
  {label: string; textClass: string}
> = {
  critical: {label: 'Critical', textClass: 'text-red-700 font-semibold'},
  high: {label: 'High', textClass: 'text-amber-700 font-semibold'},
  medium: {label: 'Medium', textClass: 'text-slate-800 font-medium'},
  low: {label: 'Low', textClass: 'text-slate-500 font-medium'},
};

export const STATUS_META: Record<
  IncidentStatus,
  {label: string; textClass: string}
> = {
  open: {label: 'Open', textClass: 'text-red-700 font-medium'},
  investigating: {
    label: 'Investigating',
    textClass: 'text-amber-700 font-medium',
  },
  contained: {label: 'Contained', textClass: 'text-blue-700 font-medium'},
  resolved: {label: 'Resolved', textClass: 'text-emerald-700 font-medium'},
  closed: {label: 'Closed', textClass: 'text-slate-500 font-medium'},
};
