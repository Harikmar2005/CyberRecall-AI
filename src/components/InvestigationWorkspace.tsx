import {useCallback, useEffect, useMemo, useState, type ChangeEvent, type FormEvent} from 'react';
import {
  AlertTriangle,
  Brain,
  CheckCircle2,
  ClipboardCopy,
  Download,
  FileText,
  History,
  Play,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import {getIncident} from '../api/incidents';
import {
  fetchIncidentLogs,
  fetchInvestigation,
  ingestIncidentLogs,
  recordRemediationOutcome,
  startInvestigation,
  validateInvestigation,
} from '../api/investigations';
import type {
  DetectionFinding,
  ExtractedIndicators,
  FindingSource,
  Incident,
  IncidentDetail,
  InvestigationWorkflow,
  LogFormatType,
  LogIngestResponse,
  MemoryQualityFeedbackItem,
  MemoryRelevanceClass,
  NormalizedLogEvent,
  RemediationOutcome,
  RetainIncidentResponse,
} from '../types/incident';
import {
  SEVERITY_META,
  STATUS_META,
  formatUtcTimestamp,
  shortId,
} from '../utils/formatters';

interface InvestigationWorkspaceProps {
  incidents: Incident[];
  selectedIncidentId: string | null;
  onSelectIncidentId: (incidentId: string) => void;
  onOpenCreateIncident: () => void;
  onIncidentUpdated: () => void;
}

const LOG_FORMAT_OPTIONS: Array<{value: LogFormatType; label: string}> = [
  {value: 'auto', label: 'Auto-detect format'},
  {value: 'ssh_auth', label: 'Linux SSH Auth Log'},
  {value: 'firewall', label: 'Firewall Log'},
  {value: 'web_access', label: 'Web Access Log'},
  {value: 'windows_event', label: 'Windows Security Event'},
];

const SOURCE_LABELS: Record<FindingSource, {label: string; className: string}> = {
  current_evidence: {
    label: 'Current Evidence',
    className: 'text-slate-900 font-semibold',
  },
  log_detection: {
    label: 'Log Detection Rule',
    className: 'text-blue-700 font-semibold',
  },
  historical_memory: {
    label: 'Hindsight Memory',
    className: 'text-emerald-700 font-semibold',
  },
  ai_hypothesis: {
    label: 'AI Hypothesis (Unvalidated)',
    className: 'text-amber-700 font-semibold',
  },
};

const SAMPLE_LOGS: Record<'ssh' | 'firewall_web' | 'windows', {format: LogFormatType; text: string}> = {
  ssh: {
    format: 'ssh_auth',
    text: [
      '2026-03-15T02:11:01Z bastion-01 sshd[4101]: Failed password for invalid user admin from 198.51.100.44 port 51204 ssh2',
      '2026-03-15T02:11:09Z bastion-01 sshd[4102]: Failed password for invalid user deploy from 198.51.100.44 port 51208 ssh2',
      '2026-03-15T02:11:18Z bastion-01 sshd[4103]: Failed password for root from 198.51.100.44 port 51212 ssh2',
      '2026-03-15T02:11:27Z bastion-01 sshd[4104]: Failed password for svc_backup from 198.51.100.44 port 51219 ssh2',
      '2026-03-15T02:11:36Z bastion-01 sshd[4105]: Failed password for svc_backup from 198.51.100.44 port 51225 ssh2',
      '2026-03-15T02:12:04Z bastion-01 sshd[4108]: Accepted password for svc_backup from 198.51.100.44 port 51240 ssh2',
    ].join('\n'),
  },
  firewall_web: {
    format: 'auto',
    text: [
      '2026-03-15T04:01:02Z firewall-edge01 action=DENY src_ip=203.0.113.88 dst_ip=10.20.1.15 proto=TCP dpt=22 spt=44910',
      '2026-03-15T04:01:15Z firewall-edge01 action=DENY src_ip=203.0.113.88 dst_ip=10.20.1.15 proto=TCP dpt=445 spt=44912',
      '2026-03-15T04:01:28Z firewall-edge01 action=DENY src_ip=203.0.113.88 dst_ip=10.20.1.15 proto=TCP dpt=3389 spt=44915',
      '203.0.113.88 - - [15/Mar/2026:04:01:40 +0000] "GET /admin/login HTTP/1.1" 401 512',
      '203.0.113.88 - - [15/Mar/2026:04:01:44 +0000] "POST /.env HTTP/1.1" 403 318',
      '203.0.113.88 - - [15/Mar/2026:04:01:49 +0000] "GET /wp-login.php HTTP/1.1" 404 290',
    ].join('\n'),
  },
  windows: {
    format: 'windows_event',
    text: [
      '{"EventID": 4625, "TimeCreated": "2026-03-15T06:30:10Z", "IpAddress": "192.0.2.77", "TargetUserName": "svc_deploy", "Computer": "WIN-DC01", "LogonType": 10}',
      '{"EventID": 4625, "TimeCreated": "2026-03-15T06:30:18Z", "IpAddress": "192.0.2.77", "TargetUserName": "svc_deploy", "Computer": "WIN-DC01", "LogonType": 10}',
      '{"EventID": 4625, "TimeCreated": "2026-03-15T06:30:26Z", "IpAddress": "192.0.2.77", "TargetUserName": "svc_deploy", "Computer": "WIN-DC01", "LogonType": 10}',
      '{"EventID": 4624, "TimeCreated": "2026-03-15T06:31:02Z", "IpAddress": "192.0.2.77", "TargetUserName": "svc_deploy", "Computer": "WIN-DC01", "LogonType": 10}',
    ].join('\n'),
  },
};

function memoryStatusSummary(status: string | null | undefined): {
  label: string;
  toneClass: string;
} {
  switch (status) {
    case 'used':
      return {
        label: 'Hindsight Memory Used (cyberrecall-soc)',
        toneClass: 'border-emerald-200 bg-emerald-50 text-emerald-900',
      };
    case 'none_found':
      return {
        label: 'Hindsight Queried — No Prior Matching Investigations',
        toneClass: 'border-slate-200 bg-slate-50 text-slate-800',
      };
    case 'unavailable':
      return {
        label: 'Hindsight Unavailable — Degraded to Current Evidence Only',
        toneClass: 'border-amber-200 bg-amber-50 text-amber-900',
      };
    case 'disabled':
    default:
      return {
        label: 'Hindsight Disabled — Baseline Current-Evidence Mode',
        toneClass: 'border-slate-200 bg-slate-50 text-slate-800',
      };
  }
}

export function InvestigationWorkspace({
  incidents,
  selectedIncidentId,
  onSelectIncidentId,
  onOpenCreateIncident,
  onIncidentUpdated,
}: InvestigationWorkspaceProps) {
  const effectiveIncidentId = selectedIncidentId ?? incidents[0]?.id ?? null;

  const [incidentDetail, setIncidentDetail] = useState<IncidentDetail | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const [logsState, setLogsState] = useState<LogIngestResponse | null>(null);
  const [rawLogs, setRawLogs] = useState('');
  const [logFormat, setLogFormat] = useState<LogFormatType>('auto');
  const [replaceExistingLogs, setReplaceExistingLogs] = useState(false);
  const [ingestingLogs, setIngestingLogs] = useState(false);
  const [logIngestMessage, setLogIngestMessage] = useState<string | null>(null);

  const [additionalContext, setAdditionalContext] = useState('');
  const [useHindsightMemory, setUseHindsightMemory] = useState(true);
  const [runningInvestigation, setRunningInvestigation] = useState(false);

  const [activeInvestigationId, setActiveInvestigationId] = useState<string | null>(
    null,
  );
  const [workflow, setWorkflow] = useState<InvestigationWorkflow | null>(null);
  const [loadingWorkflow, setLoadingWorkflow] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  // Analyst validation form state
  const [valCategory, setValCategory] = useState('');
  const [valRootCause, setValRootCause] = useState('');
  const [valConfirmedText, setValConfirmedText] = useState('');
  const [valRemediation, setValRemediation] = useState('');
  const [valOutcome, setValOutcome] = useState<RemediationOutcome>('successful');
  const [valNotes, setValNotes] = useState('');
  const [valMemoryUseful, setValMemoryUseful] = useState<'yes' | 'no' | 'na'>('na');
  const [valAcceptedCount, setValAcceptedCount] = useState('0');
  const [valDisruptiveApproved, setValDisruptiveApproved] = useState(false);
  const [valMemoryFeedback, setValMemoryFeedback] = useState<
    Record<string, {classification: MemoryRelevanceClass; notes: string}>
  >({});
  const [valRetainMemory, setValRetainMemory] = useState(true);
  const [validating, setValidating] = useState(false);
  const [updatingRemediation, setUpdatingRemediation] = useState(false);
  const [validationFeedback, setValidationFeedback] = useState<{
    message: string;
    retention: RetainIncidentResponse | null;
    warning: string | null;
  } | null>(null);
  const [copiedReport, setCopiedReport] = useState(false);

  const populateValidationForm = useCallback((wf: InvestigationWorkflow) => {
    setValCategory(wf.attack_category ?? '');
    setValRootCause(wf.root_cause ?? '');
    const confirmedSeed =
      wf.confirmed_findings.length > 0
        ? wf.confirmed_findings
        : (wf.report?.confirmed_evidence.map((item) => item.statement) ?? []);
    setValConfirmedText(confirmedSeed.join('\n'));
    setValRemediation(
      wf.remediation_performed ??
        wf.recommendations[0]?.description ??
        '',
    );
    setValOutcome(
      (wf.remediation_outcome as RemediationOutcome) ?? 'successful',
    );
    setValNotes(wf.analyst_notes ?? '');
    setValMemoryUseful(
      wf.historical_recommendations_useful === true
        ? 'yes'
        : wf.historical_recommendations_useful === false
          ? 'no'
          : 'na',
    );
    setValAcceptedCount(
      String(
        wf.recommendations_accepted_count ??
          wf.recommendations.length ??
          0,
      ),
    );
    setValDisruptiveApproved(wf.disruptive_actions_approved);
    const fbSeed: Record<string, {classification: MemoryRelevanceClass; notes: string}> = {};
    for (const match of wf.historical_matches) {
      const existing = wf.memory_feedback?.find((item) => item.memory_id === match.memory_id);
      fbSeed[match.memory_id] = {
        classification:
          existing?.classification ?? match.analyst_classification ?? 'relevant',
        notes: existing?.notes ?? match.analyst_feedback_notes ?? '',
      };
    }
    setValMemoryFeedback(fbSeed);
  }, []);

  const loadIncidentContext = useCallback(
    async (incidentId: string, preferredInvId?: string | null) => {
      setLoadingDetail(true);
      setDetailError(null);
      setActionError(null);
      setValidationFeedback(null);
      setLogIngestMessage(null);
      try {
        const [detail, existingLogs] = await Promise.all([
          getIncident(incidentId),
          fetchIncidentLogs(incidentId),
        ]);
        setIncidentDetail(detail);
        setLogsState(existingLogs);

        const targetInvId =
          preferredInvId &&
          detail.investigations.some((item) => item.id === preferredInvId)
            ? preferredInvId
            : detail.investigations[0]?.id ?? null;

        setActiveInvestigationId(targetInvId);
        if (targetInvId) {
          setLoadingWorkflow(true);
          try {
            const wf = await fetchInvestigation(targetInvId);
            setWorkflow(wf);
            populateValidationForm(wf);
          } finally {
            setLoadingWorkflow(false);
          }
        } else {
          setWorkflow(null);
        }
      } catch (err) {
        setDetailError(
          err instanceof Error
            ? err.message
            : 'Failed to load incident investigation context.',
        );
      } finally {
        setLoadingDetail(false);
      }
    },
    [populateValidationForm],
  );

  useEffect(() => {
    if (effectiveIncidentId) {
      void loadIncidentContext(effectiveIncidentId);
    } else {
      setIncidentDetail(null);
      setLogsState(null);
      setWorkflow(null);
      setActiveInvestigationId(null);
    }
  }, [effectiveIncidentId, loadIncidentContext]);

  async function handleSelectInvestigationRun(invId: string) {
    setActiveInvestigationId(invId);
    setLoadingWorkflow(true);
    setActionError(null);
    setValidationFeedback(null);
    try {
      const wf = await fetchInvestigation(invId);
      setWorkflow(wf);
      populateValidationForm(wf);
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to load investigation run.',
      );
    } finally {
      setLoadingWorkflow(false);
    }
  }

  async function handleFileUpload(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }
    const text = await file.text();
    setRawLogs(text);
    event.target.value = '';
  }

  async function handleIngestLogs() {
    if (!effectiveIncidentId || !rawLogs.trim()) {
      return;
    }
    setIngestingLogs(true);
    setActionError(null);
    setLogIngestMessage(null);
    try {
      const res = await ingestIncidentLogs(effectiveIncidentId, {
        raw_logs: rawLogs,
        log_format: logFormat,
        replace_existing: replaceExistingLogs,
      });
      setLogsState(res);
      setLogIngestMessage(
        `Ingested ${res.events_ingested} events, triggered ${res.detections_triggered} detection rule matches` +
          (res.prompt_injection_patterns_neutralized > 0
            ? ` (neutralized ${res.prompt_injection_patterns_neutralized} untrusted prompt-injection pattern(s)).`
            : '.'),
      );
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to ingest logs.',
      );
    } finally {
      setIngestingLogs(false);
    }
  }

  async function handleRunInvestigation() {
    if (!effectiveIncidentId) {
      return;
    }
    setRunningInvestigation(true);
    setActionError(null);
    setValidationFeedback(null);
    try {
      const wf = await startInvestigation(effectiveIncidentId, {
        raw_logs: rawLogs.trim() ? rawLogs : undefined,
        log_format: logFormat,
        additional_context: additionalContext.trim()
          ? additionalContext.trim()
          : undefined,
        use_hindsight_memory: useHindsightMemory,
      });
      setWorkflow(wf);
      setActiveInvestigationId(wf.id);
      populateValidationForm(wf);
      setRawLogs('');
      await Promise.all([
        getIncident(effectiveIncidentId).then(setIncidentDetail),
        fetchIncidentLogs(effectiveIncidentId).then(setLogsState),
      ]);
      onIncidentUpdated();
    } catch (err) {
      setActionError(
        err instanceof Error
          ? err.message
          : 'AI Investigation Agent failed to complete.',
      );
    } finally {
      setRunningInvestigation(false);
    }
  }

  async function handleSubmitValidation(event: FormEvent) {
    event.preventDefault();
    if (!workflow) {
      return;
    }
    const confirmedList = valConfirmedText
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean);

    if (confirmedList.length === 0) {
      setActionError(
        'Enter at least one analyst-confirmed finding before validating.',
      );
      return;
    }

    setValidating(true);
    setActionError(null);
    setValidationFeedback(null);
    try {
      const memoryFeedbackPayload: MemoryQualityFeedbackItem[] = workflow.historical_matches.map(
        (match) => {
          const entry = valMemoryFeedback[match.memory_id];
          return {
            memory_id: match.memory_id,
            document_id: match.document_id,
            classification: entry?.classification ?? 'relevant',
            notes: entry?.notes.trim() || null,
          };
        },
      );
      const res = await validateInvestigation(workflow.id, {
        attack_category: valCategory.trim(),
        root_cause: valRootCause.trim(),
        confirmed_findings: confirmedList,
        investigation_steps: workflow.investigation_steps,
        observed_indicators: workflow.observed_indicators,
        remediation_performed: valRemediation.trim(),
        remediation_outcome: valOutcome,
        analyst_notes: valNotes.trim() || null,
        historical_recommendations_useful:
          valMemoryUseful === 'yes'
            ? true
            : valMemoryUseful === 'no'
              ? false
              : null,
        recommendations_accepted_count: Number.parseInt(valAcceptedCount, 10) || 0,
        disruptive_actions_approved: valDisruptiveApproved,
        memory_feedback: memoryFeedbackPayload,
        retain_in_memory: valRetainMemory,
        overwrite_memory: workflow.analyst_validated,
      });
      setWorkflow(res.investigation);
      populateValidationForm(res.investigation);
      setValidationFeedback({
        message: res.memory_retention?.retained
          ? `Analyst validation saved and retained in Hindsight bank ${res.memory_retention.bank_id} (document ${res.memory_retention.document_id}).`
          : 'Analyst validation saved in SQLite.',
        retention: res.memory_retention,
        warning: res.retention_warning ?? null,
      });
      onIncidentUpdated();
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Validation request failed.',
      );
    } finally {
      setValidating(false);
    }
  }

  async function handleUpdateRemediation() {
    if (!workflow) {
      return;
    }
    setUpdatingRemediation(true);
    setActionError(null);
    setValidationFeedback(null);
    try {
      const res = await recordRemediationOutcome(workflow.id, {
        remediation_performed: valRemediation.trim(),
        remediation_outcome: valOutcome,
        disruptive_actions_approved: valDisruptiveApproved,
        analyst_notes: valNotes.trim() || null,
        retain_if_validated: valRetainMemory,
      });
      setWorkflow(res.investigation);
      populateValidationForm(res.investigation);
      setValidationFeedback({
        message: 'Remediation action and outcome updated.',
        retention: res.memory_retention,
        warning: res.retention_warning ?? null,
      });
      onIncidentUpdated();
    } catch (err) {
      setActionError(
        err instanceof Error ? err.message : 'Failed to update remediation outcome.',
      );
    } finally {
      setUpdatingRemediation(false);
    }
  }

  function handleCopyReport() {
    if (!workflow?.report) {
      return;
    }
    void navigator.clipboard?.writeText(
      JSON.stringify(workflow.report, null, 2),
    );
    setCopiedReport(true);
    setTimeout(() => setCopiedReport(false), 2000);
  }

  function handleDownloadReport() {
    if (!workflow?.report) {
      return;
    }
    const blob = new Blob([JSON.stringify(workflow.report, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `cyberrecall-report-${shortId(workflow.id)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  }

  const activeIndicators: ExtractedIndicators = useMemo(() => {
    if (workflow?.report?.indicators) {
      return workflow.report.indicators;
    }
    if (logsState?.extracted_indicators) {
      return logsState.extracted_indicators;
    }
    return {
      ip_addresses: [],
      usernames: [],
      ports: [],
      timestamps: [],
      affected_hosts: [],
    };
  }, [workflow, logsState]);

  const activeDetections: DetectionFinding[] = useMemo(() => {
    if (workflow?.detections && workflow.detections.length > 0) {
      return workflow.detections;
    }
    return logsState?.detections ?? [];
  }, [workflow, logsState]);

  const activeLogEvents: NormalizedLogEvent[] = useMemo(() => {
    if (workflow?.log_events && workflow.log_events.length > 0) {
      return workflow.log_events;
    }
    return logsState?.events ?? [];
  }, [workflow, logsState]);

  if (incidents.length === 0) {
    return (
      <div className="w-full bg-white border border-slate-200 rounded-lg p-8 sm:p-10 text-center">
        <div className="max-w-2xl mx-auto">
          <h1 className="font-display text-xl font-semibold text-slate-900">
            AI Investigation Workspace
          </h1>
          <p className="mt-2 text-sm text-slate-600">
            No security incidents exist in SQLite yet. Create an incident first to upload logs, run the AI Investigation Agent, and recall Hindsight memories.
          </p>
          <div className="mt-5">
            <button
              type="button"
              onClick={onOpenCreateIncident}
              className="inline-flex items-center gap-2 px-4 py-2 min-h-[40px] rounded-md bg-slate-900 text-white text-sm font-medium hover:bg-slate-800"
            >
              <span>Log First Incident</span>
            </button>
          </div>
        </div>
      </div>
    );
  }

  const memBanner = memoryStatusSummary(workflow?.memory_status);

  return (
    <div className="w-full space-y-5">
      <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-4">
        <div className="min-w-0">
          <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900">
            AI Investigation Workspace
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Ingest security telemetry, correlate deterministic detections, query Hindsight SOC memory, and validate findings before retention.
          </p>
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center gap-2 shrink-0">
          <label
            htmlFor="workspace-incident-select"
            className="text-xs font-medium text-slate-500 whitespace-nowrap"
          >
            Active Incident
          </label>
          <select
            id="workspace-incident-select"
            value={effectiveIncidentId ?? ''}
            onChange={(e) => onSelectIncidentId(e.target.value)}
            className="min-h-[40px] w-full sm:w-auto sm:min-w-[300px] lg:min-w-[380px] max-w-full px-3 py-2 text-sm bg-white border border-slate-200 rounded-md text-slate-900 focus:outline-none focus:ring-2 focus:ring-blue-600"
          >
            {incidents.map((inc) => (
              <option key={inc.id} value={inc.id}>
                [{inc.severity.toUpperCase()}] {inc.title} ({shortId(inc.id)})
              </option>
            ))}
          </select>
        </div>
      </div>

      {detailError && (
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800">
          {detailError}
        </div>
      )}

      {actionError && (
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800 flex items-start gap-2.5">
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{actionError}</span>
        </div>
      )}

      {/* 1. Incident Overview & Telemetry Ingestion */}
      {loadingDetail && !incidentDetail ? (
        <section className="bg-white border border-slate-200 rounded-lg p-6">
          <p className="text-sm text-slate-500">Loading incident context...</p>
        </section>
      ) : incidentDetail ? (
        <section
          aria-labelledby="section-incident-overview"
          className="bg-white border border-slate-200 rounded-lg p-6 space-y-5"
        >
          <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4 border-b border-slate-200 pb-4">
            <div className="space-y-1 min-w-0">
              <div className="flex flex-wrap items-center gap-3 text-xs text-slate-500">
                <span className="font-mono tabular-nums">
                  ID: {incidentDetail.id}
                </span>
                <span aria-hidden="true">·</span>
                <span className={SEVERITY_META[incidentDetail.severity].textClass}>
                  Severity: {SEVERITY_META[incidentDetail.severity].label}
                </span>
                <span aria-hidden="true">·</span>
                <span className={STATUS_META[incidentDetail.status].textClass}>
                  Status: {STATUS_META[incidentDetail.status].label}
                </span>
                <span aria-hidden="true">·</span>
                <span>Source: {incidentDetail.source}</span>
              </div>
              <h2
                id="section-incident-overview"
                className="font-display text-lg font-semibold text-slate-900"
              >
                1. Incident Overview — {incidentDetail.title}
              </h2>
              <p className="text-sm text-slate-700 leading-relaxed whitespace-pre-wrap">
                {incidentDetail.description}
              </p>
            </div>

            <div className="text-right shrink-0">
              <p className="text-xs text-slate-500">Detected At</p>
              <p className="font-mono text-xs text-slate-800 tabular-nums mt-0.5">
                {formatUtcTimestamp(incidentDetail.detected_at)}
              </p>
              {incidentDetail.investigations.length > 0 && (
                <div className="mt-3">
                  <label
                    htmlFor="investigation-run-select"
                    className="block text-xs text-slate-500 mb-1"
                  >
                    Investigation Runs ({incidentDetail.investigations.length})
                  </label>
                  <select
                    id="investigation-run-select"
                    value={activeInvestigationId ?? ''}
                    onChange={(e) =>
                      void handleSelectInvestigationRun(e.target.value)
                    }
                    className="min-h-[36px] px-2.5 py-1 text-xs font-mono bg-slate-50 border border-slate-200 rounded text-slate-800"
                  >
                    {incidentDetail.investigations.map((run) => (
                      <option key={run.id} value={run.id}>
                        {shortId(run.id)} — {run.status}
                        {run.analyst_validated ? ' (Validated)' : ''}
                      </option>
                    ))}
                  </select>
                </div>
              )}
            </div>
          </div>

          {/* Log Ingestion & AI Agent Trigger Controls */}
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">
                  Security Log Ingestion &amp; Agent Controls
                </h3>
                <p className="text-xs text-slate-500">
                  Stored events: <span className="font-mono tabular-nums font-medium text-slate-800">{activeLogEvents.length}</span> · Triggered detections:{' '}
                  <span className="font-mono tabular-nums font-medium text-slate-800">{activeDetections.length}</span>
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setLogFormat(SAMPLE_LOGS.ssh.format);
                    setRawLogs(SAMPLE_LOGS.ssh.text);
                  }}
                  className="px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded transition-colors"
                >
                  Load SSH Brute-Force Sample
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setLogFormat(SAMPLE_LOGS.firewall_web.format);
                    setRawLogs(SAMPLE_LOGS.firewall_web.text);
                  }}
                  className="px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded transition-colors"
                >
                  Load Firewall + Web Sample
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setLogFormat(SAMPLE_LOGS.windows.format);
                    setRawLogs(SAMPLE_LOGS.windows.text);
                  }}
                  className="px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded transition-colors"
                >
                  Load Windows Event Sample
                </button>
                <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 border border-slate-200 bg-white hover:bg-slate-50 rounded cursor-pointer">
                  <Upload className="h-3.5 w-3.5" />
                  <span>Upload Log File</span>
                  <input
                    type="file"
                    accept=".log,.txt,.json,.csv"
                    onChange={(e) => void handleFileUpload(e)}
                    className="sr-only"
                  />
                </label>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
              <div className="lg:col-span-8 min-w-0 flex flex-col justify-between space-y-2.5">
                <textarea
                  rows={7}
                  value={rawLogs}
                  onChange={(e) => setRawLogs(e.target.value)}
                  placeholder="Paste Linux sshd auth logs, firewall logs, web access logs, or Windows Security Event JSON lines (optional if logs were already ingested)..."
                  aria-label="Raw security logs"
                  className="w-full min-h-[168px] flex-1 p-3 font-mono text-xs bg-slate-50 border border-slate-200 rounded-md text-slate-900 placeholder:text-slate-400 focus:bg-white focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-3">
                    <select
                      value={logFormat}
                      onChange={(e) =>
                        setLogFormat(e.target.value as LogFormatType)
                      }
                      aria-label="Log format"
                      className="min-h-[36px] px-2.5 py-1.5 text-xs bg-white border border-slate-200 rounded-md text-slate-700"
                    >
                      {LOG_FORMAT_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                    <label className="inline-flex items-center gap-2 text-xs text-slate-600">
                      <input
                        type="checkbox"
                        checked={replaceExistingLogs}
                        onChange={(e) => setReplaceExistingLogs(e.target.checked)}
                        className="rounded border-slate-300 text-slate-900"
                      />
                      <span>Replace existing incident logs</span>
                    </label>
                  </div>

                  <button
                    type="button"
                    disabled={ingestingLogs || !rawLogs.trim()}
                    onClick={() => void handleIngestLogs()}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 min-h-[36px] rounded-md border border-slate-200 bg-white text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
                  >
                    <span>{ingestingLogs ? 'Ingesting...' : 'Ingest & Run Detections'}</span>
                  </button>
                </div>
              </div>

              <div className="lg:col-span-4 min-w-0 space-y-3 bg-slate-50 border border-slate-200 rounded-md p-4 flex flex-col justify-between">
                <div className="space-y-3">
                  <div>
                    <label
                      htmlFor="agent-extra-context"
                      className="block text-xs font-medium text-slate-700 mb-1"
                    >
                      Additional Analyst Context (Optional)
                    </label>
                    <textarea
                      id="agent-extra-context"
                      rows={3}
                      value={additionalContext}
                      onChange={(e) => setAdditionalContext(e.target.value)}
                      placeholder="e.g. Bastion host holds legacy CI runner keys; check lateral access."
                      className="w-full p-2 text-xs bg-white border border-slate-200 rounded text-slate-900 placeholder:text-slate-400"
                    />
                  </div>

                  <label className="flex items-start gap-2 text-xs text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={useHindsightMemory}
                      onChange={(e) => setUseHindsightMemory(e.target.checked)}
                      className="mt-0.5 rounded border-slate-300 text-slate-900"
                    />
                    <span>
                      Query Hindsight memory (<span className="font-mono">cyberrecall-soc</span>) during investigation
                    </span>
                  </label>
                </div>

                <button
                  type="button"
                  disabled={runningInvestigation}
                  onClick={() => void handleRunInvestigation()}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 min-h-[42px] rounded-md bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 disabled:opacity-50 transition-colors"
                >
                  <Play className="h-4 w-4 shrink-0" />
                  <span>
                    {runningInvestigation
                      ? 'Running AI Investigation...'
                      : 'Run AI Investigation'}
                  </span>
                </button>
              </div>
            </div>

            {logIngestMessage && (
              <p className="text-xs font-medium text-emerald-700">
                {logIngestMessage}
              </p>
            )}
          </div>
        </section>
      ) : null}

      {/* Pre-investigation Log/Detection Preview or Active Investigation Sections 2-10 */}
      {loadingWorkflow ? (
        <section className="bg-white border border-slate-200 rounded-lg p-6">
          <p className="text-sm text-slate-500">
            Loading AI investigation details...
          </p>
        </section>
      ) : (
        <>
          {/* 2. AI Investigation Summary */}
          {workflow && (
            <section
              aria-labelledby="section-ai-summary"
              className="bg-white border border-slate-200 rounded-lg p-6 space-y-4"
            >
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <h2
                  id="section-ai-summary"
                  className="font-display text-lg font-semibold text-slate-900"
                >
                  2. AI Investigation Summary
                </h2>
                <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-600 tabular-nums">
                  <span>
                    Provider: {workflow.llm_provider ?? '--'} /{' '}
                    {workflow.llm_model ?? '--'}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>
                    Duration:{' '}
                    {workflow.duration_ms !== null
                      ? `${workflow.duration_ms} ms`
                      : '--'}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>
                    Steps Reused: {workflow.steps_reused_from_history}/
                    {workflow.steps_recommended_count}
                  </span>
                  {workflow.evidence_validation && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span>
                        Evidence Coverage:{' '}
                        {Math.round(workflow.evidence_validation.traceable_evidence_coverage * 100)}%
                      </span>
                    </>
                  )}
                  {(workflow.prompt_injection_attempts_count ?? 0) > 0 && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="text-amber-700 font-semibold">
                        Injections Neutralized: {workflow.prompt_injection_attempts_count}
                      </span>
                    </>
                  )}
                </div>
              </div>

              {/* Explicit Hindsight Memory Status Indicator */}
              <div className={`rounded-md border p-3.5 text-sm ${memBanner.toneClass}`}>
                <div className="flex items-start gap-2.5">
                  <Brain className="h-4 w-4 shrink-0 mt-0.5" />
                  <div className="space-y-1">
                    <p className="font-semibold">{memBanner.label}</p>
                    {workflow.memory_warning ? (
                      <p className="text-xs leading-relaxed">
                        {workflow.memory_warning}
                      </p>
                    ) : (
                      <p className="text-xs">
                        Retrieved{' '}
                        <span className="font-mono tabular-nums font-semibold">
                          {workflow.historical_memories_retrieved}
                        </span>{' '}
                        validated historical investigation memory item(s) to inform root-cause comparison and recommendations.
                      </p>
                    )}
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-1">
                <div>
                  <p className="text-xs font-medium text-slate-500">
                    Attack Category
                  </p>
                  <p className="mt-1 text-sm font-semibold text-slate-900">
                    {workflow.attack_category ?? 'Uncategorized'}
                  </p>
                </div>
                <div className="md:col-span-2">
                  <p className="text-xs font-medium text-slate-500">
                    Proposed Root Cause
                  </p>
                  <p className="mt-1 text-sm text-slate-800">
                    {workflow.root_cause ?? 'No root cause proposed yet.'}
                  </p>
                </div>
              </div>

              <div>
                <p className="text-xs font-medium text-slate-500">
                  Executive Summary
                </p>
                <p className="mt-1 text-sm text-slate-800 leading-relaxed whitespace-pre-wrap">
                  {workflow.summary ?? 'No executive summary recorded.'}
                </p>
              </div>
            </section>
          )}

          {/* 3. Evidence & Suspicious Indicators */}
          {(workflow || activeDetections.length > 0 || activeLogEvents.length > 0) && (
            <section
              aria-labelledby="section-indicators-detections"
              className="bg-white border border-slate-200 rounded-lg p-6 space-y-5"
            >
              <h2
                id="section-indicators-detections"
                className="font-display text-lg font-semibold text-slate-900"
              >
                3. Evidence &amp; Suspicious Indicators
              </h2>

              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4 border border-slate-200 rounded-md p-4 bg-slate-50">
                <div>
                  <p className="text-xs font-medium text-slate-500">
                    IP Addresses
                  </p>
                  <p className="mt-1 font-mono text-xs text-slate-900 break-words">
                    {activeIndicators.ip_addresses.length > 0
                      ? activeIndicators.ip_addresses.join(', ')
                      : '--'}
                  </p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">
                    Usernames
                  </p>
                  <p className="mt-1 font-mono text-xs text-slate-900 break-words">
                    {activeIndicators.usernames.length > 0
                      ? activeIndicators.usernames.join(', ')
                      : '--'}
                  </p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">Ports</p>
                  <p className="mt-1 font-mono text-xs text-slate-900 tabular-nums">
                    {activeIndicators.ports.length > 0
                      ? activeIndicators.ports.join(', ')
                      : '--'}
                  </p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">
                    Affected Hosts
                  </p>
                  <p className="mt-1 font-mono text-xs text-slate-900 break-words">
                    {activeIndicators.affected_hosts.length > 0
                      ? activeIndicators.affected_hosts.join(', ')
                      : '--'}
                  </p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">
                    Timestamps Observed
                  </p>
                  <p className="mt-1 font-mono text-xs text-slate-900 tabular-nums">
                    {activeIndicators.timestamps.length > 0
                      ? `${activeIndicators.timestamps.length} recorded`
                      : '--'}
                  </p>
                </div>
              </div>

              <div>
                <h3 className="text-sm font-semibold text-slate-900 mb-2">
                  Deterministic Security Detection Matches ({activeDetections.length})
                </h3>
                {activeDetections.length === 0 ? (
                  <p className="text-sm text-slate-500">
                    No deterministic detection rules triggered for the current incident logs.
                  </p>
                ) : (
                  <div className="divide-y divide-slate-200 border border-slate-200 rounded-md">
                    {activeDetections.map((det) => (
                      <div key={det.id} className="p-4 space-y-1.5">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2.5">
                            <span className="font-mono text-xs font-semibold text-slate-900">
                              {det.rule_id}
                            </span>
                            <span className="text-sm font-semibold text-slate-900">
                              {det.rule_name}
                            </span>
                            {det.mitre_technique_id && (
                              <span className="font-mono text-xs text-blue-700 font-medium">
                                MITRE {det.mitre_technique_id}
                                {det.mitre_tactic ? ` (${det.mitre_tactic})` : ''}
                              </span>
                            )}
                          </div>
                          <div className="flex items-center gap-3 text-xs">
                            <span className={SEVERITY_META[det.severity].textClass}>
                              {SEVERITY_META[det.severity].label}
                            </span>
                            <span className="font-mono text-slate-600 tabular-nums">
                              Confidence {(det.confidence * 100).toFixed(0)}%
                            </span>
                          </div>
                        </div>
                        <p className="text-sm text-slate-700">{det.description}</p>
                        <p className="font-mono text-xs text-slate-500 break-words">
                          Evidence Refs: {det.evidence_refs.join(', ')}
                        </p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </section>
          )}

          {/* 4. Event Timeline */}
          {(workflow || activeLogEvents.length > 0) && (
            <section
              aria-labelledby="section-event-timeline"
              className="bg-white border border-slate-200 rounded-lg overflow-hidden"
            >
              <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
                <h2
                  id="section-event-timeline"
                  className="font-display text-lg font-semibold text-slate-900"
                >
                  4. Event Timeline
                </h2>
                <span className="font-mono text-xs text-slate-500 tabular-nums">
                  {workflow ? workflow.event_timeline.length : activeLogEvents.length} events
                </span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                      <th className="py-2.5 pl-6 pr-3 whitespace-nowrap">Timestamp</th>
                      <th className="py-2.5 px-3 whitespace-nowrap">Ref</th>
                      <th className="py-2.5 px-3 whitespace-nowrap">Source</th>
                      <th className="py-2.5 px-3 whitespace-nowrap">Actor</th>
                      <th className="py-2.5 px-3">Event Summary</th>
                      <th className="py-2.5 pl-3 pr-6 whitespace-nowrap">Outcome</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 text-xs">
                    {(workflow
                      ? workflow.event_timeline
                      : activeLogEvents.map((ev) => ({
                          timestamp: ev.timestamp,
                          event_ref: ev.event_ref,
                          source_type: ev.log_format,
                          actor: ev.source_ip ?? ev.username,
                          summary: ev.sanitized_message,
                          outcome: ev.outcome,
                        }))
                    ).map((item, idx) => (
                      <tr key={`${item.event_ref}-${idx}`}>
                        <td className="py-2.5 pl-6 pr-3 font-mono text-slate-600 whitespace-nowrap tabular-nums">
                          {item.timestamp ? formatUtcTimestamp(item.timestamp) : '--'}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-700 whitespace-nowrap">
                          {item.event_ref}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-600 whitespace-nowrap">
                          {item.source_type}
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-800 whitespace-nowrap">
                          {item.actor ?? '--'}
                        </td>
                        <td className="py-2.5 px-3 text-slate-800 min-w-[240px] break-words">
                          {item.summary}
                        </td>
                        <td
                          className={`py-2.5 pl-3 pr-6 font-medium whitespace-nowrap ${
                            item.outcome === 'failure' || item.outcome === 'denied'
                              ? 'text-red-700'
                              : item.outcome === 'success'
                                ? 'text-emerald-700'
                                : 'text-slate-700'
                          }`}
                        >
                          {item.outcome}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          )}

          {workflow && (
            <>
              {/* 5. Historical Hindsight Memories */}
              <section
                aria-labelledby="section-historical-memories"
                className="bg-white border border-slate-200 rounded-lg p-6 space-y-4"
              >
                <div className="flex items-center justify-between gap-2">
                  <h2
                    id="section-historical-memories"
                    className="font-display text-lg font-semibold text-slate-900 flex items-center gap-2"
                  >
                    <History className="h-5 w-5 text-slate-700" />
                    <span>5. Historical Hindsight Memories</span>
                  </h2>
                  <span className="font-mono text-xs text-slate-500 tabular-nums">
                    {workflow.historical_matches.length} matched
                  </span>
                </div>

                {workflow.historical_matches.length === 0 ? (
                  <p className="text-sm text-slate-600">
                    {workflow.memory_warning ??
                      'No historical Hindsight memories were recalled for this investigation.'}
                  </p>
                ) : (
                  <div className="divide-y divide-slate-200 border border-slate-200 rounded-md">
                    {workflow.historical_matches.map((match) => (
                      <div key={match.memory_id} className="p-4 space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-3 text-xs font-mono text-slate-600">
                            <span>Memory: {shortId(match.memory_id)}</span>
                            {match.document_id && (
                              <span>Doc: {match.document_id}</span>
                            )}
                            {match.analyst_classification && (
                              <span className="font-semibold text-blue-700">
                                Feedback: {match.analyst_classification}
                              </span>
                            )}
                          </div>
                          {match.similarity_score !== null && (
                            <span className="font-mono text-xs font-semibold text-emerald-700 tabular-nums">
                              Similarity {(match.similarity_score * 100).toFixed(0)}%
                            </span>
                          )}
                        </div>
                        <p className="text-sm text-slate-900">
                          {match.historical_summary}
                        </p>
                        {match.retrieval_reason && (
                          <p className="text-xs text-slate-600">
                            <span className="font-semibold text-slate-800">
                              Why Retrieved:{' '}
                            </span>
                            {match.retrieval_reason}
                          </p>
                        )}
                        <p className="text-xs text-slate-600">
                          <span className="font-semibold text-slate-800">
                            Relevance to Current Incident:{' '}
                          </span>
                          {match.relevance_explanation}
                        </p>
                        {match.applicability_assessment && (
                          <p className="text-xs text-slate-600">
                            <span className="font-semibold text-slate-800">
                              Prior Remediation Applicability:{' '}
                            </span>
                            {match.applicability_assessment}
                          </p>
                        )}
                        {match.verification_needed && match.verification_needed.length > 0 && (
                          <p className="text-xs text-amber-800">
                            <span className="font-semibold">Independent Verification Needed: </span>
                            {match.verification_needed.join('; ')}
                          </p>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </section>

              {/* 6. Historical Root Causes & Remediation Outcomes */}
              <section
                aria-labelledby="section-historical-comparison"
                className="bg-white border border-slate-200 rounded-lg p-6 space-y-4"
              >
                <h2
                  id="section-historical-comparison"
                  className="font-display text-lg font-semibold text-slate-900"
                >
                  6. Historical Root Causes &amp; Remediation Outcomes
                </h2>

                {workflow.historical_matches.length === 0 ? (
                  <p className="text-sm text-slate-600">
                    Historical root-cause and remediation comparisons are unavailable when no prior Hindsight memories match.
                  </p>
                ) : (
                  <div className="overflow-x-auto border border-slate-200 rounded-md">
                    <table className="w-full text-left border-collapse">
                      <thead>
                        <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                          <th className="py-2.5 pl-4 pr-3">Memory / Doc</th>
                          <th className="py-2.5 px-3">Historical Root Cause</th>
                          <th className="py-2.5 px-3">Remediation &amp; Outcome</th>
                          <th className="py-2.5 px-3">Shared Indicators</th>
                          <th className="py-2.5 pl-3 pr-4">Unique Differences</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 text-xs">
                        {workflow.historical_matches.map((match) => (
                          <tr key={`${match.memory_id}-cmp`} className="align-top">
                            <td className="py-3 pl-4 pr-3 font-mono text-slate-700 whitespace-nowrap">
                              {match.document_id ?? shortId(match.memory_id)}
                            </td>
                            <td className="py-3 px-3 text-slate-800">
                              {match.historical_root_cause ?? 'Not recorded'}
                            </td>
                            <td className="py-3 px-3 text-slate-800 space-y-1">
                              <p>{match.historical_remediation ?? 'Not recorded'}</p>
                              {match.historical_outcome && (
                                <p className="font-semibold text-emerald-700 capitalize">
                                  Outcome: {match.historical_outcome}
                                </p>
                              )}
                            </td>
                            <td className="py-3 px-3 font-mono text-slate-700">
                              {match.shared_indicators.length > 0
                                ? match.shared_indicators.join(', ')
                                : '--'}
                            </td>
                            <td className="py-3 pl-3 pr-4 text-slate-700">
                              {match.unique_differences.length > 0
                                ? match.unique_differences.join('; ')
                                : '--'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              {/* 7. AI Recommendations */}
              <section
                aria-labelledby="section-recommendations"
                className="bg-white border border-slate-200 rounded-lg p-6 space-y-4"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2
                    id="section-recommendations"
                    className="font-display text-lg font-semibold text-slate-900"
                  >
                    7. AI Recommendations
                  </h2>
                  <p className="text-xs font-medium text-amber-800">
                    Disruptive containment actions are never auto-executed and always require explicit analyst approval.
                  </p>
                </div>

                <div className="divide-y divide-slate-200 border border-slate-200 rounded-md">
                  {workflow.recommendations.map((rec, idx) => {
                    const srcMeta = SOURCE_LABELS[rec.source];
                    return (
                      <div key={`${rec.title}-${idx}`} className="p-4 space-y-2">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2.5">
                            <span className="text-sm font-semibold text-slate-900">
                              {rec.title}
                            </span>
                            <span className="text-xs font-mono uppercase text-slate-600">
                              [{rec.category}]
                            </span>
                          </div>
                          <div className="flex flex-wrap items-center gap-3 text-xs">
                            <span className={srcMeta.className}>
                              Source: {srcMeta.label}
                            </span>
                            {rec.requires_analyst_approval && (
                              <span className="font-semibold text-amber-700">
                                {rec.is_disruptive
                                  ? 'Disruptive · Requires Analyst Approval'
                                  : 'Requires Analyst Review'}
                              </span>
                            )}
                          </div>
                        </div>
                        <p className="text-sm text-slate-800">{rec.description}</p>
                        <p className="text-xs text-slate-600">
                          <span className="font-semibold text-slate-700">Rationale: </span>
                          {rec.rationale}
                        </p>
                        {rec.historical_basis && (
                          <p className="text-xs text-emerald-700">
                            <span className="font-semibold">Historical Basis: </span>
                            {rec.historical_basis}
                          </p>
                        )}
                      </div>
                    );
                  })}
                </div>
              </section>

              {/* 8. Confidence & Uncertainty (Evidence vs AI Hypotheses Separation) */}
              <section
                aria-labelledby="section-confidence-uncertainty"
                className="bg-white border border-slate-200 rounded-lg p-6 space-y-5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2
                    id="section-confidence-uncertainty"
                    className="font-display text-lg font-semibold text-slate-900"
                  >
                    8. Confidence, Uncertainty &amp; Fact Separation
                  </h2>
                  <div className="font-mono text-sm font-semibold text-slate-900 tabular-nums">
                    Confidence:{' '}
                    <span className="capitalize">
                      {workflow.confidence_level ?? '--'}
                    </span>{' '}
                    (
                    {workflow.confidence_score !== null
                      ? `${Math.round(workflow.confidence_score * 100)}%`
                      : '--'}
                    )
                  </div>
                </div>

                <div className="space-y-2 text-sm text-slate-700">
                  <p>{workflow.confidence_explanation}</p>
                  {workflow.evidence_validation && (
                    <div className="rounded-md border border-slate-200 bg-slate-50 p-3 text-xs space-y-1">
                      <p className="font-semibold text-slate-900">
                        Server-Side Evidence Reference Validation:{' '}
                        {workflow.evidence_validation.validated
                          ? 'Passed (100% traceable current evidence refs)'
                          : `${workflow.evidence_validation.flagged_or_demoted_count} unsupported finding(s) demoted to AI hypotheses`}
                      </p>
                      {workflow.evidence_validation.rejected_evidence_refs.length > 0 && (
                        <p className="font-mono text-amber-800">
                          Rejected Refs: {workflow.evidence_validation.rejected_evidence_refs.join(', ')}
                        </p>
                      )}
                      {workflow.evidence_validation.fabricated_indicators_detected.length > 0 && (
                        <p className="font-mono text-red-700">
                          Flagged Unobserved Indicators: {workflow.evidence_validation.fabricated_indicators_detected.join(', ')}
                        </p>
                      )}
                    </div>
                  )}
                  {workflow.report?.uncertainty_notes &&
                    workflow.report.uncertainty_notes.length > 0 && (
                      <div className="pt-1">
                        <p className="text-xs font-semibold text-slate-600">
                          Uncertainty &amp; Gaps
                        </p>
                        <ul className="mt-1 list-disc pl-5 text-xs text-slate-600 space-y-1">
                          {workflow.report.uncertainty_notes.map((note, idx) => (
                            <li key={idx}>{note}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 pt-2 border-t border-slate-200">
                  <div className="min-w-0 space-y-2">
                    <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-1.5">
                      <ShieldCheck className="h-4 w-4 text-emerald-700" />
                      <span>Observed Evidence (Current Logs &amp; Incident)</span>
                    </h3>
                    <ul className="space-y-2 text-xs text-slate-800">
                      {(workflow.report?.confirmed_evidence ?? []).map((ev, idx) => (
                        <li
                          key={idx}
                          className="p-2.5 border border-slate-200 rounded bg-slate-50"
                        >
                          <p>{ev.statement}</p>
                          <p className="mt-1 font-mono text-slate-500">
                            {SOURCE_LABELS[ev.source].label} · Refs:{' '}
                            {ev.evidence_refs.join(', ')}
                          </p>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div className="min-w-0 space-y-2">
                    <h3 className="text-sm font-semibold text-amber-800 flex items-center gap-1.5">
                      <ShieldAlert className="h-4 w-4 text-amber-700" />
                      <span>AI Hypotheses (Unvalidated — Never Retained Directly)</span>
                    </h3>
                    {workflow.ai_hypotheses.length === 0 ? (
                      <p className="text-xs text-slate-500">
                        No speculative hypotheses generated.
                      </p>
                    ) : (
                      <ul className="space-y-2 text-xs text-slate-800">
                        {(workflow.report?.ai_hypotheses ?? []).map((hyp, idx) => (
                          <li
                            key={idx}
                            className="p-2.5 border border-amber-200 rounded bg-amber-50/50"
                          >
                            <p>{hyp.statement}</p>
                            <p className="mt-1 font-mono text-amber-800">
                              AI Hypothesis · Refs:{' '}
                              {hyp.evidence_refs.length > 0
                                ? hyp.evidence_refs.join(', ')
                                : 'Inference'}
                            </p>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              </section>

              {/* 9. Analyst Validation Controls */}
              <section
                aria-labelledby="section-analyst-validation"
                className="bg-white border border-slate-200 rounded-lg p-6 space-y-5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-3">
                  <div>
                    <h2
                      id="section-analyst-validation"
                      className="font-display text-lg font-semibold text-slate-900"
                    >
                      9. Analyst Validation &amp; Hindsight Retention Controls
                    </h2>
                    <p className="text-xs text-slate-600 mt-0.5">
                      Only analyst-confirmed findings, root cause, and remediation outcomes are retained in Hindsight (<span className="font-mono">cyberrecall-soc</span>). AI hypotheses remain separated.
                    </p>
                  </div>
                  <div className="text-xs font-semibold">
                    {workflow.analyst_validated ? (
                      <span className="inline-flex items-center gap-1.5 text-emerald-700">
                        <CheckCircle2 className="h-4 w-4" />
                        <span>Analyst Validated</span>
                      </span>
                    ) : (
                      <span className="text-amber-700">
                        Awaiting Analyst Validation
                      </span>
                    )}
                  </div>
                </div>

                {validationFeedback && (
                  <div className="rounded-md border border-emerald-200 bg-emerald-50 p-3.5 text-xs text-emerald-900 space-y-1">
                    <p className="font-semibold">{validationFeedback.message}</p>
                    {validationFeedback.retention?.duplicate_prevented && (
                      <p>
                        Deduplication check: existing Hindsight document was preserved without creating duplicate memory entries.
                      </p>
                    )}
                    {validationFeedback.warning && (
                      <p className="text-amber-800 font-medium">
                        Warning: {validationFeedback.warning}
                      </p>
                    )}
                  </div>
                )}

                <form onSubmit={(e) => void handleSubmitValidation(e)} className="space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                      <label
                        htmlFor="val-attack-category"
                        className="block text-xs font-medium text-slate-700 mb-1"
                      >
                        Confirmed Attack Category
                      </label>
                      <input
                        id="val-attack-category"
                        type="text"
                        required
                        value={valCategory}
                        onChange={(e) => setValCategory(e.target.value)}
                        className="w-full min-h-[40px] px-3 py-2 text-sm bg-white border border-slate-200 rounded-md text-slate-900"
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="val-remediation-outcome"
                        className="block text-xs font-medium text-slate-700 mb-1"
                      >
                        Remediation Outcome
                      </label>
                      <select
                        id="val-remediation-outcome"
                        value={valOutcome}
                        onChange={(e) =>
                          setValOutcome(e.target.value as RemediationOutcome)
                        }
                        className="w-full min-h-[40px] px-3 py-2 text-sm bg-white border border-slate-200 rounded-md text-slate-900"
                      >
                        <option value="successful">Successful</option>
                        <option value="partial">Partial</option>
                        <option value="failed">Failed</option>
                        <option value="inconclusive">Inconclusive</option>
                      </select>
                    </div>
                  </div>

                  <div>
                    <label
                      htmlFor="val-root-cause"
                      className="block text-xs font-medium text-slate-700 mb-1"
                    >
                      Confirmed Root Cause
                    </label>
                    <input
                      id="val-root-cause"
                      type="text"
                      required
                      value={valRootCause}
                      onChange={(e) => setValRootCause(e.target.value)}
                      className="w-full min-h-[40px] px-3 py-2 text-sm bg-white border border-slate-200 rounded-md text-slate-900"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="val-confirmed-findings"
                      className="block text-xs font-medium text-slate-700 mb-1"
                    >
                      Analyst-Confirmed Findings (one verified fact per line)
                    </label>
                    <textarea
                      id="val-confirmed-findings"
                      rows={4}
                      required
                      value={valConfirmedText}
                      onChange={(e) => setValConfirmedText(e.target.value)}
                      className="w-full p-3 text-xs bg-white border border-slate-200 rounded-md text-slate-900"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="val-remediation-performed"
                      className="block text-xs font-medium text-slate-700 mb-1"
                    >
                      Remediation Performed
                    </label>
                    <textarea
                      id="val-remediation-performed"
                      rows={2}
                      required
                      value={valRemediation}
                      onChange={(e) => setValRemediation(e.target.value)}
                      placeholder="Describe containment/remediation steps executed after analyst approval."
                      className="w-full p-3 text-sm bg-white border border-slate-200 rounded-md text-slate-900"
                    />
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <div>
                      <label
                        htmlFor="val-memory-useful"
                        className="block text-xs font-medium text-slate-700 mb-1"
                      >
                        Were Hindsight Matches Useful?
                      </label>
                      <select
                        id="val-memory-useful"
                        value={valMemoryUseful}
                        onChange={(e) =>
                          setValMemoryUseful(e.target.value as 'yes' | 'no' | 'na')
                        }
                        className="w-full min-h-[40px] px-3 py-2 text-sm bg-white border border-slate-200 rounded-md text-slate-900"
                      >
                        <option value="na">Not applicable / No matches</option>
                        <option value="yes">Yes — accelerated investigation</option>
                        <option value="no">No — not helpful</option>
                      </select>
                    </div>
                    <div>
                      <label
                        htmlFor="val-accepted-count"
                        className="block text-xs font-medium text-slate-700 mb-1"
                      >
                        Recommendations Accepted Count
                      </label>
                      <input
                        id="val-accepted-count"
                        type="number"
                        min={0}
                        max={20}
                        value={valAcceptedCount}
                        onChange={(e) => setValAcceptedCount(e.target.value)}
                        className="w-full min-h-[40px] px-3 py-2 font-mono text-sm bg-white border border-slate-200 rounded-md text-slate-900"
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="val-analyst-notes"
                        className="block text-xs font-medium text-slate-700 mb-1"
                      >
                        Analyst Notes
                      </label>
                      <input
                        id="val-analyst-notes"
                        type="text"
                        value={valNotes}
                        onChange={(e) => setValNotes(e.target.value)}
                        placeholder="Optional review notes"
                        className="w-full min-h-[40px] px-3 py-2 text-sm bg-white border border-slate-200 rounded-md text-slate-900"
                      />
                    </div>
                  </div>

                  {workflow.historical_matches.length > 0 && (
                    <div className="border border-slate-200 rounded-md p-4 bg-slate-50 space-y-3">
                      <p className="text-xs font-semibold text-slate-900">
                        Memory Quality Feedback (Per Recalled Investigation)
                      </p>
                      <div className="space-y-2.5">
                        {workflow.historical_matches.map((match) => {
                          const currentFb = valMemoryFeedback[match.memory_id] ?? {
                            classification: 'relevant' as MemoryRelevanceClass,
                            notes: '',
                          };
                          return (
                            <div
                              key={`${match.memory_id}-fb`}
                              className="grid grid-cols-1 md:grid-cols-3 gap-2.5 bg-white border border-slate-200 rounded p-3 items-center"
                            >
                              <div className="text-xs">
                                <p className="font-mono font-semibold text-slate-900">
                                  {match.document_id ?? shortId(match.memory_id)}
                                </p>
                                <p className="text-slate-500 truncate">
                                  {match.relevance_explanation}
                                </p>
                              </div>
                              <select
                                aria-label={`Relevance classification for ${match.memory_id}`}
                                value={currentFb.classification}
                                onChange={(e) =>
                                  setValMemoryFeedback((prev) => ({
                                    ...prev,
                                    [match.memory_id]: {
                                      ...currentFb,
                                      classification: e.target.value as MemoryRelevanceClass,
                                    },
                                  }))
                                }
                                className="min-h-[36px] px-2.5 py-1.5 text-xs bg-white border border-slate-200 rounded text-slate-800"
                              >
                                <option value="relevant">Relevant</option>
                                <option value="partially_relevant">Partially Relevant</option>
                                <option value="irrelevant">Irrelevant</option>
                              </select>
                              <input
                                type="text"
                                aria-label={`Feedback notes for ${match.memory_id}`}
                                value={currentFb.notes}
                                onChange={(e) =>
                                  setValMemoryFeedback((prev) => ({
                                    ...prev,
                                    [match.memory_id]: {
                                      ...currentFb,
                                      notes: e.target.value,
                                    },
                                  }))
                                }
                                placeholder="Why relevant or not applicable?"
                                className="min-h-[36px] px-2.5 py-1.5 text-xs bg-white border border-slate-200 rounded text-slate-800"
                              />
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  <div className="flex flex-wrap items-center gap-6 pt-1">
                    <label className="inline-flex items-center gap-2 text-xs text-slate-800 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={valDisruptiveApproved}
                        onChange={(e) => setValDisruptiveApproved(e.target.checked)}
                        className="rounded border-slate-300 text-slate-900"
                      />
                      <span>
                        Explicitly approve disruptive containment action(s)
                      </span>
                    </label>

                    <label className="inline-flex items-center gap-2 text-xs text-slate-800 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={valRetainMemory}
                        onChange={(e) => setValRetainMemory(e.target.checked)}
                        className="rounded border-slate-300 text-slate-900"
                      />
                      <span>
                        Retain validated investigation in Hindsight (<span className="font-mono">cyberrecall-soc</span>)
                      </span>
                    </label>
                  </div>

                  <div className="flex flex-wrap items-center gap-3 pt-2">
                    <button
                      type="submit"
                      disabled={validating}
                      className="inline-flex items-center gap-2 px-4 py-2 min-h-[40px] rounded-md bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 disabled:opacity-50"
                    >
                      <ShieldCheck className="h-4 w-4" />
                      <span>
                        {validating
                          ? 'Validating...'
                          : valRetainMemory
                            ? 'Validate & Retain in Hindsight'
                            : 'Save Analyst Validation'}
                      </span>
                    </button>

                    {workflow.analyst_validated && (
                      <button
                        type="button"
                        disabled={updatingRemediation}
                        onClick={() => void handleUpdateRemediation()}
                        className="inline-flex items-center gap-2 px-4 py-2 min-h-[40px] rounded-md border border-slate-200 bg-white text-sm font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
                      >
                        <span>
                          {updatingRemediation
                            ? 'Updating...'
                            : 'Update Remediation Outcome'}
                        </span>
                      </button>
                    )}

                    {workflow.hindsight_document_id && (
                      <span className="font-mono text-xs text-emerald-700">
                        Retained Doc: {workflow.hindsight_document_id}
                      </span>
                    )}
                  </div>
                </form>
              </section>

              {/* 10. Structured Investigation Report */}
              {workflow.report && (
                <section
                  aria-labelledby="section-investigation-report"
                  className="bg-white border border-slate-200 rounded-lg p-6 space-y-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex items-center gap-2">
                      <FileText className="h-5 w-5 text-slate-700" />
                      <h2
                        id="section-investigation-report"
                        className="font-display text-lg font-semibold text-slate-900"
                      >
                        10. Structured Investigation Report
                      </h2>
                    </div>

                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={handleCopyReport}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 min-h-[36px] rounded-md border border-slate-200 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
                      >
                        <ClipboardCopy className="h-3.5 w-3.5" />
                        <span>{copiedReport ? 'Copied JSON' : 'Copy JSON Report'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={handleDownloadReport}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 min-h-[36px] rounded-md border border-slate-200 bg-white text-xs font-medium text-slate-700 hover:bg-slate-50"
                      >
                        <Download className="h-3.5 w-3.5" />
                        <span>Export JSON</span>
                      </button>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs border-t border-slate-200 pt-4">
                    <div>
                      <p className="font-semibold text-slate-600 mb-1.5">
                        Investigation Steps Executed
                      </p>
                      <ol className="list-decimal pl-5 space-y-1 text-slate-800">
                        {workflow.report.investigation_steps.map((step, i) => (
                          <li key={i}>{step}</li>
                        ))}
                      </ol>
                    </div>
                    <div>
                      <p className="font-semibold text-slate-600 mb-1.5">
                        Observed Event Patterns &amp; Correlations
                      </p>
                      {workflow.report.patterns_and_relationships.length === 0 ? (
                        <p className="text-slate-500">
                          No multi-event patterns recorded.
                        </p>
                      ) : (
                        <ul className="list-disc pl-5 space-y-1 text-slate-800">
                          {workflow.report.patterns_and_relationships.map(
                            (pat, i) => (
                              <li key={i}>{pat}</li>
                            ),
                          )}
                        </ul>
                      )}
                    </div>
                  </div>
                </section>
              )}
            </>
          )}
        </>
      )}
    </div>
  );
}
