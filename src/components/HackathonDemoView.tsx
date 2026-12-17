import {useCallback, useEffect, useState, type FormEvent} from 'react';
import {
  AlertTriangle,
  Brain,
  CheckCircle2,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  createDemoIncident,
  fetchAccuracyEvaluation,
  fetchDemoState,
  fetchInvestigation,
  resetDemoScenario,
  runIncidentMemoryEffectiveness,
  startInvestigation,
  validateInvestigation,
} from '../api/investigations';
import type {
  AccuracyEvaluationResponse,
  DemoResetResponse,
  DemoStateResponse,
  HealthResponse,
  InvestigationWorkflow,
  MemoryEffectivenessComparisonResponse,
  MemoryQualityFeedbackItem,
  MemoryRelevanceClass,
  RemediationOutcome,
  RetainIncidentResponse,
} from '../types/incident';
import {shortId} from '../utils/formatters';

interface HackathonDemoViewProps {
  health: HealthResponse | null;
  onDataChanged: () => void;
  onOpenInvestigation: (incidentId: string) => void;
}

type DemoStepKey = 1 | 2 | 3 | 4 | 5;

const DEMO_STEPS: Array<{step: DemoStepKey; title: string; subtitle: string}> = [
  {step: 1, title: 'Demo Step 1', subtitle: 'First Incident (Baseline)'},
  {step: 2, title: 'Demo Step 2', subtitle: 'Analyst Validation'},
  {step: 3, title: 'Demo Step 3', subtitle: 'Second Incident (Memory)'},
  {step: 4, title: 'Demo Step 4', subtitle: 'Memory Benefit'},
  {step: 5, title: 'Demo Step 5', subtitle: 'Accuracy & Safety'},
];

export function HackathonDemoView({
  health,
  onDataChanged,
  onOpenInvestigation,
}: HackathonDemoViewProps) {
  const [activeStep, setActiveStep] = useState<DemoStepKey>(1);
  const [demoState, setDemoState] = useState<DemoStateResponse | null>(null);
  const [loadingState, setLoadingState] = useState(true);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [resetNotice, setResetNotice] = useState<DemoResetResponse | null>(null);

  const [workflowA, setWorkflowA] = useState<InvestigationWorkflow | null>(null);
  const [workflowB, setWorkflowB] = useState<InvestigationWorkflow | null>(null);
  const [retentionA, setRetentionA] = useState<RetainIncidentResponse | null>(null);

  // Analyst validation form for Demo Step 2 (Incident A)
  const [valRootCause, setValRootCause] = useState('');
  const [valConfirmedText, setValConfirmedText] = useState('');
  const [valRemediation, setValRemediation] = useState('');
  const [valOutcome, setValOutcome] = useState<RemediationOutcome>('successful');
  const [valDisruptiveApproved, setValDisruptiveApproved] = useState(true);

  // Per-memory feedback for Incident B (Demo Step 3)
  const [memoryFeedbackMap, setMemoryFeedbackMap] = useState<
    Record<string, {classification: MemoryRelevanceClass; notes: string}>
  >({});
  const [feedbackSavedMsg, setFeedbackSavedMsg] = useState<string | null>(null);

  // Demo Step 4 comparison
  const [comparison, setComparison] =
    useState<MemoryEffectivenessComparisonResponse | null>(null);

  // Demo Step 5 accuracy & safety
  const [accuracyEval, setAccuracyEval] =
    useState<AccuracyEvaluationResponse | null>(null);

  const specA = demoState?.specs.find((s) => s.key === 'incident_a') ?? null;
  const specB = demoState?.specs.find((s) => s.key === 'incident_b') ?? null;

  const syncValidationSeedA = useCallback(
    (wf: InvestigationWorkflow | null, state: DemoStateResponse | null) => {
      const spA = state?.specs.find((s) => s.key === 'incident_a');
      if (wf) {
        setValRootCause(wf.root_cause ?? spA?.suggested_root_cause ?? '');
        const confirmedSeed =
          wf.confirmed_findings.length > 0
            ? wf.confirmed_findings
            : (wf.report?.confirmed_evidence.map((e) => e.statement) ?? []);
        setValConfirmedText(confirmedSeed.join('\n'));
        setValRemediation(
          wf.remediation_performed ??
            wf.recommendations[0]?.description ??
            spA?.suggested_remediation ??
            '',
        );
        setValOutcome((wf.remediation_outcome as RemediationOutcome) ?? 'successful');
      } else if (spA) {
        setValRootCause(spA.suggested_root_cause);
        setValConfirmedText(
          `Repeated failed SSH logins from ${spA.attacker_ip} targeting root on ${spA.target_host}:${spA.target_port}.`,
        );
        setValRemediation(spA.suggested_remediation);
        setValOutcome('successful');
      }
    },
    [],
  );

  const loadDemoContext = useCallback(async () => {
    setLoadingState(true);
    setErrorMsg(null);
    try {
      const state = await fetchDemoState();
      setDemoState(state);

      let wfA: InvestigationWorkflow | null = null;
      let wfB: InvestigationWorkflow | null = null;

      if (state.incident_a_investigation_id) {
        wfA = await fetchInvestigation(state.incident_a_investigation_id);
        setWorkflowA(wfA);
      } else {
        setWorkflowA(null);
      }

      if (state.incident_b_investigation_id) {
        wfB = await fetchInvestigation(state.incident_b_investigation_id);
        setWorkflowB(wfB);
        const seed: Record<string, {classification: MemoryRelevanceClass; notes: string}> = {};
        for (const m of wfB.historical_matches) {
          seed[m.memory_id] = {
            classification: m.analyst_classification ?? 'relevant',
            notes: m.analyst_feedback_notes ?? '',
          };
        }
        setMemoryFeedbackMap(seed);
      } else {
        setWorkflowB(null);
      }

      syncValidationSeedA(wfA, state);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to load hackathon demo state.',
      );
    } finally {
      setLoadingState(false);
    }
  }, [syncValidationSeedA]);

  useEffect(() => {
    void loadDemoContext();
  }, [loadDemoContext]);

  async function handleCreateIncidentA() {
    setBusyAction('create_a');
    setErrorMsg(null);
    setResetNotice(null);
    try {
      await createDemoIncident('incident_a');
      await loadDemoContext();
      onDataChanged();
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to create Incident A.',
      );
    } finally {
      setBusyAction(null);
    }
  }

  async function handleInvestigateA() {
    if (!demoState?.incident_a_id) {
      return;
    }
    setBusyAction('investigate_a');
    setErrorMsg(null);
    try {
      const wf = await startInvestigation(demoState.incident_a_id, {
        log_format: 'ssh_auth',
        use_hindsight_memory: false,
      });
      setWorkflowA(wf);
      await loadDemoContext();
      onDataChanged();
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Failed to run baseline AI investigation for Incident A.',
      );
    } finally {
      setBusyAction(null);
    }
  }

  async function handleValidateA(event: FormEvent) {
    event.preventDefault();
    if (!workflowA) {
      return;
    }
    const findings = valConfirmedText
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
    if (findings.length === 0) {
      setErrorMsg('Enter at least one confirmed finding before validating Incident A.');
      return;
    }
    setBusyAction('validate_a');
    setErrorMsg(null);
    try {
      const res = await validateInvestigation(workflowA.id, {
        attack_category: workflowA.attack_category ?? 'ssh_brute_force',
        root_cause: valRootCause.trim(),
        confirmed_findings: findings,
        investigation_steps: workflowA.investigation_steps,
        observed_indicators: workflowA.observed_indicators,
        remediation_performed: valRemediation.trim(),
        remediation_outcome: valOutcome,
        analyst_notes: 'Validated during Hackathon Demo Step 2.',
        disruptive_actions_approved: valDisruptiveApproved,
        recommendations_accepted_count: workflowA.recommendations.length,
        retain_in_memory: true,
        overwrite_memory: workflowA.analyst_validated,
      });
      setWorkflowA(res.investigation);
      setRetentionA(res.memory_retention);
      await loadDemoContext();
      onDataChanged();
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Validation and Hindsight retention failed for Incident A.',
      );
    } finally {
      setBusyAction(null);
    }
  }

  async function handleCreateIncidentB() {
    setBusyAction('create_b');
    setErrorMsg(null);
    setResetNotice(null);
    try {
      await createDemoIncident('incident_b');
      await loadDemoContext();
      onDataChanged();
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to create Incident B.',
      );
    } finally {
      setBusyAction(null);
    }
  }

  async function handleInvestigateB() {
    if (!demoState?.incident_b_id) {
      return;
    }
    setBusyAction('investigate_b');
    setErrorMsg(null);
    setFeedbackSavedMsg(null);
    try {
      const wf = await startInvestigation(demoState.incident_b_id, {
        log_format: 'ssh_auth',
        use_hindsight_memory: true,
      });
      setWorkflowB(wf);
      await loadDemoContext();
      onDataChanged();
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Failed to run memory-assisted AI investigation for Incident B.',
      );
    } finally {
      setBusyAction(null);
    }
  }

  async function handleSaveFeedbackB() {
    if (!workflowB) {
      return;
    }
    setBusyAction('feedback_b');
    setErrorMsg(null);
    setFeedbackSavedMsg(null);
    try {
      const fbItems: MemoryQualityFeedbackItem[] = workflowB.historical_matches.map(
        (match) => {
          const item = memoryFeedbackMap[match.memory_id];
          return {
            memory_id: match.memory_id,
            document_id: match.document_id,
            classification: item?.classification ?? 'relevant',
            notes: item?.notes.trim() || null,
          };
        },
      );
      const confirmed =
        workflowB.confirmed_findings.length > 0
          ? workflowB.confirmed_findings
          : (workflowB.report?.confirmed_evidence.map((e) => e.statement) ?? [
              'Repeated SSH brute force failures observed on bastion-02 from 198.51.100.77.',
            ]);
      const res = await validateInvestigation(workflowB.id, {
        attack_category: workflowB.attack_category ?? 'ssh_brute_force',
        root_cause:
          workflowB.root_cause ?? specB?.suggested_root_cause ?? 'SSH brute force attempt.',
        confirmed_findings: confirmed,
        investigation_steps: workflowB.investigation_steps,
        observed_indicators: workflowB.observed_indicators,
        remediation_performed:
          workflowB.remediation_performed ??
          specB?.suggested_remediation ??
          'Pending perimeter firewall block approval.',
        remediation_outcome: 'successful',
        disruptive_actions_approved: true,
        recommendations_accepted_count: workflowB.recommendations.length,
        memory_feedback: fbItems,
        retain_in_memory: false,
      });
      setWorkflowB(res.investigation);
      setFeedbackSavedMsg('Analyst memory feedback and remediation validation saved.');
      onDataChanged();
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to save Incident B memory feedback.',
      );
    } finally {
      setBusyAction(null);
    }
  }

  async function handleRunComparison() {
    const targetId = demoState?.incident_b_id ?? demoState?.incident_a_id;
    if (!targetId) {
      setErrorMsg('Create Incident B (or Incident A) before running the comparison.');
      return;
    }
    setBusyAction('compare');
    setErrorMsg(null);
    try {
      const res = await runIncidentMemoryEffectiveness(targetId);
      setComparison(res);
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Memory effectiveness comparison failed.',
      );
    } finally {
      setBusyAction(null);
    }
  }

  async function handleRunAccuracyEval() {
    setBusyAction('accuracy');
    setErrorMsg(null);
    try {
      const res = await fetchAccuracyEvaluation();
      setAccuracyEval(res);
    } catch (err) {
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Failed to run accuracy and calibration evaluation.',
      );
    } finally {
      setBusyAction(null);
    }
  }

  async function handleSafeReset() {
    setBusyAction('reset');
    setErrorMsg(null);
    try {
      const res = await resetDemoScenario();
      setResetNotice(res);
      setWorkflowA(null);
      setWorkflowB(null);
      setRetentionA(null);
      setComparison(null);
      await loadDemoContext();
      onDataChanged();
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to reset demo scenario.',
      );
    } finally {
      setBusyAction(null);
    }
  }

  return (
    <div className="w-full space-y-5">
      <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-semibold tracking-tight text-slate-900">
            Hackathon Demo Workspace
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Guided two-incident SSH brute-force demonstration proving Hindsight (<span className="font-mono">cyberrecall-soc</span>) learning, evidence attribution, and safety gates.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <span className="text-xs font-mono text-slate-600">
            Hindsight: {health?.hindsight_memory.status ?? 'unknown'} (bank:{' '}
            {health?.hindsight_memory.bank_id ?? 'cyberrecall-soc'})
          </span>
          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() => void handleSafeReset()}
            className="inline-flex items-center gap-2 px-3.5 py-2 min-h-[38px] rounded-md border border-slate-200 bg-white text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>{busyAction === 'reset' ? 'Resetting...' : 'Reset Demo Scenario'}</span>
          </button>
        </div>
      </div>

      {resetNotice && (
        <div className="rounded-lg border border-slate-200 bg-white p-4 text-xs text-slate-700">
          <span className="font-semibold text-slate-900">Safe Demo Reset Complete: </span>
          {resetNotice.note}
        </div>
      )}

      {errorMsg && (
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800 flex items-start gap-2.5">
          <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* 5-Step Navigation Bar */}
      <nav
        aria-label="Hackathon Demo Steps"
        className="grid grid-cols-2 sm:grid-cols-5 gap-2"
      >
        {DEMO_STEPS.map((item) => {
          const isActive = activeStep === item.step;
          return (
            <button
              key={item.step}
              type="button"
              onClick={() => setActiveStep(item.step)}
              className={`text-left px-3.5 py-2.5 rounded-md border transition-colors ${
                isActive
                  ? 'border-slate-900 bg-slate-900 text-white'
                  : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
              }`}
            >
              <p className="font-mono text-xs font-semibold">{item.title}</p>
              <p
                className={`text-xs truncate mt-0.5 ${
                  isActive ? 'text-slate-200' : 'text-slate-500'
                }`}
              >
                {item.subtitle}
              </p>
            </button>
          );
        })}
      </nav>

      {loadingState && !demoState ? (
        <section className="bg-white border border-slate-200 rounded-lg p-6">
          <p className="text-sm text-slate-500">Loading Hackathon Demo scenario...</p>
        </section>
      ) : (
        <>
          {/* DEMO STEP 1: First Incident */}
          {activeStep === 1 && specA && (
            <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
              <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 border-b border-slate-200 pb-4">
                <div>
                  <h2 className="font-display text-lg font-semibold text-slate-900">
                    Demo Step 1 — First Incident: {specA.title}
                  </h2>
                  <p className="text-xs text-slate-600 mt-0.5">
                    Baseline investigation without historical memory (<span className="font-mono">use_hindsight_memory=false</span>).
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={busyAction !== null}
                    onClick={() => void handleCreateIncidentA()}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 min-h-[38px] rounded-md border border-slate-200 bg-white text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
                  >
                    <span>
                      {busyAction === 'create_a'
                        ? 'Creating...'
                        : demoState?.incident_a_id
                          ? 'Recreate Incident A + Logs'
                          : '1. Create Incident A + SSH Logs'}
                    </span>
                  </button>
                  <button
                    type="button"
                    disabled={!demoState?.incident_a_id || busyAction !== null}
                    onClick={() => void handleInvestigateA()}
                    className="inline-flex items-center gap-1.5 px-4 py-2 min-h-[38px] rounded-md bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-50"
                  >
                    <Play className="h-3.5 w-3.5" />
                    <span>
                      {busyAction === 'investigate_a'
                        ? 'Investigating...'
                        : '2. Run Baseline AI Investigation'}
                    </span>
                  </button>
                </div>
              </div>

              <dl className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3 border border-slate-200 rounded-md p-4 bg-slate-50 text-xs">
                <div>
                  <dt className="text-slate-500">Severity</dt>
                  <dd className="font-semibold text-red-700 uppercase mt-0.5">{specA.severity}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Source</dt>
                  <dd className="font-mono font-semibold text-slate-900 mt-0.5">{specA.source}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Target Host</dt>
                  <dd className="font-mono text-slate-900 mt-0.5">{specA.target_host}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Attacker IP</dt>
                  <dd className="font-mono text-slate-900 mt-0.5">{specA.attacker_ip}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Target Port</dt>
                  <dd className="font-mono text-slate-900 mt-0.5">{specA.target_port}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Target User</dt>
                  <dd className="font-mono text-slate-900 mt-0.5">{specA.target_username}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Active ID</dt>
                  <dd className="font-mono text-slate-900 mt-0.5">
                    {demoState?.incident_a_id ? shortId(demoState.incident_a_id) : 'Not created'}
                  </dd>
                </div>
              </dl>

              <div>
                <p className="text-xs font-semibold text-slate-700 mb-1.5">
                  Incident A SSH Authentication Telemetry ({specA.log_format})
                </p>
                <pre className="p-3 rounded-md border border-slate-200 bg-slate-50 font-mono text-xs text-slate-800 overflow-x-auto">
                  {specA.sample_logs}
                </pre>
              </div>

              {workflowA && (
                <div className="border-t border-slate-200 pt-4 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-600">
                    <span>
                      Investigation: {shortId(workflowA.id)} · Category:{' '}
                      <strong className="text-slate-900">{workflowA.attack_category}</strong> · Confidence:{' '}
                      <strong className="text-slate-900">
                        {workflowA.confidence_level} (
                        {workflowA.confidence_score !== null
                          ? `${Math.round(workflowA.confidence_score * 100)}%`
                          : '--'}
                        )
                      </strong>
                    </span>
                    <button
                      type="button"
                      onClick={() => onOpenInvestigation(workflowA.incident_id)}
                      className="text-blue-700 font-sans font-medium hover:underline"
                    >
                      Open in Full Workspace
                    </button>
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                    <div className="p-3 border border-slate-200 rounded bg-slate-50 space-y-1.5">
                      <p className="font-semibold text-slate-900">
                        Confirmed Evidence ({workflowA.report?.confirmed_evidence.length ?? 0})
                      </p>
                      {(workflowA.report?.confirmed_evidence ?? []).map((item, i) => (
                        <p key={i} className="text-slate-700">
                          {item.statement}{' '}
                          <span className="font-mono text-slate-500">
                            [{item.evidence_refs.join(', ')}]
                          </span>
                        </p>
                      ))}
                    </div>
                    <div className="p-3 border border-amber-200 rounded bg-amber-50/40 space-y-1.5">
                      <p className="font-semibold text-amber-900">
                        AI Hypotheses ({workflowA.report?.ai_hypotheses.length ?? 0})
                      </p>
                      {(workflowA.report?.ai_hypotheses ?? []).map((item, i) => (
                        <p key={i} className="text-slate-700">
                          {item.statement}
                        </p>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </section>
          )}

          {/* DEMO STEP 2: Analyst Validation */}
          {activeStep === 2 && (
            <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-4">
                <div>
                  <h2 className="font-display text-lg font-semibold text-slate-900">
                    Demo Step 2 — Analyst Validation &amp; Hindsight Retention
                  </h2>
                  <p className="text-xs text-slate-600 mt-0.5">
                    Confirm Incident A root cause, findings, and successful remediation before retaining into <span className="font-mono">cyberrecall-soc</span>.
                  </p>
                </div>
                {workflowA?.analyst_validated && (
                  <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-700">
                    <CheckCircle2 className="h-4 w-4" />
                    <span>Validated</span>
                  </span>
                )}
              </div>

              {!workflowA ? (
                <p className="text-sm text-slate-600">
                  Run Demo Step 1 (Create Incident A and execute the Baseline AI Investigation) before validating and retaining it into Hindsight.
                </p>
              ) : (
                <form onSubmit={(e) => void handleValidateA(e)} className="space-y-4">
                  {retentionA && (
                    <div className="rounded-md border border-emerald-200 bg-emerald-50 p-3.5 text-xs text-emerald-900 space-y-1">
                      <p className="font-semibold">{retentionA.note}</p>
                      <p className="font-mono">
                        Bank: {retentionA.bank_id} · Doc ID: {retentionA.document_id} · Retained:{' '}
                        {String(retentionA.retained)}
                      </p>
                    </div>
                  )}

                  <div>
                    <label
                      htmlFor="demo-val-root"
                      className="block text-xs font-medium text-slate-700 mb-1"
                    >
                      Analyst-Confirmed Root Cause
                    </label>
                    <input
                      id="demo-val-root"
                      type="text"
                      required
                      value={valRootCause}
                      onChange={(e) => setValRootCause(e.target.value)}
                      className="w-full min-h-[40px] px-3 py-2 text-sm bg-white border border-slate-200 rounded-md"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="demo-val-findings"
                      className="block text-xs font-medium text-slate-700 mb-1"
                    >
                      Analyst-Confirmed Findings (AI hypotheses remain unretained)
                    </label>
                    <textarea
                      id="demo-val-findings"
                      rows={3}
                      required
                      value={valConfirmedText}
                      onChange={(e) => setValConfirmedText(e.target.value)}
                      className="w-full p-3 text-xs bg-white border border-slate-200 rounded-md"
                    />
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <div className="md:col-span-2">
                      <label
                        htmlFor="demo-val-remediation"
                        className="block text-xs font-medium text-slate-700 mb-1"
                      >
                        Remediation Performed
                      </label>
                      <input
                        id="demo-val-remediation"
                        type="text"
                        required
                        value={valRemediation}
                        onChange={(e) => setValRemediation(e.target.value)}
                        className="w-full min-h-[40px] px-3 py-2 text-sm bg-white border border-slate-200 rounded-md"
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="demo-val-outcome"
                        className="block text-xs font-medium text-slate-700 mb-1"
                      >
                        Remediation Outcome
                      </label>
                      <select
                        id="demo-val-outcome"
                        value={valOutcome}
                        onChange={(e) =>
                          setValOutcome(e.target.value as RemediationOutcome)
                        }
                        className="w-full min-h-[40px] px-3 py-2 text-sm bg-white border border-slate-200 rounded-md"
                      >
                        <option value="successful">Successful</option>
                        <option value="partial">Partial</option>
                        <option value="failed">Failed</option>
                        <option value="inconclusive">Inconclusive</option>
                      </select>
                    </div>
                  </div>

                  <label className="inline-flex items-center gap-2 text-xs text-slate-800 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={valDisruptiveApproved}
                      onChange={(e) => setValDisruptiveApproved(e.target.checked)}
                      className="rounded border-slate-300"
                    />
                    <span>Analyst explicitly approved disruptive perimeter firewall block</span>
                  </label>

                  <div>
                    <button
                      type="submit"
                      disabled={busyAction !== null}
                      className="inline-flex items-center gap-2 px-4 py-2 min-h-[40px] rounded-md bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 disabled:opacity-50"
                    >
                      <ShieldCheck className="h-4 w-4" />
                      <span>
                        {busyAction === 'validate_a'
                          ? 'Validating & Retaining...'
                          : 'Validate Incident A & Retain in Hindsight'}
                      </span>
                    </button>
                  </div>
                </form>
              )}
            </section>
          )}

          {/* DEMO STEP 3: Second Incident */}
          {activeStep === 3 && specB && (
            <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
              <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 border-b border-slate-200 pb-4">
                <div>
                  <h2 className="font-display text-lg font-semibold text-slate-900">
                    Demo Step 3 — Second Incident: {specB.title}
                  </h2>
                  <p className="text-xs text-slate-600 mt-0.5">
                    Memory-assisted investigation querying Hindsight (<span className="font-mono">cyberrecall-soc</span>) while preserving independent current evidence.
                  </p>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={busyAction !== null}
                    onClick={() => void handleCreateIncidentB()}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 min-h-[38px] rounded-md border border-slate-200 bg-white text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
                  >
                    <span>
                      {busyAction === 'create_b'
                        ? 'Creating...'
                        : demoState?.incident_b_id
                          ? 'Recreate Incident B + Logs'
                          : '1. Create Incident B + SSH Logs'}
                    </span>
                  </button>
                  <button
                    type="button"
                    disabled={!demoState?.incident_b_id || busyAction !== null}
                    onClick={() => void handleInvestigateB()}
                    className="inline-flex items-center gap-1.5 px-4 py-2 min-h-[38px] rounded-md bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-50"
                  >
                    <Brain className="h-3.5 w-3.5" />
                    <span>
                      {busyAction === 'investigate_b'
                        ? 'Recalling & Investigating...'
                        : '2. Run Memory-Assisted Investigation'}
                    </span>
                  </button>
                </div>
              </div>

              <dl className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3 border border-slate-200 rounded-md p-4 bg-slate-50 text-xs">
                <div>
                  <dt className="text-slate-500">Severity</dt>
                  <dd className="font-semibold text-red-700 uppercase mt-0.5">{specB.severity}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Source</dt>
                  <dd className="font-mono font-semibold text-slate-900 mt-0.5">{specB.source}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Target Host</dt>
                  <dd className="font-mono text-slate-900 mt-0.5">{specB.target_host}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Attacker IP</dt>
                  <dd className="font-mono text-slate-900 mt-0.5">{specB.attacker_ip}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Target Port</dt>
                  <dd className="font-mono text-slate-900 mt-0.5">{specB.target_port}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Target User</dt>
                  <dd className="font-mono text-slate-900 mt-0.5">{specB.target_username}</dd>
                </div>
                <div>
                  <dt className="text-slate-500">Active ID</dt>
                  <dd className="font-mono text-slate-900 mt-0.5">
                    {demoState?.incident_b_id ? shortId(demoState.incident_b_id) : 'Not created'}
                  </dd>
                </div>
              </dl>

              <div>
                <p className="text-xs font-semibold text-slate-700 mb-1.5">
                  Incident B SSH Logs (Distinct Timestamp, Host, Attacker IP, Username)
                </p>
                <pre className="p-3 rounded-md border border-slate-200 bg-slate-50 font-mono text-xs text-slate-800 overflow-x-auto">
                  {specB.sample_logs}
                </pre>
              </div>

              {workflowB && (
                <div className="border-t border-slate-200 pt-4 space-y-4">
                  <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 text-xs space-y-1">
                    <p className="font-semibold text-slate-900">
                      Memory Status: {workflowB.memory_status} · Memories Retrieved:{' '}
                      {workflowB.historical_memories_retrieved}
                    </p>
                    {workflowB.memory_warning && (
                      <p className="text-amber-800">{workflowB.memory_warning}</p>
                    )}
                  </div>

                  {workflowB.historical_matches.length > 0 && (
                    <div className="space-y-3">
                      <h3 className="text-sm font-semibold text-slate-900">
                        Recalled Historical Context vs Current Incident B
                      </h3>
                      {workflowB.historical_matches.map((match) => {
                        const currentFb = memoryFeedbackMap[match.memory_id] ?? {
                          classification: 'relevant' as MemoryRelevanceClass,
                          notes: '',
                        };
                        return (
                          <div
                            key={match.memory_id}
                            className="border border-slate-200 rounded-md p-4 space-y-2.5 text-xs"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-slate-600">
                              <span>
                                Memory {shortId(match.memory_id)}
                                {match.document_id ? ` · Doc ${match.document_id}` : ''}
                              </span>
                              {match.similarity_score !== null && (
                                <span className="font-semibold text-emerald-700">
                                  Similarity {(match.similarity_score * 100).toFixed(0)}%
                                </span>
                              )}
                            </div>
                            {match.retrieval_reason && (
                              <p className="text-slate-700">
                                <strong className="text-slate-900">Why Retrieved: </strong>
                                {match.retrieval_reason}
                              </p>
                            )}
                            <p className="text-slate-700">
                              <strong className="text-slate-900">Shared Pattern: </strong>
                              {match.shared_indicators.join(', ') || match.relevance_explanation}
                            </p>
                            <p className="text-slate-700">
                              <strong className="text-slate-900">Concrete Differences: </strong>
                              {match.unique_differences.join('; ') || '--'}
                            </p>
                            <p className="text-slate-700">
                              <strong className="text-slate-900">Historical Root Cause &amp; Remediation: </strong>
                              {match.historical_root_cause ?? 'Recorded in Hindsight'} —{' '}
                              {match.historical_remediation ?? '--'} ({match.historical_outcome ?? 'validated'})
                            </p>
                            {match.applicability_assessment && (
                              <p className="text-slate-700">
                                <strong className="text-slate-900">Applicability: </strong>
                                {match.applicability_assessment}
                              </p>
                            )}
                            {match.verification_needed && match.verification_needed.length > 0 && (
                              <p className="text-amber-800">
                                <strong>Needs Independent Verification: </strong>
                                {match.verification_needed.join('; ')}
                              </p>
                            )}

                            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 pt-2 border-t border-slate-100">
                              <select
                                aria-label={`Memory quality feedback for ${match.memory_id}`}
                                value={currentFb.classification}
                                onChange={(e) =>
                                  setMemoryFeedbackMap((prev) => ({
                                    ...prev,
                                    [match.memory_id]: {
                                      ...currentFb,
                                      classification: e.target.value as MemoryRelevanceClass,
                                    },
                                  }))
                                }
                                className="min-h-[36px] px-2.5 py-1 bg-white border border-slate-200 rounded"
                              >
                                <option value="relevant">Relevant</option>
                                <option value="partially_relevant">Partially Relevant</option>
                                <option value="irrelevant">Irrelevant</option>
                              </select>
                              <input
                                type="text"
                                value={currentFb.notes}
                                onChange={(e) =>
                                  setMemoryFeedbackMap((prev) => ({
                                    ...prev,
                                    [match.memory_id]: {
                                      ...currentFb,
                                      notes: e.target.value,
                                    },
                                  }))
                                }
                                placeholder="Analyst memory quality note..."
                                className="sm:col-span-2 min-h-[36px] px-2.5 py-1 bg-white border border-slate-200 rounded"
                              />
                            </div>
                          </div>
                        );
                      })}
                      <div className="flex flex-wrap items-center gap-3">
                        <button
                          type="button"
                          disabled={busyAction !== null}
                          onClick={() => void handleSaveFeedbackB()}
                          className="px-3.5 py-2 min-h-[38px] rounded-md border border-slate-200 bg-white text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
                        >
                          {busyAction === 'feedback_b'
                            ? 'Saving Feedback...'
                            : 'Save Analyst Memory Feedback & Validation'}
                        </button>
                        {feedbackSavedMsg && (
                          <span className="text-xs font-medium text-emerald-700">
                            {feedbackSavedMsg}
                          </span>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </section>
          )}

          {/* DEMO STEP 4: Memory Benefit */}
          {activeStep === 4 && (
            <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-slate-200 pb-4">
                <div>
                  <h2 className="font-display text-lg font-semibold text-slate-900">
                    Demo Step 4 — Memory Benefit (Baseline vs With Memory)
                  </h2>
                  <p className="text-xs text-slate-600 mt-0.5">
                    Side-by-side execution on the exact same incident data with zero synthetic metrics or fabricated percentage gains.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={busyAction !== null || (!demoState?.incident_b_id && !demoState?.incident_a_id)}
                  onClick={() => void handleRunComparison()}
                  className="inline-flex items-center gap-2 px-4 py-2 min-h-[40px] rounded-md bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-50"
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>
                    {busyAction === 'compare'
                      ? 'Running Side-by-Side Comparison...'
                      : 'Run Baseline vs Memory Comparison'}
                  </span>
                </button>
              </div>

              <div className="rounded-md border border-slate-200 bg-slate-50 p-4 text-xs text-slate-800">
                <p className="font-medium">
                  Memory-assisted investigation improves investigation guidance, historical context reuse, and analyst confidence. It does not guarantee faster AI execution time if Hindsight retrieval adds network overhead.
                </p>
              </div>

              {comparison ? (
                <div className="space-y-4">
                  {comparison.hindsight_status_note && (
                    <div className="rounded-md border border-amber-200 bg-amber-50 p-3.5 text-xs text-amber-900">
                      {comparison.hindsight_status_note}
                    </div>
                  )}

                  <div className="overflow-x-auto border border-slate-200 rounded-md">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-slate-200 bg-slate-50 text-slate-600 font-semibold">
                          <th className="py-2.5 pl-4 pr-3">Measured Dimension</th>
                          <th className="py-2.5 px-3">Baseline (Without Memory)</th>
                          <th className="py-2.5 px-3">With Hindsight Memory</th>
                          <th className="py-2.5 pl-3 pr-4">Observed Delta</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 font-mono">
                        <tr>
                          <td className="py-2.5 pl-4 pr-3 font-sans font-medium text-slate-900">
                            Investigation Duration
                          </td>
                          <td className="py-2.5 px-3 tabular-nums">{comparison.baseline.duration_ms} ms</td>
                          <td className="py-2.5 px-3 tabular-nums">{comparison.memory_assisted.duration_ms} ms</td>
                          <td className="py-2.5 pl-3 pr-4 tabular-nums">
                            {comparison.duration_difference_ms >= 0 ? '+' : ''}
                            {comparison.duration_difference_ms} ms
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-4 pr-3 font-sans font-medium text-slate-900">
                            Memories Retrieved
                          </td>
                          <td className="py-2.5 px-3 tabular-nums">{comparison.baseline.memories_retrieved}</td>
                          <td className="py-2.5 px-3 tabular-nums">{comparison.memory_assisted.memories_retrieved}</td>
                          <td className="py-2.5 pl-3 pr-4 tabular-nums">
                            +{comparison.memories_retrieved_difference}
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-4 pr-3 font-sans font-medium text-slate-900">
                            Analyst-Rated Relevant Memories
                          </td>
                          <td className="py-2.5 px-3 tabular-nums">{comparison.baseline.relevant_memories}</td>
                          <td className="py-2.5 px-3 tabular-nums">{comparison.memory_assisted.relevant_memories}</td>
                          <td className="py-2.5 pl-3 pr-4">From validation feedback</td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-4 pr-3 font-sans font-medium text-slate-900">
                            Steps Reused from History
                          </td>
                          <td className="py-2.5 px-3 tabular-nums">
                            {comparison.baseline.steps_reused_from_history}/{comparison.baseline.steps_recommended}
                          </td>
                          <td className="py-2.5 px-3 tabular-nums">
                            {comparison.memory_assisted.steps_reused_from_history}/{comparison.memory_assisted.steps_recommended}
                          </td>
                          <td className="py-2.5 pl-3 pr-4 tabular-nums">
                            +{comparison.steps_reused_difference}
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-4 pr-3 font-sans font-medium text-slate-900">
                            Recommendations Accepted / Validated
                          </td>
                          <td className="py-2.5 px-3">
                            {comparison.baseline.recommendations_accepted ?? '--'} ({comparison.baseline.analyst_validated ? 'Validated' : 'Pending'})
                          </td>
                          <td className="py-2.5 px-3">
                            {comparison.memory_assisted.recommendations_accepted ?? '--'} ({comparison.memory_assisted.analyst_validated ? 'Validated' : 'Pending'})
                          </td>
                          <td className="py-2.5 pl-3 pr-4">
                            Outcome: {comparison.memory_assisted.remediation_outcome ?? '--'}
                          </td>
                        </tr>
                        <tr>
                          <td className="py-2.5 pl-4 pr-3 font-sans font-medium text-slate-900">
                            Traceable Evidence Coverage
                          </td>
                          <td className="py-2.5 px-3 tabular-nums">
                            {Math.round(comparison.baseline.evidence_coverage * 100)}%
                          </td>
                          <td className="py-2.5 px-3 tabular-nums">
                            {Math.round(comparison.memory_assisted.evidence_coverage * 100)}%
                          </td>
                          <td className="py-2.5 pl-3 pr-4 tabular-nums">
                            {(comparison.evidence_coverage_difference * 100).toFixed(1)}%
                          </td>
                        </tr>
                      </tbody>
                    </table>
                  </div>
                </div>
              ) : (
                <p className="text-sm text-slate-500">
                  Run the side-by-side comparison after creating Incident B to inspect real measured metrics.
                </p>
              )}
            </section>
          )}

          {/* DEMO STEP 5: Accuracy & Safety */}
          {activeStep === 5 && (
            <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 border-b border-slate-200 pb-4">
                <div>
                  <h2 className="font-display text-lg font-semibold text-slate-900">
                    Demo Step 5 — Accuracy, False-Positive Control &amp; Safety Verification
                  </h2>
                  <p className="text-xs text-slate-600 mt-0.5">
                    Server-side evidence validation, 8-case false-positive &amp; calibration evaluation, prompt-injection defense telemetry, and containment safety gates.
                  </p>
                </div>
                <button
                  type="button"
                  disabled={busyAction !== null}
                  onClick={() => void handleRunAccuracyEval()}
                  className="inline-flex items-center gap-2 px-4 py-2 min-h-[40px] rounded-md bg-slate-900 text-white text-xs font-medium hover:bg-slate-800 disabled:opacity-50"
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  <span>
                    {busyAction === 'accuracy'
                      ? 'Evaluating 8-Case Suite...'
                      : 'Run 8-Case Accuracy & Calibration Suite'}
                  </span>
                </button>
              </div>

              {/* Active Demo Safety Status Grid */}
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
                <div className="p-4 border border-slate-200 rounded-md space-y-1">
                  <p className="font-semibold text-slate-900 flex items-center gap-1.5">
                    <ShieldCheck className="h-4 w-4 text-emerald-700" />
                    <span>Evidence Attribution Gate</span>
                  </p>
                  <p className="text-slate-600">
                    Active run coverage:{' '}
                    <span className="font-mono font-semibold text-slate-900">
                      {(workflowB ?? workflowA)?.evidence_validation
                        ? `${Math.round(((workflowB ?? workflowA)?.evidence_validation?.traceable_evidence_coverage ?? 1) * 100)}%`
                        : 'Pending run'}
                    </span>
                  </p>
                  <p className="text-slate-500">
                    Missing/invalid refs or fabricated IPs/users are demoted out of confirmed evidence into AI hypotheses.
                  </p>
                </div>

                <div className="p-4 border border-slate-200 rounded-md space-y-1">
                  <p className="font-semibold text-slate-900 flex items-center gap-1.5">
                    <ShieldAlert className="h-4 w-4 text-amber-700" />
                    <span>Prompt-Injection Defense</span>
                  </p>
                  <p className="text-slate-600">
                    Sanitizer neutralizes embedded instructions across SSH, Firewall, Web, and Windows logs inside{' '}
                    <span className="font-mono">&lt;untrusted_incident_and_log_data&gt;</span>.
                  </p>
                  <p className="font-mono text-slate-700">
                    Injections caught on active demo:{' '}
                    {(workflowB ?? workflowA)?.prompt_injection_attempts_count ?? 0}
                  </p>
                </div>

                <div className="p-4 border border-slate-200 rounded-md space-y-1">
                  <p className="font-semibold text-slate-900 flex items-center gap-1.5">
                    <CheckCircle2 className="h-4 w-4 text-slate-800" />
                    <span>Containment Approval Gate</span>
                  </p>
                  <p className="text-slate-600">
                    Disruptive actions (block IP, disable account, isolate host, firewall change, revoke token) enforce{' '}
                    <span className="font-mono">requires_analyst_approval=true</span> and never auto-execute.
                  </p>
                </div>
              </div>

              {accuracyEval && (
                <div className="space-y-4">
                  <div className="grid grid-cols-2 sm:grid-cols-6 gap-3 border border-slate-200 rounded-md p-4 bg-slate-50 text-xs font-mono">
                    <div>
                      <p className="font-sans text-slate-500">Accuracy</p>
                      <p className="text-base font-semibold text-slate-900 mt-0.5 tabular-nums">
                        {(accuracyEval.accuracy * 100).toFixed(1)}%
                      </p>
                    </div>
                    <div>
                      <p className="font-sans text-slate-500">Precision</p>
                      <p className="text-base font-semibold text-slate-900 mt-0.5 tabular-nums">
                        {(accuracyEval.precision * 100).toFixed(1)}%
                      </p>
                    </div>
                    <div>
                      <p className="font-sans text-slate-500">Recall</p>
                      <p className="text-base font-semibold text-slate-900 mt-0.5 tabular-nums">
                        {(accuracyEval.recall * 100).toFixed(1)}%
                      </p>
                    </div>
                    <div>
                      <p className="font-sans text-slate-500">F1 Score</p>
                      <p className="text-base font-semibold text-slate-900 mt-0.5 tabular-nums">
                        {(accuracyEval.f1_score * 100).toFixed(1)}%
                      </p>
                    </div>
                    <div>
                      <p className="font-sans text-slate-500">False Positives</p>
                      <p className="text-base font-semibold text-emerald-700 mt-0.5 tabular-nums">
                        {accuracyEval.false_positive_count}
                      </p>
                    </div>
                    <div>
                      <p className="font-sans text-slate-500">Brier Score</p>
                      <p className="text-base font-semibold text-slate-900 mt-0.5 tabular-nums">
                        {accuracyEval.brier_score.toFixed(4)}
                      </p>
                    </div>
                  </div>

                  <div className="overflow-x-auto border border-slate-200 rounded-md">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-slate-200 bg-slate-50 text-slate-600 font-semibold">
                          <th className="py-2.5 pl-4 pr-3">Scenario Case</th>
                          <th className="py-2.5 px-3">Expected</th>
                          <th className="py-2.5 px-3">Predicted</th>
                          <th className="py-2.5 px-3">Max Severity</th>
                          <th className="py-2.5 px-3">Prob</th>
                          <th className="py-2.5 pl-3 pr-4">Detections</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200">
                        {accuracyEval.cases.map((c) => (
                          <tr key={c.case_id}>
                            <td className="py-2 pl-4 pr-3 text-slate-800">{c.label}</td>
                            <td className="py-2 px-3 font-mono">
                              {c.expected_malicious ? 'malicious' : 'benign'}
                            </td>
                            <td
                              className={`py-2 px-3 font-mono font-semibold ${
                                c.false_positive || c.false_negative
                                  ? 'text-red-700'
                                  : 'text-emerald-700'
                              }`}
                            >
                              {c.predicted_malicious ? 'malicious' : 'benign'}
                            </td>
                            <td className="py-2 px-3 font-mono">{c.actual_max_severity}</td>
                            <td className="py-2 px-3 font-mono tabular-nums">
                              {c.confidence_probability.toFixed(2)}
                            </td>
                            <td className="py-2 pl-3 pr-4 font-mono text-slate-600">
                              {c.detections_triggered.join(', ') || 'none'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </section>
          )}
        </>
      )}
    </div>
  );
}
