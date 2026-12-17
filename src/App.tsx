import {useCallback, useEffect, useState} from 'react';
import {ApiClientError} from './api/client';
import {
  createIncident,
  deleteIncident,
  fetchHealth,
  listIncidents,
} from './api/incidents';
import {ArchitectureView} from './components/ArchitectureView';
import {CreateIncidentModal} from './components/CreateIncidentModal';
import {HackathonDemoView} from './components/HackathonDemoView';
import {Header} from './components/Header';
import {IncidentDetailModal} from './components/IncidentDetailModal';
import {IncidentList} from './components/IncidentList';
import {InvestigationWorkspace} from './components/InvestigationWorkspace';
import {PerformanceView} from './components/PerformanceView';
import {Sidebar, type WorkspaceTab} from './components/Sidebar';
import type {
  HealthResponse,
  Incident,
  IncidentCreatePayload,
  IncidentDetail,
  IncidentSeverity,
  IncidentStatus,
} from './types/incident';

export default function App() {
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('incidents');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [healthApiError, setHealthApiError] = useState<ApiClientError | null>(null);
  const [loadingHealth, setLoadingHealth] = useState(false);

  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [totalIncidents, setTotalIncidents] = useState(0);
  const [loadingIncidents, setLoadingIncidents] = useState(true);
  const [incidentsError, setIncidentsError] = useState<string | null>(null);
  const [incidentsApiError, setIncidentsApiError] = useState<ApiClientError | null>(null);
  const [isNetworkError, setIsNetworkError] = useState(false);

  const [severityFilter, setSeverityFilter] = useState<
    IncidentSeverity | 'all'
  >('all');
  const [statusFilter, setStatusFilter] = useState<IncidentStatus | 'all'>(
    'all',
  );
  const [searchQuery, setSearchQuery] = useState('');

  const [createOpen, setCreateOpen] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(
    null,
  );
  const [workspaceIncidentId, setWorkspaceIncidentId] = useState<string | null>(
    null,
  );
  const [deleting, setDeleting] = useState(false);
  const [pendingDeleteTarget, setPendingDeleteTarget] =
    useState<Incident | null>(null);

  const loadHealth = useCallback(async () => {
    setLoadingHealth(true);
    setHealthError(null);
    setHealthApiError(null);
    try {
      const data = await fetchHealth();
      setHealth(data);
    } catch (err) {
      setHealth(null);
      setHealthApiError(err instanceof ApiClientError ? err : null);
      setHealthError(
        err instanceof Error ? err.message : 'Health check failed.',
      );
    } finally {
      setLoadingHealth(false);
    }
  }, []);

  const loadIncidents = useCallback(async () => {
    setLoadingIncidents(true);
    setIncidentsError(null);
    setIncidentsApiError(null);
    setIsNetworkError(false);
    try {
      const data = await listIncidents({
        severity: severityFilter,
        status: statusFilter,
        search: searchQuery,
      });
      setIncidents(data.items);
      setTotalIncidents(data.total);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setIncidentsApiError(err);
        setIncidentsError(err.message);
        setIsNetworkError(err.isNetworkError);
      } else {
        setIncidentsError(
          err instanceof Error ? err.message : 'Failed to load incidents.',
        );
      }
    } finally {
      setLoadingIncidents(false);
    }
  }, [severityFilter, statusFilter, searchQuery]);

  useEffect(() => {
    void loadHealth();
  }, [loadHealth]);

  useEffect(() => {
    void loadIncidents();
  }, [loadIncidents]);

  async function handleCreateIncident(payload: IncidentCreatePayload) {
    setCreating(true);
    setCreateError(null);
    try {
      const created = await createIncident(payload);
      setCreateOpen(false);
      setWorkspaceIncidentId(created.id);
      await Promise.all([loadIncidents(), loadHealth()]);
    } catch (err) {
      setCreateError(
        err instanceof Error ? err.message : 'Failed to create incident.',
      );
    } finally {
      setCreating(false);
    }
  }

  async function handleDeleteFromDetail(incident: IncidentDetail) {
    setDeleting(true);
    try {
      await deleteIncident(incident.id);
      setSelectedIncidentId(null);
      if (workspaceIncidentId === incident.id) {
        setWorkspaceIncidentId(null);
      }
      await loadIncidents();
    } finally {
      setDeleting(false);
    }
  }

  async function handleConfirmTableDelete() {
    if (!pendingDeleteTarget) {
      return;
    }
    setDeleting(true);
    try {
      await deleteIncident(pendingDeleteTarget.id);
      if (workspaceIncidentId === pendingDeleteTarget.id) {
        setWorkspaceIncidentId(null);
      }
      setPendingDeleteTarget(null);
      await loadIncidents();
    } catch (err) {
      setIncidentsError(
        err instanceof Error ? err.message : 'Failed to delete incident.',
      );
      setPendingDeleteTarget(null);
    } finally {
      setDeleting(false);
    }
  }

  function handleOpenInvestigationWorkspace(incidentId: string) {
    setWorkspaceIncidentId(incidentId);
    setActiveTab('investigations');
  }

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      <Sidebar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        health={health}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <Header
          activeTab={activeTab}
          onOpenCreate={() => {
            setCreateError(null);
            setCreateOpen(true);
          }}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
        />

        <main className="flex-1 w-full min-w-0 px-4 py-5 sm:px-6 lg:px-8 lg:py-6">
          {activeTab === 'incidents' ? (
            <IncidentList
              incidents={incidents}
              total={totalIncidents}
              loading={loadingIncidents}
              error={incidentsError}
              apiError={incidentsApiError}
              isNetworkError={isNetworkError}
              health={health}
              healthApiError={healthApiError}
              severityFilter={severityFilter}
              statusFilter={statusFilter}
              searchQuery={searchQuery}
              onSeverityChange={setSeverityFilter}
              onStatusChange={setStatusFilter}
              onSearchChange={setSearchQuery}
              onRefresh={() => {
                void loadIncidents();
                void loadHealth();
              }}
              onSelectIncident={(id) => setSelectedIncidentId(id)}
              onInvestigateIncident={handleOpenInvestigationWorkspace}
              onDeleteIncident={(incident) => setPendingDeleteTarget(incident)}
              onOpenCreate={() => {
                setCreateError(null);
                setCreateOpen(true);
              }}
            />
          ) : activeTab === 'investigations' ? (
            <InvestigationWorkspace
              incidents={incidents}
              selectedIncidentId={workspaceIncidentId}
              onSelectIncidentId={setWorkspaceIncidentId}
              onOpenCreateIncident={() => {
                setCreateError(null);
                setCreateOpen(true);
              }}
              onIncidentUpdated={() => {
                void loadIncidents();
              }}
            />
          ) : activeTab === 'demo' ? (
            <HackathonDemoView
              health={health}
              onDataChanged={() => {
                void loadIncidents();
                void loadHealth();
              }}
              onOpenInvestigation={handleOpenInvestigationWorkspace}
            />
          ) : activeTab === 'performance' ? (
            <PerformanceView />
          ) : (
            <ArchitectureView
              health={health}
              healthError={healthError}
              healthApiError={healthApiError}
              loadingHealth={loadingHealth}
              onRefreshHealth={() => void loadHealth()}
            />
          )}
        </main>
      </div>

      <CreateIncidentModal
        open={createOpen}
        submitting={creating}
        serverError={createError}
        onClose={() => setCreateOpen(false)}
        onSubmit={handleCreateIncident}
      />

      <IncidentDetailModal
        incidentId={selectedIncidentId}
        onClose={() => setSelectedIncidentId(null)}
        onOpenInvestigate={handleOpenInvestigationWorkspace}
        onRequestDelete={handleDeleteFromDetail}
        deleting={deleting}
      />

      {pendingDeleteTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="delete-confirm-title"
        >
          <div className="w-full max-w-md bg-white border border-slate-200 rounded-lg shadow-lg p-6 space-y-4">
            <h2
              id="delete-confirm-title"
              className="font-display text-base font-semibold text-slate-900"
            >
              Delete Incident
            </h2>
            <p className="text-sm text-slate-600">
              Are you sure you want to permanently remove{' '}
              <span className="font-medium text-slate-900">
                {pendingDeleteTarget.title}
              </span>{' '}
              and any linked investigations?
            </p>
            <div className="flex items-center justify-end gap-3 pt-2">
              <button
                type="button"
                disabled={deleting}
                onClick={() => setPendingDeleteTarget(null)}
                className="px-4 py-2 min-h-[40px] rounded-md border border-slate-200 bg-white text-sm font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={() => void handleConfirmTableDelete()}
                className="px-4 py-2 min-h-[40px] rounded-md bg-red-600 text-white text-sm font-medium hover:bg-red-700 disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                {deleting ? 'Deleting...' : 'Delete'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
