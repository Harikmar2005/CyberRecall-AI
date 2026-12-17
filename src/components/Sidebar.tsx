import {Activity, BarChart3, FileSearch, PlayCircle, ShieldAlert, X} from 'lucide-react';
import type {HealthResponse} from '../types/incident';

export type WorkspaceTab =
  | 'incidents'
  | 'investigations'
  | 'demo'
  | 'performance'
  | 'architecture';

interface SidebarProps {
  activeTab: WorkspaceTab;
  onSelectTab: (tab: WorkspaceTab) => void;
  health: HealthResponse | null;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: Array<{
  id: WorkspaceTab;
  label: string;
  icon: typeof ShieldAlert;
}> = [
  {id: 'incidents', label: 'Incidents', icon: ShieldAlert},
  {id: 'investigations', label: 'Investigations', icon: FileSearch},
  {id: 'demo', label: 'Hackathon Demo', icon: PlayCircle},
  {id: 'performance', label: 'Performance', icon: BarChart3},
  {id: 'architecture', label: 'System Health', icon: Activity},
];

export function Sidebar({
  activeTab,
  onSelectTab,
  health,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const hindsightStatus = health
    ? health.hindsight_memory.status === 'not_integrated'
      ? 'Interface ready (not connected)'
      : health.hindsight_memory.status
    : 'Awaiting backend health check';

  const navContent = (
    <div className="flex h-full flex-col justify-between bg-white border-r border-slate-200 px-4 py-5">
      <div>
        <div className="flex items-center justify-between px-2 pb-6 border-b border-slate-100">
          <span className="font-display text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0">
            CyberRecall AI
          </span>
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="lg:hidden inline-flex items-center justify-center min-h-[40px] min-w-[40px] rounded-md text-slate-500 hover:text-slate-900 hover:bg-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav className="mt-5 space-y-1" aria-label="Primary workspace navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelectTab(item.id);
                  onCloseMobile();
                }}
                className={`w-full flex items-center gap-3 px-3 py-2.5 min-h-[40px] rounded-md text-sm font-medium transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 ${
                  isActive
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="border-t border-slate-200 pt-4 px-2">
        <p className="text-xs font-semibold text-slate-900">
          Hindsight Memory
        </p>
        <p className="mt-1 text-xs leading-relaxed text-slate-500">
          {hindsightStatus}
        </p>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block w-64 shrink-0 sticky top-0 h-screen">
        {navContent}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-slate-900/40"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-50 w-64 max-w-[80vw] h-full">
            {navContent}
          </aside>
        </div>
      )}
    </>
  );
}
