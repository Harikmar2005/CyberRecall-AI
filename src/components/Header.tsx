import {Menu, Plus} from 'lucide-react';
import type {WorkspaceTab} from './Sidebar';

interface HeaderProps {
  activeTab: WorkspaceTab;
  onOpenCreate: () => void;
  onOpenMobileMenu: () => void;
}

const BREADCRUMB_TITLES: Record<WorkspaceTab, string> = {
  incidents: 'Incidents',
  investigations: 'Investigations',
  demo: 'Hackathon Demo',
  performance: 'Performance',
  architecture: 'System Health',
};

export function Header({
  activeTab,
  onOpenCreate,
  onOpenMobileMenu,
}: HeaderProps) {
  return (
    <header className="sticky top-0 z-20 flex items-center justify-between gap-4 sm:gap-8 bg-white border-b border-slate-200 px-4 sm:px-6 lg:px-8 py-3.5">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="lg:hidden inline-flex items-center justify-center min-h-[40px] min-w-[40px] rounded-md text-slate-600 hover:bg-slate-100 hover:text-slate-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600"
        >
          <Menu className="h-5 w-5" />
        </button>

        <nav
          aria-label="Breadcrumb"
          className="flex items-center gap-2 text-sm text-slate-500 min-w-0"
        >
          <span className="whitespace-nowrap shrink-0">Workspace</span>
          <span aria-hidden="true">/</span>
          <span className="font-medium text-slate-900 truncate">
            {BREADCRUMB_TITLES[activeTab]}
          </span>
        </nav>
      </div>

      <button
        type="button"
        onClick={onOpenCreate}
        className="inline-flex items-center gap-2 px-4 py-2 min-h-[40px] rounded-md bg-slate-900 text-white text-sm font-medium hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-600 focus-visible:ring-offset-1"
      >
        <Plus className="h-4 w-4 shrink-0" />
        <span>Log Incident</span>
      </button>
    </header>
  );
}
