import {
  Activity,
  AlertTriangle,
  ArrowLeftRight,
  Bell,
  Bot,
  Briefcase,
  Cpu,
  FileCheck2,
  FileText,
  Flame,
  Globe,
  HardDrive,
  LayoutDashboard,
  Lock,
  LogOut,
  MapPin,
  Menu,
  Network,
  ScanSearch,
  Settings,
  Shield,
  ShieldAlert,
  UserCheck,
  X
} from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { getDefaultConsoleRoute } from '../lib/api.ts';
import { ThemeToggleButton } from '../lib/theme.tsx';
import type { AuthUser, PageRoute, UserRole } from '../types.ts';

interface WorkspaceLayoutProps {
  user: AuthUser;
  currentPage: PageRoute;
  unreadNotifications: number;
  onNavigate: (page: PageRoute) => void;
  onLogout: () => void;
  children: ReactNode;
}

interface NavGroup {
  label: string;
  items: Array<{ id: PageRoute; label: string; icon: typeof LayoutDashboard; roles?: UserRole[] }>;
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: 'Core Operations',
    items: [
      { id: 'dashboard', label: 'User Dashboard', icon: LayoutDashboard },
      { id: 'transactions', label: 'Transactions', icon: ArrowLeftRight },
      { id: 'scanner', label: 'AI Fraud Scanner', icon: ScanSearch },
      { id: 'threat-scanners', label: 'URL / SMS / Email', icon: Globe },
      { id: 'alerts', label: 'Alerts', icon: AlertTriangle }
    ]
  },
  {
    label: 'Intelligence & Cases',
    items: [
      { id: 'evidence', label: 'Evidence Vault', icon: HardDrive },
      { id: 'location-intel', label: 'Location Intel', icon: MapPin },
      { id: 'devices', label: 'Device Monitor', icon: Cpu },
      { id: 'behavioral', label: 'Behavioral Analysis', icon: Activity },
      { id: 'graph', label: 'Relationship Graph', icon: Network },
      { id: 'complaints', label: 'Cybercrime Reports', icon: FileText },
      { id: 'assistant', label: 'AI Assistant', icon: Bot }
    ]
  },
  {
    label: 'Investigator & Security',
    items: [
      { id: 'investigator', label: 'Investigator Desk', icon: Briefcase, roles: ['INVESTIGATOR', 'ADMIN', 'SUPER_ADMIN'] },
      { id: 'incidents', label: 'Incident Response', icon: Flame, roles: ['INVESTIGATOR', 'ADMIN', 'SUPER_ADMIN'] },
      { id: 'security-monitoring', label: 'Security Monitor', icon: ShieldAlert, roles: ['INVESTIGATOR', 'ADMIN', 'SUPER_ADMIN'] }
    ]
  },
  {
    label: 'Administration',
    items: [
      { id: 'admin', label: 'Admin Console', icon: UserCheck, roles: ['ADMIN', 'SUPER_ADMIN'] },
      { id: 'firewall', label: 'Firewall Rules', icon: Shield, roles: ['ADMIN', 'SUPER_ADMIN'] },
      { id: 'super-admin', label: 'Super-Admin', icon: Settings, roles: ['SUPER_ADMIN'] }
    ]
  },
  {
    label: 'Account',
    items: [
      { id: 'notifications', label: 'Notifications', icon: Bell },
      { id: 'profile', label: 'Profile & Security', icon: Lock }
    ]
  }
];

export function WorkspaceLayout({
  user,
  currentPage,
  unreadNotifications,
  onNavigate,
  onLogout,
  children
}: WorkspaceLayoutProps) {
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const activeItem = NAV_GROUPS.flatMap((g) => g.items).find((i) => i.id === currentPage);

  const sidebarContent = (
    <div className="flex h-full flex-col border-r border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
      <div className="flex items-center justify-between border-b border-slate-200 px-5 py-4 dark:border-slate-800">
        <button
          type="button"
          onClick={() => onNavigate('home')}
          className="text-left font-display text-base font-bold tracking-tight text-slate-900 hover:text-blue-700 dark:text-slate-100 dark:hover:text-blue-400"
        >
          FraudShield AI
        </button>
        <button
          type="button"
          onClick={() => setSidebarOpen(false)}
          className="rounded p-1 text-slate-400 hover:bg-slate-100 lg:hidden dark:hover:bg-slate-800"
          aria-label="Close sidebar"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      <div className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
        {NAV_GROUPS.map((group) => {
          const visibleItems = group.items.filter((item) => !item.roles || item.roles.includes(user.role));
          if (visibleItems.length === 0) return null;

          return (
            <div key={group.label}>
              <p className="px-3 text-[11px] font-semibold tracking-wide text-slate-400 dark:text-slate-500">{group.label}</p>
              <div className="mt-1.5 space-y-0.5">
                {visibleItems.map((item) => {
                  const Icon = item.icon;
                  const isActive = currentPage === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        onNavigate(item.id);
                        setSidebarOpen(false);
                      }}
                      className={`flex w-full items-center justify-between rounded-md px-3 py-2 text-sm font-medium transition-colors ${
                        isActive
                          ? 'bg-blue-50 text-blue-800 font-semibold dark:bg-blue-950/60 dark:text-blue-300'
                          : 'text-slate-700 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white'
                      }`}
                    >
                      <span className="flex items-center gap-2.5 truncate">
                        <Icon className={`h-4 w-4 shrink-0 ${isActive ? 'text-blue-700 dark:text-blue-400' : 'text-slate-500 dark:text-slate-400'}`} />
                        <span className="truncate">{item.label}</span>
                      </span>
                      {item.id === 'notifications' && unreadNotifications > 0 && (
                        <span className="font-mono text-xs font-semibold text-blue-700 tabular-nums dark:text-blue-400">{unreadNotifications}</span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>

      <div className="border-t border-slate-200 p-4 dark:border-slate-800">
        <div className="text-xs">
          <p className="font-semibold text-slate-900 truncate dark:text-slate-100">{user.name}</p>
          <p className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
            {user.role} · {user.department}
          </p>
        </div>
        <button
          type="button"
          onClick={onLogout}
          className="mt-3 flex w-full items-center justify-center gap-2 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
        >
          <LogOut className="h-3.5 w-3.5" />
          Sign Out
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 lg:block no-print">{sidebarContent}</aside>

      {/* Mobile Sidebar Overlay */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden no-print">
          <div className="w-64 shrink-0">{sidebarContent}</div>
          <div className="flex-1 bg-slate-900/40 dark:bg-slate-950/70" onClick={() => setSidebarOpen(false)} />
        </div>
      )}

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex items-center justify-between gap-4 border-b border-slate-200 bg-white px-6 py-3.5 no-print dark:border-slate-800 dark:bg-slate-900/95">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="rounded-md border border-slate-200 p-1.5 text-slate-700 hover:bg-slate-100 lg:hidden dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              aria-label="Open navigation sidebar"
            >
              <Menu className="h-5 w-5" />
            </button>
            <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm text-slate-500 truncate dark:text-slate-400">
              <button
                type="button"
                onClick={() => onNavigate(getDefaultConsoleRoute(user.role))}
                title={`Go to ${user.role.replace('_', ' ')} console`}
                className="cursor-pointer rounded px-1 py-0.5 font-medium text-slate-600 hover:bg-slate-100 hover:text-blue-700 hover:underline focus:outline-none focus:ring-2 focus:ring-blue-500 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-blue-400"
              >
                Console
              </button>
              <span aria-hidden="true">/</span>
              <span className="font-semibold text-slate-900 truncate dark:text-slate-100">{activeItem?.label || currentPage}</span>
            </nav>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <ThemeToggleButton />
            <button
              type="button"
              onClick={() => onNavigate('notifications')}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <Bell className="h-3.5 w-3.5" />
              Alerts ({unreadNotifications})
            </button>
            <button
              type="button"
              onClick={() => onNavigate('complaints')}
              className="hidden sm:inline-flex items-center gap-1.5 rounded-md bg-blue-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-800 whitespace-nowrap dark:bg-blue-600 dark:hover:bg-blue-700"
            >
              <FileCheck2 className="h-3.5 w-3.5" />
              New Report
            </button>
          </div>
        </header>

        <main className="flex-1 p-6 lg:p-8">
          <div className="mx-auto max-w-7xl">{children}</div>
        </main>
      </div>
    </div>
  );
}
