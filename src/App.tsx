import { useCallback, useEffect, useState } from 'react';
import { PublicLayout } from './components/PublicLayout.tsx';
import { WorkspaceLayout } from './components/WorkspaceLayout.tsx';
import { apiRequest, getDefaultConsoleRoute, setAuthToken } from './lib/api.ts';
import { ThemeProvider } from './lib/theme.tsx';
import { AlertsPage, NotificationsPage, ProfileSecurityPage } from './pages/AlertsAndMonitoringPages.tsx';
import { AuthPages } from './pages/AuthPages.tsx';
import {
  BehavioralAnalysisPage,
  DeviceMonitoringPage,
  EvidenceVaultPage,
  LocationIntelPage
} from './pages/EvidenceAndIntelPages.tsx';
import { AiAssistantPage, ComplaintsPage, RelationshipGraphPage } from './pages/GraphComplaintsAssistantPages.tsx';
import { PublicPages } from './pages/PublicPages.tsx';
import {
  AdminDashboardPage,
  FirewallManagementPage,
  IncidentResponsePage,
  InvestigatorDashboardPage,
  SecurityMonitoringPage,
  SuperAdminDashboardPage
} from './pages/RoleConsolesPages.tsx';
import { FraudScannerPage, ThreatScannersPage } from './pages/ScannersPages.tsx';
import { TransactionsPage } from './pages/TransactionsPage.tsx';
import { UserDashboardPage } from './pages/UserDashboardPage.tsx';
import type { AuthUser, NotificationRecord, PageRoute, UserRole } from './types.ts';

const PUBLIC_PAGES: PageRoute[] = [
  'home',
  'about',
  'features',
  'how-it-works',
  'ai-technology',
  'security-architecture',
  'privacy',
  'contact',
  'terms',
  'login',
  'register',
  'forgot-password'
];

const ROUTE_ROLE_REQUIREMENTS: Partial<Record<PageRoute, UserRole[]>> = {
  investigator: ['INVESTIGATOR', 'ADMIN', 'SUPER_ADMIN'],
  incidents: ['INVESTIGATOR', 'ADMIN', 'SUPER_ADMIN'],
  'security-monitoring': ['INVESTIGATOR', 'ADMIN', 'SUPER_ADMIN'],
  admin: ['ADMIN', 'SUPER_ADMIN'],
  firewall: ['ADMIN', 'SUPER_ADMIN'],
  'super-admin': ['SUPER_ADMIN']
};

function getInitialRoute(): PageRoute {
  const hash = window.location.hash.replace(/^#\/?/, '') as PageRoute;
  if (hash) return hash;
  return 'home';
}

function AppShell() {
  const [page, setPage] = useState<PageRoute>(getInitialRoute);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [unreadCount, setUnreadCount] = useState(0);

  const navigate = useCallback((next: PageRoute) => {
    setPage(next);
    window.location.hash = `#/${next}`;
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  useEffect(() => {
    const onHash = () => {
      const h = window.location.hash.replace(/^#\/?/, '') as PageRoute;
      if (h) setPage(h);
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const refreshUnread = useCallback(async () => {
    if (!user) {
      setUnreadCount(0);
      return;
    }
    try {
      const res = await apiRequest<{ items: NotificationRecord[] }>('/api/notifications');
      setUnreadCount(res.items.filter((i) => i.is_read === 0).length);
    } catch {
      // ignore background poll failures
    }
  }, [user]);

  useEffect(() => {
    void refreshUnread();
  }, [refreshUnread]);

  async function handleLogout() {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } catch {
      // ignore
    }
    setAuthToken(null);
    setUser(null);
    setUnreadCount(0);
    navigate('home');
  }

  function handleAuthenticated(nextUser: AuthUser) {
    setUser(nextUser);
    navigate(getDefaultConsoleRoute(nextUser.role));
  }

  const isPublic = PUBLIC_PAGES.includes(page);

  if (!isPublic && !user) {
    return (
      <PublicLayout currentPage="login" user={null} onNavigate={navigate}>
        <AuthPages page="login" onNavigate={navigate} onAuthenticated={handleAuthenticated} />
      </PublicLayout>
    );
  }

  if (isPublic) {
    return (
      <PublicLayout currentPage={page} user={user} onNavigate={navigate}>
        {page === 'login' || page === 'register' || page === 'forgot-password' ? (
          <AuthPages page={page} onNavigate={navigate} onAuthenticated={handleAuthenticated} />
        ) : (
          <PublicPages page={page} user={user} onNavigate={navigate} />
        )}
      </PublicLayout>
    );
  }

  const activeUser = user!;
  const requiredRoles = ROUTE_ROLE_REQUIREMENTS[page];
  const roleDenied = Boolean(requiredRoles && !requiredRoles.includes(activeUser.role));

  return (
    <WorkspaceLayout
      user={activeUser}
      currentPage={page}
      unreadNotifications={unreadCount}
      onNavigate={navigate}
      onLogout={() => void handleLogout()}
    >
      {roleDenied ? (
        <div className="rounded-lg border border-red-200 bg-red-50 p-6 text-sm text-red-900 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-200">
          <h1 className="text-lg font-bold">Role Access Restricted</h1>
          <p className="mt-1">
            Your current role (<span className="font-mono">{activeUser.role}</span>) does not permit access to this console. Required:{' '}
            <span className="font-mono">{requiredRoles?.join(' or ')}</span>.
          </p>
          <button
            type="button"
            onClick={() => navigate(getDefaultConsoleRoute(activeUser.role))}
            className="mt-4 rounded-md bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-white"
          >
            Return to Console
          </button>
        </div>
      ) : (
        <>
          {page === 'dashboard' && <UserDashboardPage user={activeUser} onNavigate={navigate} />}
          {page === 'transactions' && <TransactionsPage />}
          {page === 'scanner' && <FraudScannerPage />}
          {page === 'threat-scanners' && <ThreatScannersPage />}
          {page === 'alerts' && <AlertsPage />}
          {page === 'evidence' && <EvidenceVaultPage />}
          {page === 'location-intel' && <LocationIntelPage />}
          {page === 'devices' && <DeviceMonitoringPage />}
          {page === 'behavioral' && <BehavioralAnalysisPage />}
          {page === 'graph' && <RelationshipGraphPage />}
          {page === 'complaints' && <ComplaintsPage />}
          {page === 'assistant' && <AiAssistantPage />}
          {page === 'notifications' && <NotificationsPage onUnreadChange={() => void refreshUnread()} />}
          {page === 'profile' && <ProfileSecurityPage user={activeUser} onUserUpdated={setUser} />}
          {page === 'investigator' && <InvestigatorDashboardPage />}
          {page === 'admin' && <AdminDashboardPage currentUser={activeUser} />}
          {page === 'super-admin' && <SuperAdminDashboardPage />}
          {page === 'firewall' && <FirewallManagementPage />}
          {page === 'security-monitoring' && <SecurityMonitoringPage />}
          {page === 'incidents' && <IncidentResponsePage />}
        </>
      )}
    </WorkspaceLayout>
  );
}

export default function App() {
  return (
    <ThemeProvider>
      <AppShell />
    </ThemeProvider>
  );
}
