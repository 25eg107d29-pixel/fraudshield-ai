import { Check, CheckCheck, Key, RefreshCw, Search, Shield, Trash2 } from 'lucide-react';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  NoticeBanner,
  PageHeader,
  RiskBadge,
  StatusBadge
} from '../components/UiPrimitives.tsx';
import { apiRequest, formatDateTime } from '../lib/api.ts';
import type { AlertRecord, AuthUser, NotificationRecord } from '../types.ts';

const inputCls =
  'mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500';
const labelCls = 'block text-xs font-medium text-slate-700 dark:text-slate-300';

export function AlertsPage() {
  const [items, setItems] = useState<AlertRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [search, setSearch] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [confirmAlert, setConfirmAlert] = useState<{ alert: AlertRecord; nextStatus: 'ESCALATED' | 'DISMISSED' } | null>(null);
  const [busy, setBusy] = useState(false);

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const p = new URLSearchParams({ severity, status, search });
      const res = await apiRequest<{ items: AlertRecord[] }>(`/api/alerts?${p.toString()}`);
      setItems(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load alerts.');
    } finally {
      setLoading(false);
    }
  }, [severity, status, search]);

  useEffect(() => {
    void loadAlerts();
  }, [loadAlerts]);

  async function updateAlertStatus(id: string, nextStatus: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiRequest(`/api/alerts/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: nextStatus })
      });
      setConfirmAlert(null);
      setNotice(`Alert updated to ${nextStatus}.`);
      await loadAlerts();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update alert.');
      setConfirmAlert(null);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Alerts Center"
        subtitle="Review, acknowledge, resolve, or escalate risk alerts into Incident Response. Escalation and dismissal require confirmation."
        actions={
          <button
            type="button"
            onClick={() => void loadAlerts()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        }
      />

      {notice && <NoticeBanner variant="success" message={notice} onDismiss={() => setNotice(null)} />}
      {error && <ErrorBanner message={error} onRetry={() => void loadAlerts()} onDismiss={() => setError(null)} />}

      <div className="flex flex-wrap gap-3 rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
          <input
            type="text"
            aria-label="Search alerts"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search alert title or description..."
            className="w-full rounded-md border border-slate-300 bg-white py-2 pl-9 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500"
          />
        </div>
        <select
          aria-label="Filter alerts by severity"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <select
          aria-label="Filter alerts by status"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        >
          <option value="">All Statuses</option>
          <option value="OPEN">OPEN</option>
          <option value="ACKNOWLEDGED">ACKNOWLEDGED</option>
          <option value="ESCALATED">ESCALATED</option>
          <option value="RESOLVED">RESOLVED</option>
          <option value="DISMISSED">DISMISSED</option>
        </select>
      </div>

      <div className="space-y-3">
        {loading ? (
          <LoadingState message="Loading risk alerts..." />
        ) : items.length === 0 ? (
          <EmptyState
            title="No alerts match the selected filters"
            description="Adjust search or severity/status filters to view persisted risk alerts."
          />
        ) : (
          items.map((a) => (
            <div
              key={a.id}
              className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
            >
              <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
                <div>
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <RiskBadge level={a.severity} />
                    <StatusBadge status={a.status} />
                    <span className="text-slate-500 dark:text-slate-400">{a.category}</span>
                    <span aria-hidden="true" className="text-slate-400">
                      ·
                    </span>
                    <span className="text-slate-500 dark:text-slate-400">{formatDateTime(a.created_at)}</span>
                  </div>
                  <h3 className="mt-2 text-base font-semibold text-slate-900 dark:text-slate-100">{a.title}</h3>
                  <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">{a.description}</p>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  {a.status === 'OPEN' && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void updateAlertStatus(a.id, 'ACKNOWLEDGED')}
                      className="rounded-md border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                    >
                      Acknowledge
                    </button>
                  )}
                  {a.status !== 'RESOLVED' && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void updateAlertStatus(a.id, 'RESOLVED')}
                      className="rounded-md border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-xs font-medium text-emerald-800 hover:bg-emerald-100 disabled:opacity-50 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300 dark:hover:bg-emerald-950"
                    >
                      Resolve
                    </button>
                  )}
                  {a.status !== 'ESCALATED' && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => setConfirmAlert({ alert: a, nextStatus: 'ESCALATED' })}
                      className="rounded-md bg-red-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-red-800 disabled:opacity-50"
                    >
                      Escalate to Incident
                    </button>
                  )}
                  {a.status !== 'DISMISSED' && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => setConfirmAlert({ alert: a, nextStatus: 'DISMISSED' })}
                      className="rounded-md border border-slate-200 px-3 py-1.5 text-xs text-slate-600 hover:bg-slate-100 disabled:opacity-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                    >
                      Dismiss
                    </button>
                  )}
                </div>
              </div>
            </div>
          ))
        )}
      </div>

      <ConfirmDialog
        open={Boolean(confirmAlert)}
        title={confirmAlert?.nextStatus === 'ESCALATED' ? 'Escalate Alert to Incident Response?' : 'Dismiss Risk Alert?'}
        description={
          confirmAlert?.nextStatus === 'ESCALATED'
            ? 'Escalating creates an active Incident record with a containment playbook and records an audit entry.'
            : 'Dismissing marks this alert inactive. Confirm you have verified no fraudulent activity occurred.'
        }
        confirmLabel={confirmAlert?.nextStatus === 'ESCALATED' ? 'Escalate Alert' : 'Dismiss Alert'}
        variant={confirmAlert?.nextStatus === 'ESCALATED' ? 'danger' : 'primary'}
        busy={busy}
        onConfirm={() => confirmAlert && void updateAlertStatus(confirmAlert.alert.id, confirmAlert.nextStatus)}
        onCancel={() => setConfirmAlert(null)}
      />
    </div>
  );
}

export function NotificationsPage({ onUnreadChange }: { onUnreadChange: () => void }) {
  const [items, setItems] = useState<NotificationRecord[]>([]);
  const [filterUnread, setFilterUnread] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [markingAll, setMarkingAll] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{ items: NotificationRecord[] }>('/api/notifications');
      setItems(res.items);
      onUnreadChange();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load notifications.');
    } finally {
      setLoading(false);
    }
  }, [onUnreadChange]);

  useEffect(() => {
    void load();
  }, [load]);

  async function markRead(id: string) {
    setBusyId(id);
    setError(null);
    try {
      await apiRequest(`/api/notifications/${id}/read`, { method: 'PATCH' });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to mark notification as read.');
    } finally {
      setBusyId(null);
    }
  }

  async function markAllRead() {
    setMarkingAll(true);
    setError(null);
    try {
      await apiRequest('/api/notifications/mark-all-read', { method: 'POST' });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to mark all notifications read.');
    } finally {
      setMarkingAll(false);
    }
  }

  async function remove(id: string) {
    setBusyId(id);
    setError(null);
    try {
      await apiRequest(`/api/notifications/${id}`, { method: 'DELETE' });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete notification.');
    } finally {
      setBusyId(null);
    }
  }

  const visible = filterUnread ? items.filter((i) => i.is_read === 0) : items;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Notifications"
        subtitle="Account security events, alert triggers, and case updates persisted in SQLite."
        actions={
          <div className="flex items-center gap-3">
            <label htmlFor="notif-unread-only" className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer dark:text-slate-300">
              <input
                id="notif-unread-only"
                type="checkbox"
                checked={filterUnread}
                onChange={(e) => setFilterUnread(e.target.checked)}
              />
              Unread only
            </label>
            <button
              type="button"
              disabled={markingAll || items.length === 0}
              onClick={() => void markAllRead()}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <CheckCheck className="h-3.5 w-3.5" />
              {markingAll ? 'Updating...' : 'Mark All Read'}
            </button>
          </div>
        }
      />

      {error && <ErrorBanner message={error} onRetry={() => void load()} onDismiss={() => setError(null)} />}

      {loading ? (
        <LoadingState message="Loading notifications..." />
      ) : visible.length === 0 ? (
        <EmptyState
          title="No notifications to display"
          description={filterUnread ? 'You have no unread notifications.' : 'New alerts and account security notices will appear here.'}
        />
      ) : (
        <div className="divide-y divide-slate-200 rounded-lg border border-slate-200 bg-white dark:divide-slate-800 dark:border-slate-800 dark:bg-slate-900">
          {visible.map((n) => (
            <div
              key={n.id}
              className={`flex items-start justify-between gap-4 p-5 ${
                n.is_read === 0 ? 'bg-blue-50/40 dark:bg-blue-950/20' : ''
              }`}
            >
              <div>
                <p className="font-mono text-xs text-slate-500 dark:text-slate-400">
                  {n.category} · {n.is_read === 0 ? 'Unread' : 'Read'} · {formatDateTime(n.created_at)}
                </p>
                <h3 className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">{n.title}</h3>
                <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">{n.message}</p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                {n.is_read === 0 && (
                  <button
                    type="button"
                    disabled={busyId === n.id}
                    onClick={() => void markRead(n.id)}
                    aria-label={`Mark notification "${n.title}" read`}
                    title="Mark as read"
                    className="rounded border border-slate-300 px-2.5 py-1 text-xs text-slate-700 hover:bg-white disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                  >
                    <Check className="h-3.5 w-3.5" />
                  </button>
                )}
                <button
                  type="button"
                  disabled={busyId === n.id}
                  onClick={() => void remove(n.id)}
                  className="rounded p-1.5 text-slate-400 hover:text-red-700 disabled:opacity-50 dark:hover:text-red-400"
                  aria-label={`Delete notification "${n.title}"`}
                  title="Delete notification"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function ProfileSecurityPage({
  user,
  onUserUpdated
}: {
  user: AuthUser;
  onUserUpdated: (user: AuthUser) => void;
}) {
  const [name, setName] = useState(user.name);
  const [department, setDepartment] = useState(user.department);
  const [mfaEnabled, setMfaEnabled] = useState(user.mfaEnabled);
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [sessions, setSessions] = useState<Array<{ id: string; ip_address: string; user_agent: string; created_at: string; revoked: number }>>([]);
  const [loadingSessions, setLoadingSessions] = useState(true);
  const [currentSessionId, setCurrentSessionId] = useState('');
  const [backupCode, setBackupCode] = useState<string | null>(null);
  const [savingProfile, setSavingProfile] = useState(false);
  const [savingPassword, setSavingPassword] = useState(false);
  const [revokingBusy, setRevokingBusy] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<{ id: string; ip_address: string } | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    setName(user.name);
    setDepartment(user.department);
    setMfaEnabled(user.mfaEnabled);
  }, [user]);

  const loadSessions = useCallback(async () => {
    setLoadingSessions(true);
    try {
      const res = await apiRequest<{
        sessions: Array<{ id: string; ip_address: string; user_agent: string; created_at: string; revoked: number }>;
        currentSessionId: string;
        mfaBackupCode: string | null;
      }>('/api/profile/sessions');
      setSessions(res.sessions);
      setCurrentSessionId(res.currentSessionId);
      setBackupCode(res.mfaBackupCode);
    } catch (error) {
      setErr(error instanceof Error ? error.message : 'Unable to load active sessions.');
    } finally {
      setLoadingSessions(false);
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  async function saveProfile(e: FormEvent) {
    e.preventDefault();
    setSavingProfile(true);
    setMsg(null);
    setErr(null);
    try {
      const res = await apiRequest<{ user: AuthUser }>('/api/profile', {
        method: 'PUT',
        body: JSON.stringify({ name, department, mfaEnabled })
      });
      onUserUpdated(res.user);
      setMsg('Profile & security preferences saved.');
    } catch (error) {
      setErr(error instanceof Error ? error.message : 'Update failed.');
    } finally {
      setSavingProfile(false);
    }
  }

  async function updatePassword(e: FormEvent) {
    e.preventDefault();
    setSavingPassword(true);
    setMsg(null);
    setErr(null);
    try {
      const res = await apiRequest<{ message: string }>('/api/profile/password', {
        method: 'PUT',
        body: JSON.stringify({ currentPassword, newPassword })
      });
      setCurrentPassword('');
      setNewPassword('');
      setMsg(res.message);
    } catch (error) {
      setErr(error instanceof Error ? error.message : 'Password change failed.');
    } finally {
      setSavingPassword(false);
    }
  }

  async function confirmRevokeSession() {
    if (!revokeTarget) return;
    setRevokingBusy(true);
    setErr(null);
    try {
      await apiRequest(`/api/profile/sessions/${revokeTarget.id}`, { method: 'DELETE' });
      setRevokeTarget(null);
      setMsg('Session revoked.');
      await loadSessions();
    } catch (error) {
      setErr(error instanceof Error ? error.message : 'Unable to revoke session.');
      setRevokeTarget(null);
    } finally {
      setRevokingBusy(false);
    }
  }

  return (
    <div className="space-y-8">
      <PageHeader
        title="Profile & Account Security"
        subtitle="Manage profile metadata, MFA preference, password credentials, and active sessions."
      />

      {msg && <NoticeBanner variant="success" message={msg} onDismiss={() => setMsg(null)} />}
      {err && <ErrorBanner message={err} onDismiss={() => setErr(null)} />}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <form
          onSubmit={saveProfile}
          className="rounded-lg border border-slate-200 bg-white p-6 space-y-4 dark:border-slate-800 dark:bg-slate-900"
        >
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-blue-700 dark:text-blue-400" />
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Identity &amp; MFA Preference</h2>
          </div>
          <div>
            <label htmlFor="profile-email" className={labelCls}>
              Email (Immutable)
            </label>
            <input
              id="profile-email"
              type="text"
              disabled
              value={user.email}
              className="mt-1 w-full rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400"
            />
          </div>
          <div>
            <label htmlFor="profile-name" className={labelCls}>
              Display Name
            </label>
            <input
              id="profile-name"
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              className={inputCls}
            />
          </div>
          <div>
            <label htmlFor="profile-dept" className={labelCls}>
              Department
            </label>
            <input
              id="profile-dept"
              type="text"
              value={department}
              onChange={(e) => setDepartment(e.target.value)}
              className={inputCls}
            />
          </div>
          <label htmlFor="profile-mfa" className="flex items-center gap-2 text-sm text-slate-700 cursor-pointer dark:text-slate-300">
            <input
              id="profile-mfa"
              type="checkbox"
              checked={mfaEnabled}
              onChange={(e) => setMfaEnabled(e.target.checked)}
            />
            Require step-up MFA verification policy
          </label>
          {backupCode && (
            <p className="font-mono text-xs text-slate-500 dark:text-slate-400">Recovery Backup Code: {backupCode}</p>
          )}
          <button
            type="submit"
            disabled={savingProfile}
            className="rounded-md bg-blue-700 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400"
          >
            {savingProfile ? 'Saving...' : 'Save Profile'}
          </button>
        </form>

        <form
          onSubmit={updatePassword}
          className="rounded-lg border border-slate-200 bg-white p-6 space-y-4 dark:border-slate-800 dark:bg-slate-900"
        >
          <div className="flex items-center gap-2">
            <Key className="h-4 w-4 text-blue-700 dark:text-blue-400" />
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Change Password</h2>
          </div>
          <div>
            <label htmlFor="profile-curr-pw" className={labelCls}>
              Current Password
            </label>
            <input
              id="profile-curr-pw"
              type="password"
              required
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className={inputCls}
            />
          </div>
          <div>
            <label htmlFor="profile-new-pw" className={labelCls}>
              New Password (min 8 chars)
            </label>
            <input
              id="profile-new-pw"
              type="password"
              required
              minLength={8}
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className={inputCls}
            />
          </div>
          <button
            type="submit"
            disabled={savingPassword}
            className="rounded-md bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200"
          >
            {savingPassword ? 'Updating...' : 'Update Password'}
          </button>
        </form>
      </div>

      <div className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="border-b border-slate-200 px-6 py-4 dark:border-slate-800">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Session History</h2>
        </div>
        {loadingSessions ? (
          <LoadingState message="Loading session history..." />
        ) : sessions.length === 0 ? (
          <div className="p-6">
            <EmptyState title="No sessions recorded" description="Active authentication sessions will appear here." />
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {sessions.map((s) => (
              <div key={s.id} className="flex flex-wrap items-center justify-between gap-4 px-6 py-3.5 text-xs">
                <div>
                  <p className="font-mono font-medium text-slate-900 dark:text-slate-100">
                    {s.ip_address} {s.id === currentSessionId ? '· Current Session' : ''}
                  </p>
                  <p className="text-slate-500 max-w-xl truncate dark:text-slate-400">{s.user_agent}</p>
                  <p className="text-slate-400 dark:text-slate-500">Issued {formatDateTime(s.created_at)}</p>
                </div>
                {s.revoked === 1 ? (
                  <StatusBadge status="REVOKED" />
                ) : (
                  <button
                    type="button"
                    onClick={() => setRevokeTarget({ id: s.id, ip_address: s.ip_address })}
                    className="rounded border border-red-200 px-3 py-1 font-medium text-red-700 hover:bg-red-50 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/60"
                  >
                    Revoke
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        title="Revoke Authentication Session?"
        description={
          revokeTarget?.id === currentSessionId
            ? `Revoking your current session (${revokeTarget?.ip_address}) will sign you out immediately.`
            : `Revoke bearer session from ${revokeTarget?.ip_address}?`
        }
        confirmLabel="Revoke Session"
        busy={revokingBusy}
        onConfirm={() => void confirmRevokeSession()}
        onCancel={() => setRevokeTarget(null)}
      />
    </div>
  );
}
