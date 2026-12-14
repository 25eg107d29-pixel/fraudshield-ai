import { CheckSquare, Download, Flame, Pencil, Play, Plus, RefreshCw, Shield, ShieldAlert, Trash2, X } from 'lucide-react';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { HorizontalDistributionBar } from '../components/Charts.tsx';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  MetricCard,
  NoticeBanner,
  PageHeader,
  RiskBadge,
  StatusBadge,
  safeJsonParse
} from '../components/UiPrimitives.tsx';
import { apiRequest, formatDateTime, formatMoney, riskTextColor } from '../lib/api.ts';
import type {
  AlertRecord,
  AuditLogRecord,
  AuthUser,
  ComplaintRecord,
  FirewallRuleRecord,
  IncidentRecord,
  RuntimeCapabilities,
  SecurityEventRecord,
  TransactionRecord
} from '../types.ts';

const inputCls =
  'w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500';
const selectCls =
  'rounded border border-slate-300 bg-white px-2.5 py-2 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100';

export function InvestigatorDashboardPage() {
  const [flaggedTxs, setFlaggedTxs] = useState<TransactionRecord[]>([]);
  const [complaints, setComplaints] = useState<ComplaintRecord[]>([]);
  const [alerts, setAlerts] = useState<AlertRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});
  const [statusDrafts, setStatusDrafts] = useState<Record<string, string>>({});
  const [savingCaseId, setSavingCaseId] = useState<string | null>(null);
  const [decisionBusy, setDecisionBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [confirmTx, setConfirmTx] = useState<{ tx: TransactionRecord; status: 'BLOCKED' | 'CLEARED' } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{
        flaggedTransactions: TransactionRecord[];
        complaints: ComplaintRecord[];
        openAlerts: AlertRecord[];
      }>('/api/investigator/overview');
      setFlaggedTxs(res.flaggedTransactions);
      setComplaints(res.complaints);
      setAlerts(res.openAlerts);
      const notes: Record<string, string> = {};
      const statuses: Record<string, string> = {};
      for (const c of res.complaints) {
        notes[c.id] = c.investigator_notes || '';
        statuses[c.id] = c.status;
      }
      setNoteDrafts(notes);
      setStatusDrafts(statuses);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load investigator workbench.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function saveComplaintReview(c: ComplaintRecord) {
    setSavingCaseId(c.id);
    setError(null);
    setMsg(null);
    try {
      await apiRequest(`/api/complaints/${c.id}`, {
        method: 'PUT',
        body: JSON.stringify({
          status: statusDrafts[c.id] || c.status,
          investigatorNotes: noteDrafts[c.id] ?? c.investigator_notes
        })
      });
      setMsg(`Saved investigator review for ${c.case_number}.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save case update.');
    } finally {
      setSavingCaseId(null);
    }
  }

  async function applyTxDecision() {
    if (!confirmTx) return;
    setDecisionBusy(true);
    setError(null);
    setMsg(null);
    try {
      await apiRequest(`/api/transactions/${confirmTx.tx.id}`, {
        method: 'PUT',
        body: JSON.stringify({ status: confirmTx.status })
      });
      setMsg(`Transaction ${confirmTx.tx.reference_code} marked ${confirmTx.status}.`);
      setConfirmTx(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update transaction status.');
      setConfirmTx(null);
    } finally {
      setDecisionBusy(false);
    }
  }

  return (
    <div className="space-y-8">
      <PageHeader
        title="Investigator Workbench"
        subtitle="Cross-account triage queue for flagged transactions, active alerts, and cybercrime complaint case files."
        actions={
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh Queue
          </button>
        }
      />

      {msg && <NoticeBanner variant="success" message={msg} onDismiss={() => setMsg(null)} />}
      {error && <ErrorBanner message={error} onRetry={() => void load()} onDismiss={() => setError(null)} />}

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
        <MetricCard label="Flagged / High-Risk Transactions" value={flaggedTxs.length} tone="danger" />
        <MetricCard label="Open / Escalated Alerts" value={alerts.length} tone="amber" />
        <MetricCard label="Cybercrime Case Files" value={complaints.length} />
      </div>

      {loading ? (
        <LoadingState message="Loading investigator triage queues..." />
      ) : (
        <>
          <div className="rounded-lg border border-slate-200 bg-white overflow-hidden dark:border-slate-800 dark:bg-slate-900">
            <div className="border-b border-slate-200 px-6 py-4 dark:border-slate-800">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">High-Risk Transaction Triage Queue</h2>
            </div>
            {flaggedTxs.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  title="Triage queue clear"
                  description="No flagged or high-risk transactions currently require investigator review."
                />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
                    <tr>
                      <th className="px-4 py-3">Reference</th>
                      <th className="px-4 py-3">Merchant</th>
                      <th className="px-4 py-3 text-right">Amount</th>
                      <th className="px-4 py-3 text-right">Score</th>
                      <th className="px-4 py-3">Status</th>
                      <th className="px-4 py-3 text-right">Disposition</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {flaggedTxs.map((tx) => (
                      <tr key={tx.id} className="hover:bg-slate-50/60 dark:hover:bg-slate-800/40">
                        <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300">{tx.reference_code}</td>
                        <td className="px-4 py-3 font-medium text-slate-900 dark:text-slate-100">{tx.merchant}</td>
                        <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-900 dark:text-slate-100">
                          {formatMoney(tx.amount, tx.currency)}
                        </td>
                        <td className="px-4 py-3 text-right">
                          <RiskBadge level={tx.risk_level} score={tx.risk_score} />
                        </td>
                        <td className="px-4 py-3">
                          <StatusBadge status={tx.status} />
                        </td>
                        <td className="px-4 py-3 text-right space-x-2 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => setConfirmTx({ tx, status: 'CLEARED' })}
                            className="rounded border border-emerald-300 px-2.5 py-1 text-xs font-medium text-emerald-700 hover:bg-emerald-50 dark:border-emerald-800 dark:text-emerald-300 dark:hover:bg-emerald-950/60"
                          >
                            Clear
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmTx({ tx, status: 'BLOCKED' })}
                            className="rounded bg-red-700 px-2.5 py-1 text-xs font-medium text-white hover:bg-red-800"
                          >
                            Block
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="space-y-4">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Cybercrime Complaint Cases</h2>
            {complaints.length === 0 ? (
              <EmptyState title="No cybercrime complaints" description="Filed user drafts will appear here for investigator review." />
            ) : (
              complaints.map((c) => (
                <div
                  key={c.id}
                  className="rounded-lg border border-slate-200 bg-white p-5 space-y-3 dark:border-slate-800 dark:bg-slate-900"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="font-mono text-xs text-slate-500 dark:text-slate-400">
                        {c.case_number} · Reporter: {c.reporter_name} ({c.reporter_email})
                      </p>
                      <h3 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100">{c.title}</h3>
                    </div>
                    <select
                      aria-label={`Case status for ${c.case_number}`}
                      value={statusDrafts[c.id] || c.status}
                      onChange={(e) => setStatusDrafts((p) => ({ ...p, [c.id]: e.target.value }))}
                      className={`${selectCls} font-mono`}
                    >
                      <option value="DRAFT">DRAFT</option>
                      <option value="READY_FOR_FILING">READY_FOR_FILING</option>
                      <option value="UNDER_INVESTIGATION">UNDER_INVESTIGATION</option>
                      <option value="CLOSED">CLOSED</option>
                    </select>
                  </div>
                  <p className="text-sm text-slate-700 dark:text-slate-300">{c.narrative}</p>
                  <div className="flex flex-col gap-2 sm:flex-row">
                    <input
                      type="text"
                      aria-label={`Investigator notes for ${c.case_number}`}
                      value={noteDrafts[c.id] ?? ''}
                      onChange={(e) => setNoteDrafts((p) => ({ ...p, [c.id]: e.target.value }))}
                      placeholder="Investigator findings & disposition notes..."
                      className="flex-1 rounded border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                    />
                    <button
                      type="button"
                      disabled={savingCaseId === c.id}
                      onClick={() => void saveComplaintReview(c)}
                      className="rounded bg-blue-700 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400 whitespace-nowrap"
                    >
                      {savingCaseId === c.id ? 'Saving...' : 'Save Case Update'}
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </>
      )}

      <ConfirmDialog
        open={Boolean(confirmTx)}
        title={`${confirmTx?.status === 'BLOCKED' ? 'Block' : 'Clear'} Transaction ${confirmTx?.tx.reference_code}?`}
        description={`Confirm updating ${confirmTx?.tx.merchant} (${formatMoney(confirmTx?.tx.amount || 0)}) to ${confirmTx?.status}.`}
        confirmLabel={`Confirm ${confirmTx?.status}`}
        variant={confirmTx?.status === 'CLEARED' ? 'primary' : 'danger'}
        busy={decisionBusy}
        onConfirm={() => void applyTxDecision()}
        onCancel={() => setConfirmTx(null)}
      />
    </div>
  );
}

export function AdminDashboardPage({ currentUser }: { currentUser: AuthUser }) {
  const [users, setUsers] = useState<Array<{ id: string; email: string; name: string; role: string; department: string; status: string; last_login_at: string | null }>>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogRecord[]>([]);
  const [contacts, setContacts] = useState<Array<{ id: string; name: string; email: string; organization: string; subject: string; message: string; status: string; created_at: string }>>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [auditSearch, setAuditSearch] = useState('');
  const [confirmUser, setConfirmUser] = useState<{ id: string; email: string; nextStatus: 'ACTIVE' | 'SUSPENDED' } | null>(null);
  const [busyStatus, setBusyStatus] = useState(false);
  const [tab, setTab] = useState<'USERS' | 'AUDIT' | 'INBOX'>('USERS');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{
        users: Array<{ id: string; email: string; name: string; role: string; department: string; status: string; last_login_at: string | null }>;
        auditLogs: AuditLogRecord[];
        contactSubmissions: Array<{ id: string; name: string; email: string; organization: string; subject: string; message: string; status: string; created_at: string }>;
      }>('/api/admin/overview');
      setUsers(res.users);
      setAuditLogs(res.auditLogs);
      setContacts(res.contactSubmissions);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Admin Console.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function updateUserRole(id: string, role: string) {
    setError(null);
    setNotice(null);
    try {
      await apiRequest(`/api/admin/users/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ role })
      });
      setNotice(`Updated user role to ${role}.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update user role.');
    }
  }

  async function confirmUserStatus() {
    if (!confirmUser) return;
    setBusyStatus(true);
    setError(null);
    setNotice(null);
    try {
      await apiRequest(`/api/admin/users/${confirmUser.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status: confirmUser.nextStatus })
      });
      setNotice(`Account ${confirmUser.email} marked ${confirmUser.nextStatus}.`);
      setConfirmUser(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update account status.');
      setConfirmUser(null);
    } finally {
      setBusyStatus(false);
    }
  }

  async function updateContactStatus(id: string, status: string) {
    setError(null);
    setNotice(null);
    try {
      await apiRequest(`/api/admin/contacts/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status })
      });
      setNotice(`Inquiry status updated to ${status}.`);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to update inquiry status.');
    }
  }

  async function exportAuditCsv() {
    setError(null);
    try {
      const csv = await apiRequest<string>('/api/admin/audit-logs/export');
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'fraudshield-audit-logs.csv';
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to export audit logs CSV.');
    }
  }

  const filteredLogs = auditLogs.filter(
    (l) =>
      !auditSearch.trim() ||
      l.action.toLowerCase().includes(auditSearch.toLowerCase()) ||
      l.actor_email.toLowerCase().includes(auditSearch.toLowerCase()) ||
      l.details.toLowerCase().includes(auditSearch.toLowerCase())
  );

  return (
    <div className="space-y-6">
      <PageHeader
        title="Admin Console"
        subtitle="Manage account roles, account suspension, persisted audit trails, and public contact inquiries."
        actions={
          <button
            type="button"
            onClick={() => void exportAuditCsv()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Download className="h-4 w-4" />
            Export Audit Logs CSV
          </button>
        }
      />

      {notice && <NoticeBanner variant="success" message={notice} onDismiss={() => setNotice(null)} />}
      {error && <ErrorBanner message={error} onRetry={() => void load()} onDismiss={() => setError(null)} />}

      <div
        role="tablist"
        aria-label="Admin sections"
        className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-100 p-1 dark:border-slate-800 dark:bg-slate-900"
      >
        {[
          { id: 'USERS' as const, label: `Users (${users.length})` },
          { id: 'AUDIT' as const, label: `Audit Logs (${auditLogs.length})` },
          { id: 'INBOX' as const, label: `Contact Inbox (${contacts.length})` }
        ].map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            onClick={() => setTab(t.id)}
            className={`rounded-md px-4 py-2 text-xs font-semibold transition-colors ${
              tab === t.id
                ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-slate-100'
                : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {loading ? (
        <LoadingState message="Loading Admin Console records..." />
      ) : (
        <>
          {tab === 'USERS' && (
            <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
                  <tr>
                    <th className="px-4 py-3">User</th>
                    <th className="px-4 py-3">Department</th>
                    <th className="px-4 py-3">Role</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {users.map((u) => {
                    const isSelf = u.id === currentUser.id;
                    const protectedSuper = u.role === 'SUPER_ADMIN' && currentUser.role !== 'SUPER_ADMIN';
                    return (
                      <tr key={u.id} className="hover:bg-slate-50/60 dark:hover:bg-slate-800/40">
                        <td className="px-4 py-3">
                          <p className="font-medium text-slate-900 dark:text-slate-100">{u.name}</p>
                          <p className="font-mono text-xs text-slate-500 dark:text-slate-400">{u.email}</p>
                        </td>
                        <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-300">{u.department}</td>
                        <td className="px-4 py-3">
                          <select
                            aria-label={`Role for ${u.email}`}
                            value={u.role}
                            disabled={isSelf || protectedSuper}
                            onChange={(e) => void updateUserRole(u.id, e.target.value)}
                            className={`${selectCls} font-mono disabled:opacity-50`}
                          >
                            <option value="USER">USER</option>
                            <option value="INVESTIGATOR">INVESTIGATOR</option>
                            <option value="ADMIN">ADMIN</option>
                            {currentUser.role === 'SUPER_ADMIN' && <option value="SUPER_ADMIN">SUPER_ADMIN</option>}
                          </select>
                        </td>
                        <td className="px-4 py-3">
                          <StatusBadge status={u.status} />
                        </td>
                        <td className="px-4 py-3 text-right">
                          {!isSelf && !protectedSuper && (
                            <button
                              type="button"
                              onClick={() =>
                                setConfirmUser({
                                  id: u.id,
                                  email: u.email,
                                  nextStatus: u.status === 'ACTIVE' ? 'SUSPENDED' : 'ACTIVE'
                                })
                              }
                              className={`rounded px-3 py-1 text-xs font-medium ${
                                u.status === 'ACTIVE'
                                  ? 'border border-red-200 text-red-700 hover:bg-red-50 dark:border-red-900 dark:text-red-300 dark:hover:bg-red-950/60'
                                  : 'border border-emerald-200 text-emerald-700 hover:bg-emerald-50 dark:border-emerald-900 dark:text-emerald-300 dark:hover:bg-emerald-950/60'
                              }`}
                            >
                              {u.status === 'ACTIVE' ? 'Suspend' : 'Activate'}
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {tab === 'AUDIT' && (
            <div className="space-y-3">
              <input
                type="text"
                aria-label="Filter audit logs"
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                placeholder="Filter audit logs by action, actor email, or details..."
                className={inputCls}
              />
              {filteredLogs.length === 0 ? (
                <EmptyState
                  title="No matching audit entries"
                  description="Clear or refine your filter to view persisted system audit events."
                />
              ) : (
                <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
                      <tr>
                        <th className="px-4 py-2.5">Timestamp</th>
                        <th className="px-4 py-2.5">Actor</th>
                        <th className="px-4 py-2.5">Action</th>
                        <th className="px-4 py-2.5">Details</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                      {filteredLogs.map((l) => (
                        <tr key={l.id}>
                          <td className="px-4 py-2.5 font-mono text-slate-500 whitespace-nowrap dark:text-slate-400">
                            {formatDateTime(l.created_at)}
                          </td>
                          <td className="px-4 py-2.5 font-mono text-slate-800 dark:text-slate-200">
                            {l.actor_email} ({l.actor_role})
                          </td>
                          <td className="px-4 py-2.5 font-mono font-semibold text-blue-800 dark:text-blue-400">{l.action}</td>
                          <td className="px-4 py-2.5 text-slate-600 dark:text-slate-300">{l.details}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {tab === 'INBOX' && (
            <div className="space-y-3">
              {contacts.length === 0 ? (
                <EmptyState
                  title="Contact inbox is empty"
                  description="Submissions from the public Contact page will appear here."
                />
              ) : (
                contacts.map((c) => (
                  <div
                    key={c.id}
                    className="rounded-lg border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-slate-900"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <p className="font-mono text-xs text-slate-500 dark:text-slate-400">
                          {c.name} ({c.email}) · {c.organization || 'No Org'} · {formatDateTime(c.created_at)}
                        </p>
                        <h3 className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">{c.subject}</h3>
                      </div>
                      <select
                        aria-label={`Contact status for ${c.subject}`}
                        value={c.status}
                        onChange={(e) => void updateContactStatus(c.id, e.target.value)}
                        className={`${selectCls} font-mono`}
                      >
                        <option value="NEW">NEW</option>
                        <option value="REVIEWED">REVIEWED</option>
                        <option value="REPLIED">REPLIED</option>
                      </select>
                    </div>
                    <p className="mt-2 text-sm text-slate-700 dark:text-slate-300">{c.message}</p>
                  </div>
                ))
              )}
            </div>
          )}
        </>
      )}

      <ConfirmDialog
        open={Boolean(confirmUser)}
        title={`${confirmUser?.nextStatus === 'SUSPENDED' ? 'Suspend' : 'Activate'} Account ${confirmUser?.email}?`}
        description="Suspending revokes all active bearer sessions for this account immediately."
        confirmLabel={`Confirm ${confirmUser?.nextStatus}`}
        variant={confirmUser?.nextStatus === 'SUSPENDED' ? 'danger' : 'primary'}
        busy={busyStatus}
        onConfirm={() => void confirmUserStatus()}
        onCancel={() => setConfirmUser(null)}
      />
    </div>
  );
}

export function SuperAdminDashboardPage() {
  const [settings, setSettings] = useState<Record<string, string>>({});
  const [tableCounts, setTableCounts] = useState<Record<string, number>>({});
  const [capabilities, setCapabilities] = useState<RuntimeCapabilities | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [confirmReset, setConfirmReset] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setErr(null);
    try {
      const [saRes, capRes] = await Promise.all([
        apiRequest<{ settings: Array<{ key: string; value: string }>; tableCounts: Record<string, number> }>('/api/super-admin/settings'),
        apiRequest<{ runtime: RuntimeCapabilities }>('/api/system/capabilities')
      ]);
      const map: Record<string, string> = {};
      for (const s of saRes.settings) map[s.key] = s.value;
      setSettings(map);
      setTableCounts(saRes.tableCounts);
      setCapabilities(capRes.runtime);
    } catch (error) {
      setErr(error instanceof Error ? error.message : 'Unable to load Super-Admin settings.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function saveCalibration(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setMsg(null);
    setErr(null);
    try {
      await apiRequest('/api/super-admin/settings', {
        method: 'PUT',
        body: JSON.stringify({ settings })
      });
      setMsg('Deterministic rule thresholds saved to SQLite. New scans and transactions will use these live values.');
      await load();
    } catch (error) {
      setErr(error instanceof Error ? error.message : 'Unable to save calibration thresholds.');
    } finally {
      setSaving(false);
    }
  }

  async function resetDemoData() {
    setResetting(true);
    setErr(null);
    setMsg(null);
    try {
      const res = await apiRequest<{ message: string }>('/api/super-admin/reset-demo', { method: 'POST' });
      setConfirmReset(false);
      setMsg(res.message);
      await load();
    } catch (error) {
      setErr(error instanceof Error ? error.message : 'Failed to reset demo baseline.');
      setConfirmReset(false);
    } finally {
      setResetting(false);
    }
  }

  return (
    <div className="space-y-8">
      <PageHeader
        title="Super-Admin Governance & Calibration"
        subtitle="Calibrate live deterministic scoring thresholds, inspect SQLite table metrics, and manage the synthetic DEMO DATA baseline."
      />

      {msg && <NoticeBanner variant="success" message={msg} onDismiss={() => setMsg(null)} />}
      {err && <ErrorBanner message={err} onRetry={() => void load()} onDismiss={() => setErr(null)} />}

      {loading ? (
        <LoadingState message="Loading governance calibration settings..." />
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <form
            onSubmit={saveCalibration}
            className="rounded-lg border border-slate-200 bg-white p-6 space-y-4 lg:col-span-6 dark:border-slate-800 dark:bg-slate-900"
          >
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Deterministic Rule Engine Thresholds</h2>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="sa-high-risk" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  High Risk Threshold (20–99)
                </label>
                <input
                  id="sa-high-risk"
                  type="number"
                  min={20}
                  max={99}
                  value={settings.highRiskThreshold || '70'}
                  onChange={(e) => setSettings((s) => ({ ...s, highRiskThreshold: e.target.value }))}
                  className={`${inputCls} mt-1 font-mono`}
                />
              </div>
              <div>
                <label htmlFor="sa-med-risk" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Medium Risk Threshold (5–85)
                </label>
                <input
                  id="sa-med-risk"
                  type="number"
                  min={5}
                  max={85}
                  value={settings.mediumRiskThreshold || '40'}
                  onChange={(e) => setSettings((s) => ({ ...s, mediumRiskThreshold: e.target.value }))}
                  className={`${inputCls} mt-1 font-mono`}
                />
              </div>
              <div>
                <label htmlFor="sa-large-amt" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Large Amount Trigger (USD)
                </label>
                <input
                  id="sa-large-amt"
                  type="number"
                  min={10}
                  max={10000000}
                  value={settings.largeAmountThreshold || '5000'}
                  onChange={(e) => setSettings((s) => ({ ...s, largeAmountThreshold: e.target.value }))}
                  className={`${inputCls} mt-1 font-mono`}
                />
              </div>
              <div>
                <label htmlFor="sa-velocity" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  24h Velocity Alert Count
                </label>
                <input
                  id="sa-velocity"
                  type="number"
                  min={1}
                  max={1000}
                  value={settings.velocityAlertCount || '4'}
                  onChange={(e) => setSettings((s) => ({ ...s, velocityAlertCount: e.target.value }))}
                  className={`${inputCls} mt-1 font-mono`}
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
              <button
                type="submit"
                disabled={saving}
                className="rounded-md bg-blue-700 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400"
              >
                {saving ? 'Saving...' : 'Save Thresholds'}
              </button>
              <button
                type="button"
                onClick={() => setConfirmReset(true)}
                className="inline-flex items-center gap-1.5 rounded-md border border-red-300 bg-red-50 px-3 py-2 text-xs font-medium text-red-700 hover:bg-red-100 dark:border-red-900 dark:bg-red-950/60 dark:text-red-300 dark:hover:bg-red-950"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                Restore Synthetic DEMO DATA
              </button>
            </div>
          </form>

          <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-4 lg:col-span-6 dark:border-slate-800 dark:bg-slate-900">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">SQLite Database Table Counts &amp; Runtime</h2>
            <div className="grid grid-cols-3 gap-3">
              {Object.entries(tableCounts).map(([tbl, count]) => (
                <div
                  key={tbl}
                  className="rounded border border-slate-200 bg-slate-50 p-3 dark:border-slate-700 dark:bg-slate-800/60"
                >
                  <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400">{tbl}</p>
                  <p className="mt-1 font-mono text-lg font-bold text-slate-900 tabular-nums dark:text-slate-100">{count}</p>
                </div>
              ))}
            </div>
            {capabilities && (
              <div className="border-t border-slate-200 pt-3 text-xs text-slate-600 space-y-1 dark:border-slate-800 dark:text-slate-300">
                <p>
                  <strong>API:</strong> {capabilities.apiServer}
                </p>
                <p>
                  <strong>DB:</strong> {capabilities.database}
                </p>
                <p>
                  <strong>Scoring:</strong> {capabilities.mlEngine}
                </p>
                <p>
                  <strong>Firewall Layer:</strong> {capabilities.firewallLayer}
                </p>
              </div>
            )}
          </div>
        </div>
      )}

      <ConfirmDialog
        open={confirmReset}
        title="Restore Synthetic DEMO DATA?"
        description="This replaces current records with the baseline synthetic [DEMO DATA] dataset and writes an audit record."
        confirmLabel="Confirm Reset"
        busy={resetting}
        onConfirm={() => void resetDemoData()}
        onCancel={() => setConfirmReset(false)}
      />
    </div>
  );
}

const PATTERN_HINTS: Record<'IP_BLOCK' | 'PATTERN_BLOCK' | 'RATE_LIMIT' | 'PATH_PROTECT', string> = {
  IP_BLOCK: 'Valid IPv4/IPv6 address, non-loopback (e.g. 203.0.113.77)',
  PATTERN_BLOCK: 'Bounded regex 3–120 chars; nested ReDoS quantifiers and wildcard catch-alls rejected',
  RATE_LIMIT: 'Integer requests per minute between 5 and 10,000 (e.g. 60)',
  PATH_PROTECT: 'Prefix beginning with /api/ and no spaces (e.g. /api/admin)'
};

export function FirewallManagementPage() {
  const [rules, setRules] = useState<FirewallRuleRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [name, setName] = useState('');
  const [ruleType, setRuleType] = useState<'IP_BLOCK' | 'PATTERN_BLOCK' | 'RATE_LIMIT' | 'PATH_PROTECT'>('IP_BLOCK');
  const [pattern, setPattern] = useState('');
  const [action, setAction] = useState<'BLOCK' | 'CHALLENGE' | 'LOG'>('BLOCK');
  const [creating, setCreating] = useState(false);

  const [editingRule, setEditingRule] = useState<FirewallRuleRecord | null>(null);
  const [editName, setEditName] = useState('');
  const [editType, setEditType] = useState<'IP_BLOCK' | 'PATTERN_BLOCK' | 'RATE_LIMIT' | 'PATH_PROTECT'>('IP_BLOCK');
  const [editPattern, setEditPattern] = useState('');
  const [editAction, setEditAction] = useState<'BLOCK' | 'CHALLENGE' | 'LOG'>('BLOCK');
  const [savingEdit, setSavingEdit] = useState(false);

  const [testIp, setTestIp] = useState('198.51.100.44');
  const [testPath, setTestPath] = useState('/api/transactions');
  const [testPayload, setTestPayload] = useState('');
  const [simulatedRequestCount, setSimulatedRequestCount] = useState('1');
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<{
    dryRun: boolean;
    decision: 'BLOCKED' | 'CHALLENGED' | 'LOGGED' | 'ALLOWED';
    enforcementLayer: string;
    matchedRules: Array<{ id: string; name: string; ruleType: string; action: string; reason: string }>;
  } | null>(null);

  const [deleteTarget, setDeleteTarget] = useState<FirewallRuleRecord | null>(null);
  const [deleting, setDeleting] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{ items: FirewallRuleRecord[] }>('/api/firewall/rules');
      setRules(res.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load firewall rules.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function addRule(e: FormEvent) {
    e.preventDefault();
    setCreating(true);
    setError(null);
    setNotice(null);
    try {
      await apiRequest('/api/firewall/rules', {
        method: 'POST',
        body: JSON.stringify({ name, ruleType, pattern, action })
      });
      setName('');
      setPattern('');
      setNotice('Firewall rule added to active Express application middleware.');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create firewall rule.');
    } finally {
      setCreating(false);
    }
  }

  function startEdit(r: FirewallRuleRecord) {
    setEditingRule(r);
    setEditName(r.name);
    setEditType(r.rule_type);
    setEditPattern(r.pattern);
    setEditAction(r.action);
  }

  async function saveEdit(e: FormEvent) {
    e.preventDefault();
    if (!editingRule) return;
    setSavingEdit(true);
    setError(null);
    setNotice(null);
    try {
      await apiRequest(`/api/firewall/rules/${editingRule.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          name: editName,
          ruleType: editType,
          pattern: editPattern,
          action: editAction
        })
      });
      setNotice(`Updated rule "${editName}".`);
      setEditingRule(null);
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update firewall rule.');
    } finally {
      setSavingEdit(false);
    }
  }

  async function toggleRule(id: string) {
    setError(null);
    try {
      await apiRequest(`/api/firewall/rules/${id}`, { method: 'PATCH', body: JSON.stringify({}) });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to toggle firewall rule.');
    }
  }

  async function runDryTest(e: FormEvent) {
    e.preventDefault();
    setTesting(true);
    setError(null);
    try {
      const res = await apiRequest<{
        dryRun: boolean;
        decision: 'BLOCKED' | 'CHALLENGED' | 'LOGGED' | 'ALLOWED';
        enforcementLayer: string;
        matchedRules: Array<{ id: string; name: string; ruleType: string; action: string; reason: string }>;
      }>('/api/firewall/test', {
        method: 'POST',
        body: JSON.stringify({
          testIp,
          testPath,
          testPayload,
          simulatedRequestCount: Number(simulatedRequestCount) || 1
        })
      });
      setTestResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Dry-run evaluation failed.');
    } finally {
      setTesting(false);
    }
  }

  async function confirmDeleteRule() {
    if (!deleteTarget) return;
    setDeleting(true);
    setError(null);
    try {
      await apiRequest(`/api/firewall/rules/${deleteTarget.id}`, { method: 'DELETE' });
      setDeleteTarget(null);
      setNotice('Firewall rule removed.');
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to delete firewall rule.');
      setDeleteTarget(null);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Application Firewall Management"
        subtitle="Rules persisted here are actively enforced by the Express application-layer middleware inside Node.js on /api/* endpoints. No external Nginx or ModSecurity WAF runs in this container."
      />

      <NoticeBanner
        variant="info"
        message="Live Enforcement vs Dry-Run: Creating or enabling a rule enforces it on live /api/* requests immediately. The Dry-Run Evaluator simulates decisions read-only without changing hit counters, security events, or live rate buckets."
      />

      {notice && <NoticeBanner variant="success" message={notice} onDismiss={() => setNotice(null)} />}
      {error && <ErrorBanner message={error} onRetry={() => void load()} onDismiss={() => setError(null)} />}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <form
          onSubmit={addRule}
          className="rounded-lg border border-slate-200 bg-white p-5 space-y-3 lg:col-span-5 dark:border-slate-800 dark:bg-slate-900"
        >
          <div className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-blue-700 dark:text-blue-400" />
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Create Express Middleware Rule</h2>
          </div>

          <div>
            <label htmlFor="fw-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Rule Name *
            </label>
            <input
              id="fw-name"
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Block Suspicious Relay IP"
              className={`${inputCls} mt-1`}
            />
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div>
              <label htmlFor="fw-type" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Rule Type
              </label>
              <select
                id="fw-type"
                value={ruleType}
                onChange={(e) => setRuleType(e.target.value as typeof ruleType)}
                className={`${selectCls} mt-1 w-full`}
              >
                <option value="IP_BLOCK">IP_BLOCK</option>
                <option value="PATTERN_BLOCK">PATTERN_BLOCK (Bounded Regex)</option>
                <option value="RATE_LIMIT">RATE_LIMIT (req/min)</option>
                <option value="PATH_PROTECT">PATH_PROTECT</option>
              </select>
            </div>
            <div>
              <label htmlFor="fw-action" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Action
              </label>
              <select
                id="fw-action"
                value={action}
                onChange={(e) => setAction(e.target.value as 'BLOCK' | 'CHALLENGE' | 'LOG')}
                className={`${selectCls} mt-1 w-full`}
              >
                <option value="BLOCK">BLOCK (HTTP 403/429)</option>
                <option value="CHALLENGE">CHALLENGE (HTTP 403 + Flag)</option>
                <option value="LOG">LOG (Audit Only)</option>
              </select>
            </div>
          </div>

          <div>
            <label htmlFor="fw-pattern" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Pattern / Threshold *
            </label>
            <input
              id="fw-pattern"
              type="text"
              required
              value={pattern}
              onChange={(e) => setPattern(e.target.value)}
              placeholder={ruleType === 'RATE_LIMIT' ? '120' : ruleType === 'PATH_PROTECT' ? '/api/admin' : '203.0.113.77'}
              className={`${inputCls} mt-1 font-mono text-xs`}
            />
            <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">{PATTERN_HINTS[ruleType]}</p>
          </div>

          <button
            type="submit"
            disabled={creating}
            className="inline-flex items-center gap-1.5 rounded bg-blue-700 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400"
          >
            <Plus className="h-3.5 w-3.5" />
            {creating ? 'Adding...' : 'Add Active Rule'}
          </button>
        </form>

        <form
          onSubmit={runDryTest}
          className="rounded-lg border border-slate-200 bg-white p-5 space-y-3 lg:col-span-7 dark:border-slate-800 dark:bg-slate-900"
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Play className="h-4 w-4 text-blue-700 dark:text-blue-400" />
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Dry-Run Rule Evaluator (Read-Only)</h2>
            </div>
            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">Does not modify live hits</span>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-4">
            <div>
              <label htmlFor="dry-ip" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                Simulated IP
              </label>
              <input
                id="dry-ip"
                type="text"
                value={testIp}
                onChange={(e) => setTestIp(e.target.value)}
                placeholder="198.51.100.44"
                className={`${inputCls} mt-1 font-mono text-xs`}
              />
            </div>
            <div>
              <label htmlFor="dry-path" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                Request Path
              </label>
              <input
                id="dry-path"
                type="text"
                value={testPath}
                onChange={(e) => setTestPath(e.target.value)}
                placeholder="/api/transactions"
                className={`${inputCls} mt-1 font-mono text-xs`}
              />
            </div>
            <div>
              <label htmlFor="dry-payload" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                Payload Sample
              </label>
              <input
                id="dry-payload"
                type="text"
                value={testPayload}
                onChange={(e) => setTestPayload(e.target.value)}
                placeholder="union select"
                className={`${inputCls} mt-1 font-mono text-xs`}
              />
            </div>
            <div>
              <label htmlFor="dry-rate" className="block text-[11px] font-medium text-slate-600 dark:text-slate-400">
                Simulated Req/Min
              </label>
              <input
                id="dry-rate"
                type="number"
                min={1}
                max={50000}
                value={simulatedRequestCount}
                onChange={(e) => setSimulatedRequestCount(e.target.value)}
                className={`${inputCls} mt-1 font-mono text-xs`}
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={testing}
            className="rounded bg-slate-900 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-50 dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-slate-200"
          >
            {testing ? 'Simulating...' : 'Test Against Enabled Rules (Dry Run)'}
          </button>

          {testResult && (
            <div className="rounded border border-slate-200 bg-slate-50 p-3 text-xs space-y-2 dark:border-slate-700 dark:bg-slate-800/70">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono font-semibold text-slate-700 dark:text-slate-200">Dry-Run Decision:</span>
                  <StatusBadge status={testResult.decision} />
                </div>
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400">{testResult.enforcementLayer}</span>
              </div>
              {testResult.matchedRules.length === 0 ? (
                <p className="text-slate-600 dark:text-slate-300">Matched Rules: None (would be allowed).</p>
              ) : (
                <ul className="space-y-1 text-slate-700 dark:text-slate-200">
                  {testResult.matchedRules.map((m) => (
                    <li key={m.id} className="font-mono">
                      • {m.name} [{m.ruleType} · {m.action}] — {m.reason}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </form>
      </div>

      {editingRule && (
        <form
          onSubmit={saveEdit}
          className="rounded-lg border border-blue-300 bg-blue-50/40 p-5 space-y-3 dark:border-blue-800 dark:bg-blue-950/30"
        >
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Edit Rule: {editingRule.name}</h3>
            <button
              type="button"
              onClick={() => setEditingRule(null)}
              className="text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200"
              aria-label="Cancel rule edit"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
            <input
              type="text"
              required
              aria-label="Edit rule name"
              value={editName}
              onChange={(e) => setEditName(e.target.value)}
              className={inputCls}
            />
            <select
              aria-label="Edit rule type"
              value={editType}
              onChange={(e) => setEditType(e.target.value as typeof editType)}
              className={selectCls}
            >
              <option value="IP_BLOCK">IP_BLOCK</option>
              <option value="PATTERN_BLOCK">PATTERN_BLOCK</option>
              <option value="RATE_LIMIT">RATE_LIMIT</option>
              <option value="PATH_PROTECT">PATH_PROTECT</option>
            </select>
            <select
              aria-label="Edit rule action"
              value={editAction}
              onChange={(e) => setEditAction(e.target.value as 'BLOCK' | 'CHALLENGE' | 'LOG')}
              className={selectCls}
            >
              <option value="BLOCK">BLOCK</option>
              <option value="CHALLENGE">CHALLENGE</option>
              <option value="LOG">LOG</option>
            </select>
            <input
              type="text"
              required
              aria-label="Edit rule pattern"
              value={editPattern}
              onChange={(e) => setEditPattern(e.target.value)}
              className={`${inputCls} font-mono text-xs`}
            />
          </div>
          <div className="flex gap-2">
            <button
              type="submit"
              disabled={savingEdit}
              className="rounded bg-blue-700 px-4 py-1.5 text-xs font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400"
            >
              {savingEdit ? 'Saving...' : 'Save Rule Changes'}
            </button>
            <button
              type="button"
              onClick={() => setEditingRule(null)}
              className="rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-white dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {loading ? (
        <LoadingState message="Loading Express middleware rules..." />
      ) : rules.length === 0 ? (
        <EmptyState title="No firewall rules configured" description="Create a rule above to enforce request filtering in Express." />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
              <tr>
                <th className="px-4 py-3">Rule</th>
                <th className="px-4 py-3">Type / Action</th>
                <th className="px-4 py-3">Pattern</th>
                <th className="px-4 py-3 text-right">Live Hits</th>
                <th className="px-4 py-3">State</th>
                <th className="px-4 py-3 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {rules.map((r) => (
                <tr key={r.id} className="hover:bg-slate-50/60 dark:hover:bg-slate-800/40">
                  <td className="px-4 py-3 font-medium text-slate-900 dark:text-slate-100">{r.name}</td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-600 dark:text-slate-300">
                    {r.rule_type} · {r.action}
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300">{r.pattern}</td>
                  <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-900 dark:text-slate-100">
                    {r.hit_count}
                  </td>
                  <td className="px-4 py-3">
                    <StatusBadge status={r.enabled ? 'ACTIVE' : 'DISABLED'} />
                  </td>
                  <td className="px-4 py-3 text-right space-x-2 whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => startEdit(r)}
                      aria-label={`Edit rule ${r.name}`}
                      className="rounded border border-slate-300 p-1 text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
                      title="Edit rule"
                    >
                      <Pencil className="inline h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => void toggleRule(r.id)}
                      className="rounded border border-slate-300 px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                    >
                      {r.enabled ? 'Disable' : 'Enable'}
                    </button>
                    <button
                      type="button"
                      onClick={() => setDeleteTarget(r)}
                      aria-label={`Delete rule ${r.name}`}
                      className="rounded p-1 text-slate-400 hover:text-red-700 dark:hover:text-red-400"
                      title="Delete rule"
                    >
                      <Trash2 className="inline h-4 w-4" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete Firewall Rule?"
        description={`Remove rule "${deleteTarget?.name}" (${deleteTarget?.pattern}) from active Express middleware?`}
        confirmLabel="Delete Rule"
        busy={deleting}
        onConfirm={() => void confirmDeleteRule()}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}

export function SecurityMonitoringPage() {
  const [events, setEvents] = useState<SecurityEventRecord[]>([]);
  const [counts, setCounts] = useState<Array<{ type: string; count: number }>>([]);
  const [severity, setSeverity] = useState('');
  const [eventType, setEventType] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const p = new URLSearchParams({ severity, eventType });
      const res = await apiRequest<{ events: SecurityEventRecord[]; countsByType: Array<{ type: string; count: number }> }>(
        `/api/security-monitoring?${p.toString()}`
      );
      setEvents(res.events);
      setCounts(res.countsByType);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load security monitoring telemetry.');
    } finally {
      setLoading(false);
    }
  }, [severity, eventType]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Monitoring"
        subtitle="Live telemetry derived from persisted Express firewall blocks, failed sign-ins, RBAC denials, and containment actions."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label="Filter security events by type"
              value={eventType}
              onChange={(e) => setEventType(e.target.value)}
              className={selectCls}
            >
              <option value="">All Event Types</option>
              {counts.map((c) => (
                <option key={c.type} value={c.type}>
                  {c.type}
                </option>
              ))}
            </select>
            <select
              aria-label="Filter security events by severity"
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              className={selectCls}
            >
              <option value="">All Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>
            <button
              type="button"
              onClick={() => void load()}
              className="inline-flex items-center gap-1.5 rounded border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
          </div>
        }
      />

      {error && <ErrorBanner message={error} onRetry={() => void load()} onDismiss={() => setError(null)} />}

      {loading ? (
        <LoadingState message="Loading security events..." />
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="rounded-lg border border-slate-200 bg-white p-6 lg:col-span-4 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-4 w-4 text-blue-700 dark:text-blue-400" />
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Events by Signal Type</h2>
            </div>
            <div className="mt-4">
              {counts.length === 0 ? (
                <p className="text-xs text-slate-500 dark:text-slate-400">No telemetry counts recorded yet.</p>
              ) : (
                <HorizontalDistributionBar
                  items={counts.map((c) => ({ label: c.type, count: c.count, colorClass: 'bg-slate-800 dark:bg-blue-500' }))}
                />
              )}
            </div>
          </div>

          <div className="overflow-x-auto rounded-lg border border-slate-200 bg-white lg:col-span-8 dark:border-slate-800 dark:bg-slate-900">
            {events.length === 0 ? (
              <div className="p-6">
                <EmptyState
                  title="No matching security events"
                  description="Adjust severity or event-type filters to view persisted security telemetry."
                />
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-200 bg-slate-50 font-semibold text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
                  <tr>
                    <th className="px-4 py-3">Time</th>
                    <th className="px-4 py-3">Event Type</th>
                    <th className="px-4 py-3">Source IP</th>
                    <th className="px-4 py-3">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {events.map((ev) => (
                    <tr key={ev.id} className="hover:bg-slate-50/60 dark:hover:bg-slate-800/40">
                      <td className="px-4 py-3 font-mono text-slate-500 whitespace-nowrap dark:text-slate-400">
                        {formatDateTime(ev.created_at)}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex items-center gap-1.5">
                          <RiskBadge level={ev.severity} />
                          <span className="font-mono text-slate-800 dark:text-slate-200">{ev.event_type}</span>
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-700 dark:text-slate-300">{ev.source_ip}</td>
                      <td className="px-4 py-3 text-slate-600 dark:text-slate-300">{ev.details}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export function IncidentResponsePage() {
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [containing, setContaining] = useState(false);
  const [title, setTitle] = useState('');
  const [severity, setSeverity] = useState('HIGH');
  const [sourceIp, setSourceIp] = useState('');
  const [summary, setSummary] = useState('');
  const [confirmContain, setConfirmContain] = useState<IncidentRecord | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setErr(null);
    try {
      const res = await apiRequest<{ items: IncidentRecord[] }>('/api/incidents');
      setIncidents(res.items);
    } catch (error) {
      setErr(error instanceof Error ? error.message : 'Unable to load incidents.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function createIncident(e: FormEvent) {
    e.preventDefault();
    setCreating(true);
    setErr(null);
    setMsg(null);
    try {
      await apiRequest('/api/incidents', {
        method: 'POST',
        body: JSON.stringify({ title, severity, sourceIp, summary })
      });
      setTitle('');
      setSourceIp('');
      setSummary('');
      setMsg('Incident opened with containment playbook.');
      await load();
    } catch (error) {
      setErr(error instanceof Error ? error.message : 'Unable to create incident.');
    } finally {
      setCreating(false);
    }
  }

  async function updateIncident(inc: IncidentRecord, nextStatus?: string, nextPlaybook?: Array<{ step: string; done: boolean }>) {
    setErr(null);
    try {
      await apiRequest(`/api/incidents/${inc.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          status: nextStatus || inc.status,
          playbook: nextPlaybook
        })
      });
      await load();
    } catch (error) {
      setErr(error instanceof Error ? error.message : 'Unable to update incident.');
    }
  }

  async function containIp() {
    if (!confirmContain) return;
    setContaining(true);
    setErr(null);
    setMsg(null);
    try {
      const res = await apiRequest<{ blockedIp: string }>(`/api/incidents/${confirmContain.id}/contain-ip`, {
        method: 'POST',
        body: JSON.stringify({ ipAddress: confirmContain.source_ip })
      });
      setMsg(`Containment applied: IP ${res.blockedIp} added to Express Firewall block rules.`);
      setConfirmContain(null);
      await load();
    } catch (error) {
      setErr(error instanceof Error ? error.message : 'Unable to apply IP containment rule.');
      setConfirmContain(null);
    } finally {
      setContaining(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Incident Response"
        subtitle="Coordinate containment playbooks and enforce confirmed protective IP blocks inside Express firewall rules."
      />

      {msg && <NoticeBanner variant="success" message={msg} onDismiss={() => setMsg(null)} />}
      {err && <ErrorBanner message={err} onRetry={() => void load()} onDismiss={() => setErr(null)} />}

      <form
        onSubmit={createIncident}
        className="grid grid-cols-1 gap-3 rounded-lg border border-slate-200 bg-white p-5 sm:grid-cols-6 dark:border-slate-800 dark:bg-slate-900"
      >
        <input
          type="text"
          required
          aria-label="Incident title"
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          placeholder="Incident title..."
          className="rounded border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 sm:col-span-2 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        />
        <select
          aria-label="Incident severity"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className={selectCls}
        >
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <input
          type="text"
          aria-label="Incident source IP"
          value={sourceIp}
          onChange={(e) => setSourceIp(e.target.value)}
          placeholder="Source IP (optional)"
          className="rounded border border-slate-300 bg-white px-2.5 py-2 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        />
        <input
          type="text"
          required
          aria-label="Incident summary"
          value={summary}
          onChange={(e) => setSummary(e.target.value)}
          placeholder="Incident summary..."
          className="rounded border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
        />
        <button
          type="submit"
          disabled={creating}
          className="inline-flex items-center justify-center gap-1 rounded bg-blue-700 px-3 py-2 text-xs font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400"
        >
          <Flame className="h-3.5 w-3.5" />
          {creating ? 'Opening...' : 'Open Incident'}
        </button>
      </form>

      {loading ? (
        <LoadingState message="Loading active incidents..." />
      ) : incidents.length === 0 ? (
        <EmptyState
          title="No security incidents recorded"
          description="Open an incident above or escalate an alert from the Alerts Center."
        />
      ) : (
        <div className="space-y-4">
          {incidents.map((inc) => {
            const playbook = safeJsonParse<Array<{ step: string; done: boolean }>>(inc.playbook_json, []);
            return (
              <div
                key={inc.id}
                className="rounded-lg border border-slate-200 bg-white p-6 space-y-4 dark:border-slate-800 dark:bg-slate-900"
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-mono text-slate-500 dark:text-slate-400">{inc.incident_code}</span>
                      <RiskBadge level={inc.severity} />
                      <StatusBadge status={inc.status} />
                      {inc.source_ip && (
                        <span className="font-mono text-slate-500 dark:text-slate-400">Source IP {inc.source_ip}</span>
                      )}
                    </div>
                    <h3 className="mt-1.5 text-lg font-semibold text-slate-900 dark:text-slate-100">{inc.title}</h3>
                    <p className="mt-1 text-sm text-slate-600 dark:text-slate-300">{inc.summary}</p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      aria-label={`Status for ${inc.incident_code}`}
                      value={inc.status}
                      onChange={(e) => void updateIncident(inc, e.target.value)}
                      className={`${selectCls} font-mono`}
                    >
                      <option value="OPEN">OPEN</option>
                      <option value="CONTAINED">CONTAINED</option>
                      <option value="ERADICATING">ERADICATING</option>
                      <option value="RESOLVED">RESOLVED</option>
                    </select>
                    {inc.source_ip && (
                      <button
                        type="button"
                        onClick={() => setConfirmContain(inc)}
                        className="rounded bg-red-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-800"
                      >
                        Block IP in Firewall
                      </button>
                    )}
                  </div>
                </div>

                <div className="border-t border-slate-200 pt-3 dark:border-slate-800">
                  <p className="text-xs font-semibold text-slate-500 dark:text-slate-400">Containment Playbook</p>
                  <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {playbook.map((p, idx) => (
                      <label
                        key={idx}
                        className="flex items-center gap-2 rounded border border-slate-200 bg-slate-50 px-3 py-2 text-xs cursor-pointer dark:border-slate-700 dark:bg-slate-800/60"
                      >
                        <CheckSquare
                          className={`h-4 w-4 ${p.done ? 'text-emerald-700 dark:text-emerald-400' : 'text-slate-400 dark:text-slate-500'}`}
                        />
                        <input
                          type="checkbox"
                          checked={p.done}
                          onChange={(e) => {
                            const updated = playbook.map((item, i) => (i === idx ? { ...item, done: e.target.checked } : item));
                            void updateIncident(inc, inc.status, updated);
                          }}
                          className="sr-only"
                        />
                        <span
                          className={
                            p.done ? 'line-through text-slate-500 dark:text-slate-400' : 'text-slate-800 dark:text-slate-200'
                          }
                        >
                          {p.step}
                        </span>
                      </label>
                    ))}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      <ConfirmDialog
        open={Boolean(confirmContain)}
        title={`Block IP ${confirmContain?.source_ip} in Firewall?`}
        description="This adds an active IP_BLOCK rule to Express application-layer middleware, updates the incident status to CONTAINED, and writes an audit log."
        confirmLabel="Block Source IP"
        busy={containing}
        onConfirm={() => void containIp()}
        onCancel={() => setConfirmContain(null)}
      />
    </div>
  );
}
