import { ArrowRight, RefreshCw } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { HorizontalDistributionBar, RiskTrendChart } from '../components/Charts.tsx';
import { EmptyState, ErrorBanner, MetricCard, RiskBadge, StatusBadge } from '../components/UiPrimitives.tsx';
import { apiRequest, formatDateTime, formatMoney } from '../lib/api.ts';
import type { AlertRecord, AuthUser, PageRoute, TransactionRecord } from '../types.ts';

interface DashboardResponse {
  kpis: {
    totalTransactions: number;
    totalVolume: number;
    highRiskCount: number;
    blockedCount: number;
    avgRiskScore: number;
    openAlerts: number;
    activeComplaints: number;
    totalScans: number;
    evidenceCount: number;
  };
  riskDistribution: Array<{ level: string; count: number }>;
  trendRows: Array<{ day: string; count: number; avgScore: number; volume: number }>;
  recentTransactions: TransactionRecord[];
  recentAlerts: AlertRecord[];
}

export function UserDashboardPage({
  user,
  onNavigate
}: {
  user: AuthUser;
  onNavigate: (page: PageRoute) => void;
}) {
  const [data, setData] = useState<DashboardResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<DashboardResponse>('/api/dashboard');
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load dashboard.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  if (loading) {
    return (
      <div className="space-y-6" role="status" aria-label="Loading dashboard metrics">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {[1, 2, 3, 4].map((i) => (
            <div key={i} className="h-24 animate-pulse rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900" />
          ))}
        </div>
        <div className="h-64 animate-pulse rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900" />
      </div>
    );
  }

  if (error || !data) {
    return <ErrorBanner message={error || 'Unable to load workspace metrics.'} onRetry={() => void loadDashboard()} />;
  }

  const distMap = new Map(data.riskDistribution.map((r) => [r.level, r.count]));
  const distBars = [
    { label: 'Critical Risk', count: distMap.get('CRITICAL') || 0, colorClass: 'bg-red-700 dark:bg-red-500' },
    { label: 'High Risk', count: distMap.get('HIGH') || 0, colorClass: 'bg-red-500 dark:bg-red-400' },
    { label: 'Medium Risk', count: distMap.get('MEDIUM') || 0, colorClass: 'bg-amber-500 dark:bg-amber-400' },
    { label: 'Low Risk', count: distMap.get('LOW') || 0, colorClass: 'bg-emerald-600 dark:bg-emerald-500' }
  ];

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            {user.role === 'USER' ? 'Account Fraud & Protection Dashboard' : `Operations Overview (${user.role})`}
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            All counts, scores, and trends below are computed live from persisted SQLite records. Risk scores are decision-support assessments, not proof of crime.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={() => void loadDashboard()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
          <button
            type="button"
            onClick={() => onNavigate('scanner')}
            className="rounded-md bg-blue-700 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-800 whitespace-nowrap dark:bg-blue-600 dark:hover:bg-blue-700"
          >
            Run Fraud Scanner
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <MetricCard label="Active Transactions" value={data.kpis.totalTransactions} meta={`Volume: ${formatMoney(data.kpis.totalVolume)}`} />
        <MetricCard label="High / Critical Flagged" value={data.kpis.highRiskCount} meta={`Blocked: ${data.kpis.blockedCount}`} tone="danger" />
        <MetricCard label="Mean Assessment Score" value={`${data.kpis.avgRiskScore} / 100`} meta={`Scans Logged: ${data.kpis.totalScans}`} />
        <MetricCard
          label="Open Alerts & Reports"
          value={data.kpis.openAlerts}
          meta={`Complaints: ${data.kpis.activeComplaints} · Evidence: ${data.kpis.evidenceCount}`}
          tone="amber"
        />
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="rounded-lg border border-slate-200 bg-white p-6 lg:col-span-8 dark:border-slate-800 dark:bg-slate-900">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Average Risk Assessment Trend</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">Daily average rule-engine score across active persisted transactions</p>
          </div>
          <div className="mt-4">
            <RiskTrendChart data={data.trendRows} />
          </div>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-6 lg:col-span-4 dark:border-slate-800 dark:bg-slate-900">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Risk Tier Breakdown</h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">Distribution across non-archived transactions</p>
          <div className="mt-5">
            <HorizontalDistributionBar items={distBars} />
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <div className="rounded-lg border border-slate-200 bg-white lg:col-span-7 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Recent Transactions</h2>
            <button
              type="button"
              onClick={() => onNavigate('transactions')}
              className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:underline dark:text-blue-400"
            >
              Manage All <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
          {data.recentTransactions.length === 0 ? (
            <div className="p-6">
              <EmptyState title="No active transactions recorded yet" description="Create or evaluate a transaction in the Transactions ledger." />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
                  <tr>
                    <th className="px-4 py-2.5">Reference</th>
                    <th className="px-4 py-2.5">Merchant</th>
                    <th className="px-4 py-2.5 text-right">Amount</th>
                    <th className="px-4 py-2.5 text-right">Assessment</th>
                    <th className="px-4 py-2.5">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {data.recentTransactions.map((tx) => (
                    <tr key={tx.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                      <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300">{tx.reference_code}</td>
                      <td className="px-4 py-3 font-medium text-slate-900 max-w-[200px] truncate dark:text-slate-100">{tx.merchant}</td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-900 dark:text-slate-100">
                        {formatMoney(tx.amount, tx.currency)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <RiskBadge level={tx.risk_level} score={tx.risk_score} />
                      </td>
                      <td className="px-4 py-3">
                        <StatusBadge status={tx.status} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="rounded-lg border border-slate-200 bg-white lg:col-span-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between border-b border-slate-200 px-6 py-4 dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Recent Risk Alerts</h2>
            <button
              type="button"
              onClick={() => onNavigate('alerts')}
              className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:underline dark:text-blue-400"
            >
              Open Alerts <ArrowRight className="h-3.5 w-3.5" />
            </button>
          </div>
          {data.recentAlerts.length === 0 ? (
            <div className="p-6">
              <EmptyState title="No active alerts" description="High and Critical risk triggers will surface here automatically." />
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800">
              {data.recentAlerts.map((alt) => (
                <div key={alt.id} className="px-6 py-4">
                  <div className="flex items-center justify-between gap-2">
                    <RiskBadge level={alt.severity} />
                    <StatusBadge status={alt.status} />
                  </div>
                  <p className="mt-1.5 text-sm font-medium text-slate-900 dark:text-slate-100">{alt.title}</p>
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    {alt.category} · {formatDateTime(alt.created_at)}
                  </p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
