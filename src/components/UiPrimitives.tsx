import { AlertTriangle, CheckCircle2, Info, Loader2 } from 'lucide-react';
import type { ReactNode } from 'react';

export function safeJsonParse<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || !raw.trim()) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function RiskBadge({ level, score }: { level: string; score?: number }) {
  const norm = String(level || 'LOW').toUpperCase();
  const palette =
    norm === 'CRITICAL'
      ? 'border-red-300 bg-red-50 text-red-800 dark:border-red-800/70 dark:bg-red-950/60 dark:text-red-300'
      : norm === 'HIGH'
        ? 'border-red-200 bg-red-50/80 text-red-700 dark:border-red-900/70 dark:bg-red-950/40 dark:text-red-300'
        : norm === 'MEDIUM'
          ? 'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-800/70 dark:bg-amber-950/50 dark:text-amber-300'
          : 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-800/70 dark:bg-emerald-950/50 dark:text-emerald-300';

  return (
    <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold tabular-nums ${palette}`}>
      {score !== undefined ? `${score}/100 · ${norm}` : norm}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const norm = String(status || '').toUpperCase();
  const palette =
    ['CLEARED', 'ACTIVE', 'TRUSTED', 'RESOLVED', 'REPLIED', 'ALLOWED', 'LOW_RISK'].includes(norm)
      ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-800/70 dark:bg-emerald-950/50 dark:text-emerald-300'
      : ['UNDER_REVIEW', 'UNDER_INVESTIGATION', 'ACKNOWLEDGED', 'REVIEWED', 'CONTAINED', 'ERADICATING', 'READY_FOR_FILING', 'LOGGED', 'CHALLENGED'].includes(norm)
        ? 'border-blue-200 bg-blue-50 text-blue-800 dark:border-blue-800/70 dark:bg-blue-950/50 dark:text-blue-300'
        : ['UNVERIFIED', 'DRAFT', 'NEW', 'OPEN', 'FLAGGED', 'MEDIUM_RISK', 'SUSPICIOUS'].includes(norm)
          ? 'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-800/70 dark:bg-amber-950/50 dark:text-amber-300'
          : 'border-red-200 bg-red-50 text-red-800 dark:border-red-800/70 dark:bg-red-950/50 dark:text-red-300';

  return (
    <span className={`inline-flex items-center rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold ${palette}`}>
      {norm.replace(/_/g, ' ')}
    </span>
  );
}

export function PageHeader({
  title,
  subtitle,
  actions
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}

export function MetricCard({
  label,
  value,
  meta,
  tone = 'default'
}: {
  label: string;
  value: string | number;
  meta?: string;
  tone?: 'default' | 'danger' | 'amber' | 'emerald' | 'blue';
}) {
  const valTone =
    tone === 'danger'
      ? 'text-red-700 dark:text-red-400'
      : tone === 'amber'
        ? 'text-amber-700 dark:text-amber-400'
        : tone === 'emerald'
          ? 'text-emerald-700 dark:text-emerald-400'
          : tone === 'blue'
            ? 'text-blue-700 dark:text-blue-400'
            : 'text-slate-900 dark:text-slate-100';

  return (
    <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
      <p className="text-xs font-medium text-slate-500 dark:text-slate-400">{label}</p>
      <p className={`mt-1 text-2xl font-bold tabular-nums ${valTone}`}>{value}</p>
      {meta && <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">{meta}</p>}
    </div>
  );
}

export function LoadingState({ message = 'Loading workspace records...' }: { message?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex items-center justify-center gap-2.5 rounded-lg border border-slate-200 bg-white px-6 py-12 text-sm text-slate-600 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300"
    >
      <Loader2 className="h-4 w-4 animate-spin text-blue-700 dark:text-blue-400" />
      <span>{message}</span>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-dashed border-slate-300 bg-white px-6 py-10 text-center dark:border-slate-700 dark:bg-slate-900">
      <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">{title}</p>
      <p className="mt-1 text-sm text-slate-500 dark:text-slate-400">{description}</p>
      {action && <div className="mt-4 flex justify-center">{action}</div>}
    </div>
  );
}

export function ErrorBanner({
  message,
  onRetry,
  onDismiss
}: {
  message: string;
  onRetry?: () => void;
  onDismiss?: () => void;
}) {
  if (!message) return null;
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-800 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-200"
    >
      <div className="flex items-start gap-2.5">
        <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-700 dark:text-red-400" />
        <span>{message}</span>
      </div>
      <div className="flex items-center gap-2">
        {onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="rounded border border-red-300 bg-white px-2.5 py-1 text-xs font-medium text-red-800 hover:bg-red-50 dark:border-red-800 dark:bg-slate-900 dark:text-red-200 dark:hover:bg-slate-800"
          >
            Retry
          </button>
        )}
        {onDismiss && (
          <button
            type="button"
            onClick={onDismiss}
            className="text-xs font-medium underline hover:no-underline"
          >
            Dismiss
          </button>
        )}
      </div>
    </div>
  );
}

export function NoticeBanner({
  message,
  variant = 'info',
  onDismiss
}: {
  message: string;
  variant?: 'info' | 'warning' | 'success';
  onDismiss?: () => void;
}) {
  if (!message) return null;
  const styles =
    variant === 'success'
      ? 'border-emerald-200 bg-emerald-50 text-emerald-900 dark:border-emerald-900/70 dark:bg-emerald-950/50 dark:text-emerald-200'
      : variant === 'warning'
        ? 'border-amber-200 bg-amber-50 text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/50 dark:text-amber-200'
        : 'border-blue-200 bg-blue-50 text-blue-900 dark:border-blue-900/70 dark:bg-blue-950/50 dark:text-blue-200';

  return (
    <div role="status" className={`flex flex-wrap items-center justify-between gap-3 rounded-md border px-4 py-2.5 text-sm ${styles}`}>
      <div className="flex items-start gap-2">
        {variant === 'success' ? (
          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
        ) : variant === 'warning' ? (
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
        ) : (
          <Info className="mt-0.5 h-4 w-4 shrink-0" />
        )}
        <span>{message}</span>
      </div>
      {onDismiss && (
        <button type="button" onClick={onDismiss} className="text-xs font-medium underline hover:no-underline">
          Dismiss
        </button>
      )}
    </div>
  );
}
