import { ArrowRight, KeyRound, ShieldCheck, UserPlus } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { ErrorBanner, NoticeBanner } from '../components/UiPrimitives.tsx';
import { apiRequest, setAuthToken } from '../lib/api.ts';
import type { AuthUser, PageRoute, UserRole } from '../types.ts';

interface AuthPagesProps {
  page: 'login' | 'register' | 'forgot-password';
  onNavigate: (page: PageRoute) => void;
  onAuthenticated: (user: AuthUser) => void;
}

const DEMO_ROLES: Array<{ role: UserRole; label: string; email: string; scope: string }> = [
  { role: 'USER', label: 'Demo User', email: 'analyst.demo@fraudshield.local', scope: 'Transactions, scanners, evidence, alerts, dossiers' },
  { role: 'INVESTIGATOR', label: 'Demo Investigator', email: 'investigator.demo@fraudshield.local', scope: 'Cross-account triage, case workbench, incident response' },
  { role: 'ADMIN', label: 'Demo Admin', email: 'admin.demo@fraudshield.local', scope: 'User management, firewall rules, audit logs, inbox' },
  { role: 'SUPER_ADMIN', label: 'Demo Super-Admin', email: 'superadmin.demo@fraudshield.local', scope: 'Rule threshold calibration, governance, demo reset' }
];

const inputCls =
  'mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500 dark:focus:border-blue-500';

export function AuthPages({ page, onNavigate, onAuthenticated }: AuthPagesProps) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [name, setName] = useState('');
  const [department, setDepartment] = useState('Personal Banking');

  const [resetToken, setResetToken] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [previewResetInfo, setPreviewResetInfo] = useState<{ token: string; expiresAt: string } | null>(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  async function handleLogin(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ token: string; user: AuthUser }>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password })
      });
      setAuthToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign in failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleDemoLogin(role: UserRole) {
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ token: string; user: AuthUser }>('/api/auth/demo-login', {
        method: 'POST',
        body: JSON.stringify({ role })
      });
      setAuthToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Demo sign in failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRegister(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ token: string; user: AuthUser }>('/api/auth/register', {
        method: 'POST',
        body: JSON.stringify({ name, email, password, department })
      });
      setAuthToken(res.token);
      onAuthenticated(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed.');
    } finally {
      setBusy(false);
    }
  }

  async function handleRequestReset(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ message: string; previewResetToken?: string; expiresAt?: string }>('/api/auth/forgot-password', {
        method: 'POST',
        body: JSON.stringify({ email })
      });
      setNotice(res.message);
      if (res.previewResetToken) {
        setPreviewResetInfo({ token: res.previewResetToken, expiresAt: res.expiresAt || '' });
        setResetToken(res.previewResetToken);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate reset token.');
    } finally {
      setBusy(false);
    }
  }

  async function handleCompleteReset(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiRequest<{ message: string }>('/api/auth/reset-password', {
        method: 'POST',
        body: JSON.stringify({ token: resetToken, newPassword })
      });
      setNotice(res.message);
      setPreviewResetInfo(null);
      setResetToken('');
      setNewPassword('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reset password.');
    } finally {
      setBusy(false);
    }
  }

  if (page === 'register') {
    return (
      <section className="mx-auto max-w-md px-6 py-16">
        <div className="rounded-lg border border-slate-200 bg-white p-8 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center gap-2.5 text-slate-900 dark:text-slate-100">
            <UserPlus className="h-5 w-5 text-blue-700 dark:text-blue-400" />
            <h1 className="text-2xl font-bold">Create Account</h1>
          </div>
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
            Register a real account persisted in SQLite with scrypt password hashing and standard User role access.
          </p>

          {error && <div className="mt-4"><ErrorBanner message={error} onDismiss={() => setError(null)} /></div>}

          <form onSubmit={handleRegister} className="mt-6 space-y-4">
            <div>
              <label htmlFor="reg-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Full Name</label>
              <input id="reg-name" type="text" required autoComplete="name" value={name} onChange={(e) => setName(e.target.value)} className={inputCls} placeholder="Jordan Blake" />
            </div>
            <div>
              <label htmlFor="reg-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Email Address</label>
              <input id="reg-email" type="email" required autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} className={inputCls} placeholder="jordan@company.com" />
            </div>
            <div>
              <label htmlFor="reg-dept" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Department / Account Label</label>
              <input id="reg-dept" type="text" value={department} onChange={(e) => setDepartment(e.target.value)} className={inputCls} />
            </div>
            <div>
              <label htmlFor="reg-pw" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Password (min 8 characters)</label>
              <input id="reg-pw" type="password" required minLength={8} autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} className={inputCls} placeholder="At least 8 characters" />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-md bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400 dark:bg-blue-600 dark:hover:bg-blue-700"
            >
              {busy ? 'Creating Account...' : 'Register & Open Workspace'}
            </button>
          </form>

          <p className="mt-6 text-center text-sm text-slate-600 dark:text-slate-400">
            Already registered?{' '}
            <button type="button" onClick={() => onNavigate('login')} className="font-medium text-blue-700 hover:underline dark:text-blue-400">
              Sign in
            </button>
          </p>
        </div>
      </section>
    );
  }

  if (page === 'forgot-password') {
    return (
      <section className="mx-auto max-w-lg px-6 py-16">
        <div className="rounded-lg border border-slate-200 bg-white p-8 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center gap-2.5">
            <KeyRound className="h-5 w-5 text-blue-700 dark:text-blue-400" />
            <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">Forgot &amp; Reset Password</h1>
          </div>
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
            Generates a real time-limited reset token in SQLite (`password_resets`). Because no external SMTP server runs in this preview runtime, the preview token is shown directly on screen when generated.
          </p>

          {error && <div className="mt-4"><ErrorBanner message={error} onDismiss={() => setError(null)} /></div>}
          {notice && <div className="mt-4"><NoticeBanner message={notice} variant="info" /></div>}

          {previewResetInfo && (
            <div className="mt-4 rounded-md border border-amber-200 bg-amber-50 p-4 text-xs text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/50 dark:text-amber-200">
              <p className="font-semibold">Local Preview Reset Token (No SMTP):</p>
              <p className="mt-1 font-mono text-sm font-bold">{previewResetInfo.token}</p>
            </div>
          )}

          <form onSubmit={handleRequestReset} className="mt-6 space-y-3 border-b border-slate-200 pb-6 dark:border-slate-800">
            <label htmlFor="reset-req-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">1. Request Reset Token for Account Email</label>
            <div className="flex gap-2">
              <input
                id="reset-req-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="flex-1 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                placeholder="account@example.com"
              />
              <button
                type="submit"
                disabled={busy}
                className="rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 whitespace-nowrap dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-white"
              >
                Generate Token
              </button>
            </div>
          </form>

          <form onSubmit={handleCompleteReset} className="mt-6 space-y-4">
            <p className="text-xs font-medium text-slate-700 dark:text-slate-300">2. Apply Reset Token &amp; Set New Password</p>
            <div>
              <label htmlFor="reset-token-in" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Reset Token</label>
              <input
                id="reset-token-in"
                type="text"
                required
                value={resetToken}
                onChange={(e) => setResetToken(e.target.value)}
                className={`${inputCls} font-mono`}
                placeholder="RST-XXXXXXXX"
              />
            </div>
            <div>
              <label htmlFor="reset-new-pw" className="block text-xs font-medium text-slate-700 dark:text-slate-300">New Password (min 8 chars)</label>
              <input
                id="reset-new-pw"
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
              disabled={busy}
              className="w-full rounded-md bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-700"
            >
              Update Password
            </button>
          </form>

          <p className="mt-6 text-center text-sm text-slate-600 dark:text-slate-400">
            <button type="button" onClick={() => onNavigate('login')} className="font-medium text-blue-700 hover:underline dark:text-blue-400">
              Back to Sign In
            </button>
          </p>
        </div>
      </section>
    );
  }

  return (
    <section className="mx-auto max-w-5xl px-6 py-16">
      <div className="grid grid-cols-1 gap-8 lg:grid-cols-12">
        <div className="rounded-lg border border-slate-200 bg-white p-8 lg:col-span-5 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-5 w-5 text-blue-700 dark:text-blue-400" />
            <h1 className="text-2xl font-bold text-slate-900 dark:text-slate-100">Sign In</h1>
          </div>
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
            Authenticate with your account credentials. Session tokens are held strictly in memory.
          </p>

          {error && <div className="mt-4"><ErrorBanner message={error} onDismiss={() => setError(null)} /></div>}

          <form onSubmit={handleLogin} className="mt-6 space-y-4">
            <div>
              <label htmlFor="login-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Email</label>
              <input id="login-email" type="email" required autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} className={inputCls} placeholder="you@organization.org" />
            </div>
            <div>
              <label htmlFor="login-pw" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Password</label>
              <input id="login-pw" type="password" required autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} className={inputCls} placeholder="Enter password" />
            </div>
            <div className="flex items-center justify-between text-xs">
              <button type="button" onClick={() => onNavigate('forgot-password')} className="text-blue-700 hover:underline dark:text-blue-400">
                Forgot password?
              </button>
              <button type="button" onClick={() => onNavigate('register')} className="text-slate-600 hover:text-slate-900 hover:underline dark:text-slate-400 dark:hover:text-white">
                Create account
              </button>
            </div>
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-md bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400 dark:bg-blue-600 dark:hover:bg-blue-700"
            >
              {busy ? 'Signing In...' : 'Sign In'}
            </button>
          </form>
        </div>

        <div className="rounded-lg border border-slate-200 bg-white p-8 lg:col-span-7 dark:border-slate-800 dark:bg-slate-900">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">DEMO DATA · Role-Based Access Preview</p>
          <h2 className="mt-2 text-xl font-bold text-slate-900 dark:text-slate-100">Quick-Access Synthetic Role Accounts</h2>
          <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
            Select any synthetic role account below to test User, Investigator, Admin, and Super-Admin permissions, dashboards, and audit logs. Disable demo accounts in production.
          </p>

          <div className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-2">
            {DEMO_ROLES.map((d) => (
              <div key={d.role} className="flex flex-col justify-between rounded-lg border border-slate-200 bg-slate-50 p-4 dark:border-slate-800 dark:bg-slate-950/60">
                <div>
                  <p className="font-mono text-xs font-semibold text-blue-700 dark:text-blue-400">{d.role}</p>
                  <p className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">{d.label}</p>
                  <p className="mt-0.5 font-mono text-xs text-slate-500 truncate dark:text-slate-400">{d.email}</p>
                  <p className="mt-2 text-xs leading-relaxed text-slate-600 dark:text-slate-400">{d.scope}</p>
                </div>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => handleDemoLogin(d.role)}
                  className="mt-4 inline-flex items-center justify-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
                >
                  Enter as {d.role}
                  <ArrowRight className="h-3.5 w-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
