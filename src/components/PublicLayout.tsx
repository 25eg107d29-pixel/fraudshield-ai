import { Menu, X } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { getDefaultConsoleRoute } from '../lib/api.ts';
import { ThemeToggleButton } from '../lib/theme.tsx';
import type { AuthUser, PageRoute } from '../types.ts';

interface PublicLayoutProps {
  currentPage: PageRoute;
  user: AuthUser | null;
  onNavigate: (page: PageRoute) => void;
  children: ReactNode;
}

export function PublicLayout({ currentPage, user, onNavigate, children }: PublicLayoutProps) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const navLinks: Array<{ id: PageRoute; label: string }> = [
    { id: 'features', label: 'Features' },
    { id: 'how-it-works', label: 'How It Works' },
    { id: 'ai-technology', label: 'AI Technology' },
    { id: 'security-architecture', label: 'Security' },
    { id: 'contact', label: 'Contact' }
  ];

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      {/* 3-Zone Top Bar */}
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur-sm dark:border-slate-800 dark:bg-slate-950/90">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-8 px-6 py-4">
          <button
            type="button"
            onClick={() => onNavigate('home')}
            className="text-left text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 hover:text-blue-700 transition-colors dark:text-slate-100 dark:hover:text-blue-400"
          >
            FraudShield AI
          </button>

          <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-600 dark:text-slate-300" aria-label="Primary">
            {navLinks.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => onNavigate(item.id)}
                className={`whitespace-nowrap shrink-0 transition-colors hover:text-slate-900 hover:underline underline-offset-4 dark:hover:text-white ${
                  currentPage === item.id ? 'text-blue-700 font-semibold underline dark:text-blue-400' : ''
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>

          <div className="flex items-center gap-2.5 shrink-0">
            <ThemeToggleButton compact />
            <button
              type="button"
              onClick={() => onNavigate(user ? getDefaultConsoleRoute(user.role) : 'login')}
              className="rounded-md bg-blue-700 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 dark:bg-blue-600 dark:hover:bg-blue-700"
            >
              {user ? 'Open Console' : 'Sign In'}
            </button>
            <button
              type="button"
              onClick={() => setMobileOpen((v) => !v)}
              className="md:hidden rounded-md border border-slate-200 p-2 text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              aria-label="Toggle navigation menu"
            >
              {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
            </button>
          </div>
        </div>

        {mobileOpen && (
          <div className="border-t border-slate-200 bg-white px-6 py-4 md:hidden dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-col gap-3">
              {navLinks.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    onNavigate(item.id);
                    setMobileOpen(false);
                  }}
                  className="text-left text-sm font-medium text-slate-700 hover:text-blue-700 dark:text-slate-200 dark:hover:text-blue-400"
                >
                  {item.label}
                </button>
              ))}
              <button
                type="button"
                onClick={() => {
                  onNavigate('about');
                  setMobileOpen(false);
                }}
                className="text-left text-sm font-medium text-slate-700 hover:text-blue-700 dark:text-slate-200 dark:hover:text-blue-400"
              >
                About
              </button>
            </div>
          </div>
        )}
      </header>

      <main className="flex-1">{children}</main>

      {/* Quiet Institutional Footer */}
      <footer className="border-t border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900/80">
        <div className="mx-auto max-w-7xl px-6 py-12">
          <div className="grid grid-cols-1 gap-8 md:grid-cols-4">
            <div>
              <p className="font-display text-base font-bold text-slate-900 dark:text-slate-100">FraudShield AI</p>
              <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
                Financial fraud detection, threat scanning, static evidence custody, and cybercrime dossier preparation.
              </p>
              <div className="mt-4">
                <ThemeToggleButton />
              </div>
            </div>

            <div>
              <p className="text-xs font-semibold tracking-wide text-slate-900 dark:text-slate-100">Platform</p>
              <ul className="mt-3 space-y-2 text-sm text-slate-600 dark:text-slate-400">
                <li><button type="button" onClick={() => onNavigate('home')} className="hover:text-blue-700 dark:hover:text-blue-400">Home</button></li>
                <li><button type="button" onClick={() => onNavigate('features')} className="hover:text-blue-700 dark:hover:text-blue-400">Features</button></li>
                <li><button type="button" onClick={() => onNavigate('how-it-works')} className="hover:text-blue-700 dark:hover:text-blue-400">How It Works</button></li>
                <li><button type="button" onClick={() => onNavigate('ai-technology')} className="hover:text-blue-700 dark:hover:text-blue-400">AI Technology</button></li>
              </ul>
            </div>

            <div>
              <p className="text-xs font-semibold tracking-wide text-slate-900 dark:text-slate-100">Trust &amp; Governance</p>
              <ul className="mt-3 space-y-2 text-sm text-slate-600 dark:text-slate-400">
                <li><button type="button" onClick={() => onNavigate('security-architecture')} className="hover:text-blue-700 dark:hover:text-blue-400">Security Architecture</button></li>
                <li><button type="button" onClick={() => onNavigate('about')} className="hover:text-blue-700 dark:hover:text-blue-400">About</button></li>
                <li><button type="button" onClick={() => onNavigate('privacy')} className="hover:text-blue-700 dark:hover:text-blue-400">Privacy Policy</button></li>
                <li><button type="button" onClick={() => onNavigate('terms')} className="hover:text-blue-700 dark:hover:text-blue-400">Terms of Service</button></li>
              </ul>
            </div>

            <div>
              <p className="text-xs font-semibold tracking-wide text-slate-900 dark:text-slate-100">Access &amp; Support</p>
              <ul className="mt-3 space-y-2 text-sm text-slate-600 dark:text-slate-400">
                <li><button type="button" onClick={() => onNavigate('login')} className="hover:text-blue-700 dark:hover:text-blue-400">Sign In</button></li>
                <li><button type="button" onClick={() => onNavigate('register')} className="hover:text-blue-700 dark:hover:text-blue-400">Create Account</button></li>
                <li><button type="button" onClick={() => onNavigate('forgot-password')} className="hover:text-blue-700 dark:hover:text-blue-400">Reset Password</button></li>
                <li><button type="button" onClick={() => onNavigate('contact')} className="hover:text-blue-700 dark:hover:text-blue-400">Contact Team</button></li>
              </ul>
            </div>
          </div>

          <div className="mt-10 flex flex-col gap-2 border-t border-slate-200 pt-6 text-xs text-slate-500 dark:border-slate-800 dark:text-slate-400 sm:flex-row sm:items-center sm:justify-between">
            <span>FraudShield AI · Risk scores are analytical assessments, not proof of crime.</span>
            <span>Seeded records marked [DEMO DATA] are synthetic for verification.</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
