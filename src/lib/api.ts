// In-memory auth token store (never written to localStorage or sessionStorage)
let inMemoryToken: string | null = null;

export function setAuthToken(token: string | null): void {
  inMemoryToken = token;
}

export function getAuthToken(): string | null {
  return inMemoryToken;
}

export async function apiRequest<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }
  if (inMemoryToken) {
    headers.set('Authorization', `Bearer ${inMemoryToken}`);
  }

  const res = await fetch(path, {
    ...options,
    headers
  });

  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('text/csv')) {
    if (!res.ok) {
      throw new Error('Failed to export CSV.');
    }
    return (await res.text()) as unknown as T;
  }

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Request failed (${res.status})`);
  }
  return data as T;
}

export function formatMoney(amount: number, currency = 'USD'): string {
  try {
    return new Intl.NumberFormat('en-US', {
      style: 'currency',
      currency,
      maximumFractionDigits: 2
    }).format(amount);
  } catch {
    return `${amount.toFixed(2)} ${currency}`;
  }
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  });
}

import type { PageRoute, UserRole } from '../types.ts';

export function getDefaultConsoleRoute(role: UserRole): PageRoute {
  switch (role) {
    case 'SUPER_ADMIN':
      return 'super-admin';
    case 'ADMIN':
      return 'admin';
    case 'INVESTIGATOR':
      return 'investigator';
    default:
      return 'dashboard';
  }
}

export function riskTextColor(level: string): string {
  switch (level) {
    case 'CRITICAL':
      return 'text-red-700 dark:text-red-400 font-semibold';
    case 'HIGH':
      return 'text-red-600 dark:text-red-400 font-semibold';
    case 'MEDIUM':
      return 'text-amber-700 dark:text-amber-400 font-medium';
    default:
      return 'text-emerald-700 dark:text-emerald-400 font-medium';
  }
}
