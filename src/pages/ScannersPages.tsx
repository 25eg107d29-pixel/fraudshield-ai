import { Cpu, Globe, Mail, MessageSquare, Search, Sparkles, Trash2 } from 'lucide-react';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  NoticeBanner,
  PageHeader,
  RiskBadge,
  safeJsonParse
} from '../components/UiPrimitives.tsx';
import { apiRequest, formatDateTime, riskTextColor } from '../lib/api.ts';
import type { RiskAssessment, RiskFactor, ScanRecord } from '../types.ts';

function AssessmentCard({ assessment }: { assessment: RiskAssessment }) {
  return (
    <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-4 dark:border-slate-800 dark:bg-slate-900">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4 dark:border-slate-800">
        <div>
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Risk Assessment Result (Assessment Only — Not Proof of Crime)
          </p>
          <h3 className="mt-1 text-lg font-bold text-slate-900 dark:text-slate-100">{assessment.category}</h3>
        </div>
        <div className="text-right space-y-1">
          <p className={`font-mono text-2xl font-bold tabular-nums ${riskTextColor(assessment.riskLevel)}`}>
            {assessment.riskScore}/100
          </p>
          <div>
            <RiskBadge level={assessment.riskLevel} />
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 text-sm sm:grid-cols-2">
        <div>
          <p className="text-xs font-semibold text-slate-500 dark:text-slate-400">Analysis Engine</p>
          <p className="mt-1 font-mono text-xs text-slate-800 dark:text-slate-200">{assessment.analysisEngine}</p>
        </div>
        <div>
          <p className="text-xs font-semibold text-slate-500 dark:text-slate-400">Recommended Action</p>
          <p className="mt-1 font-medium text-slate-900 dark:text-slate-100">{assessment.recommendedAction}</p>
        </div>
      </div>

      <div>
        <p className="text-xs font-semibold text-slate-500 dark:text-slate-400">Explanation</p>
        <p className="mt-1 text-sm leading-relaxed text-slate-700 dark:text-slate-300">{assessment.explanation}</p>
      </div>

      <div>
        <p className="text-xs font-semibold text-slate-500 dark:text-slate-400">
          Contributing Factors ({assessment.factors.length})
        </p>
        {assessment.factors.length === 0 ? (
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">No elevated risk factors detected.</p>
        ) : (
          <div className="mt-2 space-y-2">
            {assessment.factors.map((f, i) => (
              <div
                key={i}
                className="rounded border border-slate-200 bg-slate-50 px-3 py-2 text-xs dark:border-slate-700 dark:bg-slate-800/70"
              >
                <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {f.rule} (+{f.weight})
                </span>
                <p className="mt-0.5 text-slate-600 dark:text-slate-300">{f.detail}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

const inputCls =
  'mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500';
const labelCls = 'block text-xs font-medium text-slate-700 dark:text-slate-300';

export function FraudScannerPage() {
  const [merchant, setMerchant] = useState('');
  const [counterparty, setCounterparty] = useState('');
  const [amount, setAmount] = useState('9650');
  const [currency, setCurrency] = useState('USD');
  const [txType, setTxType] = useState('WIRE_INTERNATIONAL');
  const [channel, setChannel] = useState('Treasury Portal');
  const [ipAddress, setIpAddress] = useState('198.51.100.44');
  const [country, setCountry] = useState('Romania');
  const [useAi, setUseAi] = useState(false);

  const [busy, setBusy] = useState(false);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [fallbackNotice, setFallbackNotice] = useState<string | null>(null);
  const [result, setResult] = useState<RiskAssessment | null>(null);
  const [history, setHistory] = useState<ScanRecord[]>([]);
  const [search, setSearch] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<ScanRecord | null>(null);

  const loadHistory = useCallback(async () => {
    setLoadingHistory(true);
    setHistoryError(null);
    try {
      const res = await apiRequest<{ items: ScanRecord[] }>(
        `/api/scanners/history?scanType=TRANSACTION&search=${encodeURIComponent(search)}`
      );
      setHistory(res.items);
    } catch (err) {
      setHistoryError(err instanceof Error ? err.message : 'Unable to load scan history.');
    } finally {
      setLoadingHistory(false);
    }
  }, [search]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  async function handleScan(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setFallbackNotice(null);
    try {
      const res = await apiRequest<{
        assessment: RiskAssessment;
        fallbackUsed?: boolean;
        providerError?: string | null;
      }>('/api/scanners/fraud', {
        method: 'POST',
        body: JSON.stringify({
          merchant,
          counterparty,
          amount: Number(amount),
          currency,
          txType,
          channel,
          ipAddress,
          locationCountry: country,
          useAi
        })
      });
      setResult(res.assessment);
      if (res.fallbackUsed) {
        setFallbackNotice(
          `Gemini AI unavailable (${res.providerError || 'provider error'}). Saved deterministic rule-engine assessment instead.`
        );
      }
      await loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed.');
    } finally {
      setBusy(false);
    }
  }

  async function confirmDeleteHistory() {
    if (!deleteTarget) return;
    setDeleting(true);
    setHistoryError(null);
    try {
      await apiRequest(`/api/scanners/history/${deleteTarget.id}`, { method: 'DELETE' });
      setDeleteTarget(null);
      await loadHistory();
    } catch (err) {
      setHistoryError(err instanceof Error ? err.message : 'Failed to delete scan history entry.');
      setDeleteTarget(null);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div className="space-y-8">
      <PageHeader
        title="AI Fraud Scanner"
        subtitle="Evaluate proposed transactions using deterministic thresholds or optional server-side Gemini reasoning with automatic deterministic fallback. Every scan is saved to history."
      />

      {fallbackNotice && <NoticeBanner variant="warning" message={fallbackNotice} onDismiss={() => setFallbackNotice(null)} />}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <form
          onSubmit={handleScan}
          className="rounded-lg border border-slate-200 bg-white p-6 space-y-4 lg:col-span-5 dark:border-slate-800 dark:bg-slate-900"
        >
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Transaction Payload</h2>
          {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

          <div>
            <label htmlFor="scan-merchant" className={labelCls}>
              Merchant / Recipient *
            </label>
            <input
              id="scan-merchant"
              type="text"
              required
              value={merchant}
              onChange={(e) => setMerchant(e.target.value)}
              className={inputCls}
              placeholder="Offshore Crypto-OTC Escrow"
            />
          </div>

          <div>
            <label htmlFor="scan-counterparty" className={labelCls}>
              Counterparty Handle / IBAN
            </label>
            <input
              id="scan-counterparty"
              type="text"
              value={counterparty}
              onChange={(e) => setCounterparty(e.target.value)}
              className={inputCls}
              placeholder="desk@anonymous-relay.xyz"
            />
          </div>

          <div className="grid grid-cols-3 gap-3">
            <div className="col-span-2">
              <label htmlFor="scan-amount" className={labelCls}>
                Amount *
              </label>
              <input
                id="scan-amount"
                type="number"
                min="1"
                step="0.01"
                required
                value={amount}
                onChange={(e) => setAmount(e.target.value)}
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label htmlFor="scan-currency" className={labelCls}>
                Currency
              </label>
              <input
                id="scan-currency"
                type="text"
                maxLength={6}
                value={currency}
                onChange={(e) => setCurrency(e.target.value.toUpperCase())}
                className={`${inputCls} font-mono`}
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="scan-tx-type" className={labelCls}>
                Rail / Type
              </label>
              <select
                id="scan-tx-type"
                value={txType}
                onChange={(e) => setTxType(e.target.value)}
                className={inputCls}
              >
                <option value="WIRE_INTERNATIONAL">WIRE_INTERNATIONAL</option>
                <option value="CRYPTO_BRIDGE">CRYPTO_BRIDGE</option>
                <option value="GIFT_CARD_BULK">GIFT_CARD_BULK</option>
                <option value="P2P_INSTANT">P2P_INSTANT</option>
                <option value="CARD_CNP">CARD_CNP</option>
                <option value="ACH_CREDIT">ACH_CREDIT</option>
              </select>
            </div>
            <div>
              <label htmlFor="scan-channel" className={labelCls}>
                Channel
              </label>
              <input
                id="scan-channel"
                type="text"
                value={channel}
                onChange={(e) => setChannel(e.target.value)}
                className={inputCls}
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="scan-ip" className={labelCls}>
                Source IP
              </label>
              <input
                id="scan-ip"
                type="text"
                value={ipAddress}
                onChange={(e) => setIpAddress(e.target.value)}
                className={`${inputCls} font-mono`}
              />
            </div>
            <div>
              <label htmlFor="scan-country" className={labelCls}>
                Country
              </label>
              <input
                id="scan-country"
                type="text"
                value={country}
                onChange={(e) => setCountry(e.target.value)}
                className={inputCls}
              />
            </div>
          </div>

          <label
            htmlFor="scan-use-ai"
            className="flex items-start gap-2 rounded-md border border-slate-200 bg-slate-50 p-3 text-xs text-slate-700 cursor-pointer dark:border-slate-700 dark:bg-slate-800/60 dark:text-slate-300"
          >
            <input
              id="scan-use-ai"
              type="checkbox"
              checked={useAi}
              onChange={(e) => setUseAi(e.target.checked)}
              className="mt-0.5"
            />
            <span>
              <strong>Augment with Gemini AI (Server-Side)</strong> — Sends payload to Gemini for contextual reasoning alongside the deterministic baseline (falls back to rules if unavailable).
            </span>
          </label>

          <button
            type="submit"
            disabled={busy}
            className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400"
          >
            {useAi ? <Sparkles className="h-4 w-4" /> : <Cpu className="h-4 w-4" />}
            {busy ? 'Evaluating...' : useAi ? 'Run Gemini AI + Rule Scan' : 'Run Deterministic Rule Scan'}
          </button>
        </form>

        <div className="lg:col-span-7">
          {result ? (
            <AssessmentCard assessment={result} />
          ) : (
            <div className="flex h-full min-h-[320px] flex-col items-center justify-center rounded-lg border border-dashed border-slate-300 bg-white p-8 text-center dark:border-slate-700 dark:bg-slate-900">
              <Cpu className="h-10 w-10 text-slate-400 dark:text-slate-500" />
              <p className="mt-3 text-sm font-semibold text-slate-900 dark:text-slate-100">Ready to evaluate transaction payload</p>
              <p className="mt-1 max-w-md text-xs text-slate-500 dark:text-slate-400">
                Submit the form to view risk score, category, triggered rules, plain-language explanation, and recommended defensive action.
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Scan History */}
      <div className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        <div className="flex flex-col gap-3 border-b border-slate-200 px-6 py-4 sm:flex-row sm:items-center sm:justify-between dark:border-slate-800">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Transaction Scan History</h2>
          <div className="relative w-full sm:w-64">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              aria-label="Search transaction scan history"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search scan history..."
              className="w-full rounded-md border border-slate-300 bg-white py-1.5 pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500"
            />
          </div>
        </div>

        {historyError && (
          <div className="p-4">
            <ErrorBanner message={historyError} onRetry={() => void loadHistory()} onDismiss={() => setHistoryError(null)} />
          </div>
        )}

        {loadingHistory ? (
          <LoadingState message="Loading transaction scan history..." />
        ) : history.length === 0 ? (
          <div className="p-6">
            <EmptyState
              title="No transaction scans found"
              description={search ? 'No scan entries match your search filter.' : 'Run your first transaction scan above to populate persisted history.'}
            />
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800">
            {history.map((h) => (
              <div
                key={h.id}
                className="flex flex-wrap items-center justify-between gap-4 px-6 py-3.5 hover:bg-slate-50 dark:hover:bg-slate-800/50"
              >
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-medium text-slate-900 truncate dark:text-slate-100">{h.target_summary}</p>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    {h.category} · {h.analysis_engine} · {formatDateTime(h.created_at)}
                  </p>
                </div>
                <div className="flex items-center gap-3">
                  <RiskBadge level={h.risk_level} score={h.risk_score} />
                  <button
                    type="button"
                    onClick={() =>
                      setResult({
                        riskScore: h.risk_score,
                        riskLevel: h.risk_level,
                        category: h.category,
                        factors: safeJsonParse<RiskFactor[]>(h.factors_json, []),
                        explanation: h.explanation,
                        recommendedAction: h.recommended_action,
                        analysisEngine: h.analysis_engine
                      })
                    }
                    className="text-xs font-medium text-blue-700 hover:underline dark:text-blue-400"
                  >
                    Load Result
                  </button>
                  <button
                    type="button"
                    onClick={() => setDeleteTarget(h)}
                    className="rounded p-1 text-slate-400 hover:text-red-700 dark:hover:text-red-400"
                    title="Delete scan record"
                    aria-label={`Delete scan record ${h.target_summary}`}
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete Scan History Entry?"
        description={`Remove "${deleteTarget?.target_summary}" from persisted scan history?`}
        confirmLabel="Delete Entry"
        busy={deleting}
        onConfirm={() => void confirmDeleteHistory()}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}

export function ThreatScannersPage() {
  const [tab, setTab] = useState<'URL' | 'SMS' | 'EMAIL'>('URL');
  const [useAi, setUseAi] = useState(false);

  const [urlInput, setUrlInput] = useState('');
  const [smsSender, setSmsSender] = useState('');
  const [smsBody, setSmsBody] = useState('');
  const [emailSender, setEmailSender] = useState('');
  const [emailSubject, setEmailSubject] = useState('');
  const [emailHeaders, setEmailHeaders] = useState('');
  const [emailBody, setEmailBody] = useState('');

  const [busy, setBusy] = useState(false);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [deleting, setDeleting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [fallbackNotice, setFallbackNotice] = useState<string | null>(null);
  const [result, setResult] = useState<RiskAssessment | null>(null);
  const [history, setHistory] = useState<ScanRecord[]>([]);
  const [deleteTarget, setDeleteTarget] = useState<ScanRecord | null>(null);

  const loadHistory = useCallback(async () => {
    setLoadingHistory(true);
    setHistoryError(null);
    try {
      const res = await apiRequest<{ items: ScanRecord[] }>(`/api/scanners/history?scanType=${tab}`);
      setHistory(res.items);
    } catch (err) {
      setHistoryError(err instanceof Error ? err.message : `Unable to load ${tab} scan history.`);
    } finally {
      setLoadingHistory(false);
    }
  }, [tab]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setFallbackNotice(null);
    try {
      let endpoint = '/api/scanners/url';
      let body: Record<string, unknown> = { url: urlInput, useAi };
      if (tab === 'SMS') {
        endpoint = '/api/scanners/sms';
        body = { sender: smsSender, message: smsBody, useAi };
      } else if (tab === 'EMAIL') {
        endpoint = '/api/scanners/email';
        body = { sender: emailSender, subject: emailSubject, headers: emailHeaders, body: emailBody, useAi };
      }
      const res = await apiRequest<{
        assessment: RiskAssessment;
        fallbackUsed?: boolean;
        providerError?: string | null;
      }>(endpoint, {
        method: 'POST',
        body: JSON.stringify(body)
      });
      setResult(res.assessment);
      if (res.fallbackUsed) {
        setFallbackNotice(
          `Gemini AI unavailable (${res.providerError || 'provider error'}). Saved deterministic rule-engine assessment instead.`
        );
      }
      await loadHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed.');
    } finally {
      setBusy(false);
    }
  }

  async function confirmDeleteHistory() {
    if (!deleteTarget) return;
    setDeleting(true);
    setHistoryError(null);
    try {
      await apiRequest(`/api/scanners/history/${deleteTarget.id}`, { method: 'DELETE' });
      setDeleteTarget(null);
      await loadHistory();
    } catch (err) {
      setHistoryError(err instanceof Error ? err.message : 'Failed to delete scan entry.');
      setDeleteTarget(null);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="URL, SMS & Email Scanners"
        subtitle="Static lexical, header, and lure-pattern analyzers. No untrusted outbound HTTP fetches are ever issued to scanned URLs."
      />

      {fallbackNotice && <NoticeBanner variant="warning" message={fallbackNotice} onDismiss={() => setFallbackNotice(null)} />}

      {/* Segmented Control */}
      <div
        role="tablist"
        aria-label="Threat scanner channels"
        className="inline-flex items-center gap-1 rounded-lg border border-slate-200 bg-slate-100 p-1 dark:border-slate-800 dark:bg-slate-900"
      >
        {[
          { id: 'URL' as const, label: 'URL Scanner', icon: Globe },
          { id: 'SMS' as const, label: 'SMS Smishing', icon: MessageSquare },
          { id: 'EMAIL' as const, label: 'Email & Headers', icon: Mail }
        ].map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => {
                setTab(item.id);
                setResult(null);
                setError(null);
                setFallbackNotice(null);
              }}
              className={`inline-flex items-center gap-2 rounded-md px-4 py-2 text-xs font-semibold transition-colors whitespace-nowrap ${
                active
                  ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {item.label}
            </button>
          );
        })}
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <form
          onSubmit={handleSubmit}
          className="rounded-lg border border-slate-200 bg-white p-6 space-y-4 lg:col-span-5 dark:border-slate-800 dark:bg-slate-900"
        >
          {error && <ErrorBanner message={error} onDismiss={() => setError(null)} />}

          {tab === 'URL' && (
            <div>
              <label htmlFor="threat-url" className={labelCls}>
                Suspicious URL *
              </label>
              <input
                id="threat-url"
                type="text"
                required
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                className={`${inputCls} font-mono`}
                placeholder="https://paypa1-security-verify.xyz/login"
              />
            </div>
          )}

          {tab === 'SMS' && (
            <>
              <div>
                <label htmlFor="threat-sms-sender" className={labelCls}>
                  Sender Number / ID
                </label>
                <input
                  id="threat-sms-sender"
                  type="text"
                  value={smsSender}
                  onChange={(e) => setSmsSender(e.target.value)}
                  className={`${inputCls} font-mono`}
                  placeholder="+15550192834"
                />
              </div>
              <div>
                <label htmlFor="threat-sms-body" className={labelCls}>
                  SMS Message Content *
                </label>
                <textarea
                  id="threat-sms-body"
                  rows={4}
                  required
                  value={smsBody}
                  onChange={(e) => setSmsBody(e.target.value)}
                  className={inputCls}
                  placeholder="URGENT: Your account is suspended. Verify KYC within 24 hours at http://198.51.100.44/kyc"
                />
              </div>
            </>
          )}

          {tab === 'EMAIL' && (
            <>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="threat-email-sender" className={labelCls}>
                    Sender Address
                  </label>
                  <input
                    id="threat-email-sender"
                    type="text"
                    value={emailSender}
                    onChange={(e) => setEmailSender(e.target.value)}
                    className={inputCls}
                    placeholder="support-verify@vendor-billing.xyz"
                  />
                </div>
                <div>
                  <label htmlFor="threat-email-subject" className={labelCls}>
                    Subject
                  </label>
                  <input
                    id="threat-email-subject"
                    type="text"
                    value={emailSubject}
                    onChange={(e) => setEmailSubject(e.target.value)}
                    className={inputCls}
                    placeholder="Urgent Wire Routing Update"
                  />
                </div>
              </div>
              <div>
                <label htmlFor="threat-email-headers" className={labelCls}>
                  Optional Auth Headers (SPF/DKIM/DMARC)
                </label>
                <textarea
                  id="threat-email-headers"
                  rows={2}
                  value={emailHeaders}
                  onChange={(e) => setEmailHeaders(e.target.value)}
                  className={`${inputCls} font-mono text-xs`}
                  placeholder="Authentication-Results: spf=fail dkim=fail dmarc=fail"
                />
              </div>
              <div>
                <label htmlFor="threat-email-body" className={labelCls}>
                  Email Body *
                </label>
                <textarea
                  id="threat-email-body"
                  rows={4}
                  required
                  value={emailBody}
                  onChange={(e) => setEmailBody(e.target.value)}
                  className={inputCls}
                  placeholder="Please update our wire transfer bank details immediately and open invoice.html..."
                />
              </div>
            </>
          )}

          <label
            htmlFor="threat-use-ai"
            className="flex items-start gap-2 rounded-md border border-slate-200 bg-slate-50 p-3 text-xs text-slate-700 cursor-pointer dark:border-slate-700 dark:bg-slate-800/60 dark:text-slate-300"
          >
            <input
              id="threat-use-ai"
              type="checkbox"
              checked={useAi}
              onChange={(e) => setUseAi(e.target.checked)}
              className="mt-0.5"
            />
            <span>Augment static rules with server-side Gemini AI assessment (falls back safely if unavailable)</span>
          </label>

          <button
            type="submit"
            disabled={busy}
            className="w-full rounded-md bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400"
          >
            {busy ? 'Scanning...' : `Scan ${tab}`}
          </button>
        </form>

        <div className="lg:col-span-7 space-y-4">
          {result && (
            <div className="space-y-2">
              <div className="flex justify-end">
                <button
                  type="button"
                  onClick={() => setResult(null)}
                  className="text-xs font-medium text-blue-700 hover:underline dark:text-blue-400"
                >
                  Back to Recent {tab} History
                </button>
              </div>
              <AssessmentCard assessment={result} />
            </div>
          )}

          {!result && (
            <div className="rounded-lg border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Recent {tab} Scan History</h2>

              {historyError && (
                <div className="mt-3">
                  <ErrorBanner message={historyError} onRetry={() => void loadHistory()} onDismiss={() => setHistoryError(null)} />
                </div>
              )}

              {loadingHistory ? (
                <div className="mt-4">
                  <LoadingState message={`Loading ${tab} scan history...`} />
                </div>
              ) : history.length === 0 ? (
                <div className="mt-4">
                  <EmptyState
                    title={`No ${tab} scans logged yet`}
                    description={`Submit a ${tab} payload on the left to compute static indicators and save a scan report.`}
                  />
                </div>
              ) : (
                <div className="mt-4 divide-y divide-slate-200 dark:divide-slate-800">
                  {history.slice(0, 8).map((h) => (
                    <div key={h.id} className="flex items-center justify-between gap-4 py-3">
                      <div className="min-w-0">
                        <p className="font-mono text-xs font-medium text-slate-900 truncate dark:text-slate-100">
                          {h.target_summary}
                        </p>
                        <p className="text-xs text-slate-500 dark:text-slate-400">
                          {h.category} · {formatDateTime(h.created_at)}
                        </p>
                      </div>
                      <div className="flex items-center gap-3 shrink-0">
                        <button
                          type="button"
                          onClick={() =>
                            setResult({
                              riskScore: h.risk_score,
                              riskLevel: h.risk_level,
                              category: h.category,
                              factors: safeJsonParse<RiskFactor[]>(h.factors_json, []),
                              explanation: h.explanation,
                              recommendedAction: h.recommended_action,
                              analysisEngine: h.analysis_engine
                            })
                          }
                          className="text-left hover:opacity-80"
                          title="Inspect scan result"
                        >
                          <RiskBadge level={h.risk_level} score={h.risk_score} />
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeleteTarget(h)}
                          className="rounded p-1 text-slate-400 hover:text-red-700 dark:hover:text-red-400"
                          title="Delete scan entry"
                          aria-label={`Delete ${tab} scan ${h.target_summary}`}
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title={`Delete ${tab} Scan Entry?`}
        description={`Remove "${deleteTarget?.target_summary}" from persisted scan history?`}
        confirmLabel="Delete Entry"
        busy={deleting}
        onConfirm={() => void confirmDeleteHistory()}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
