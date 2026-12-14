import { Archive, Cpu, Download, Edit3, Eye, Plus, Search, Sparkles, X } from 'lucide-react';
import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import { ErrorBanner, LoadingState, NoticeBanner, RiskBadge, StatusBadge, safeJsonParse } from '../components/UiPrimitives.tsx';
import { apiRequest, formatDateTime, formatMoney, riskTextColor } from '../lib/api.ts';
import type { RiskFactor, TransactionRecord } from '../types.ts';

const inputCls =
  'mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:focus:border-blue-500';

const filterInputCls =
  'rounded-md border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100';

export function TransactionsPage() {
  const [items, setItems] = useState<TransactionRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const pageSize = 8;
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [search, setSearch] = useState('');
  const [txType, setTxType] = useState('');
  const [riskLevel, setRiskLevel] = useState('');
  const [status, setStatus] = useState('');
  const [minAmount, setMinAmount] = useState('');
  const [maxAmount, setMaxAmount] = useState('');
  const [dateFrom, setDateFrom] = useState('');
  const [dateTo, setDateTo] = useState('');
  const [includeArchived, setIncludeArchived] = useState(false);
  const [sortBy, setSortBy] = useState('occurred_at');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');

  const [showCreate, setShowCreate] = useState(false);
  const [cMerchant, setCMerchant] = useState('');
  const [cCounterparty, setCCounterparty] = useState('');
  const [cAmount, setCAmount] = useState('');
  const [cCurrency, setCCurrency] = useState('USD');
  const [cType, setCType] = useState('CARD_CNP');
  const [cChannel, setCChannel] = useState('Web Portal');
  const [cCity, setCCity] = useState('Seattle');
  const [cCountry, setCCountry] = useState('United States');
  const [cNotes, setCNotes] = useState('');
  const [cBusy, setCBusy] = useState(false);

  const [selectedTx, setSelectedTx] = useState<TransactionRecord | null>(null);
  const [editingTx, setEditingTx] = useState<TransactionRecord | null>(null);
  const [eMerchant, setEMerchant] = useState('');
  const [eAmount, setEAmount] = useState('');
  const [eStatus, setEStatus] = useState('CLEARED');
  const [eNotes, setENotes] = useState('');
  const [analyzeBusy, setAnalyzeBusy] = useState(false);
  const [actionMsg, setActionMsg] = useState<{ text: string; variant: 'info' | 'warning' } | null>(null);

  const [confirmState, setConfirmState] = useState<{
    open: boolean;
    tx: TransactionRecord | null;
    nextStatus: 'ARCHIVED' | 'BLOCKED' | 'CLEARED';
  }>({ open: false, tx: null, nextStatus: 'ARCHIVED' });
  const [confirmBusy, setConfirmBusy] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || confirmState.open) return;
      if (editingTx) setEditingTx(null);
      else if (showCreate) setShowCreate(false);
      else if (selectedTx) setSelectedTx(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [confirmState.open, editingTx, showCreate, selectedTx]);

  const loadTransactions = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        search,
        txType,
        riskLevel,
        status,
        minAmount,
        maxAmount,
        dateFrom,
        dateTo,
        includeArchived: String(includeArchived),
        sortBy,
        sortDir,
        page: String(page),
        pageSize: String(pageSize)
      });
      const res = await apiRequest<{ items: TransactionRecord[]; total: number }>(`/api/transactions?${params.toString()}`);
      setItems(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load transactions.');
    } finally {
      setLoading(false);
    }
  }, [search, txType, riskLevel, status, minAmount, maxAmount, dateFrom, dateTo, includeArchived, sortBy, sortDir, page]);

  useEffect(() => {
    void loadTransactions();
  }, [loadTransactions]);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setCBusy(true);
    setError(null);
    try {
      await apiRequest('/api/transactions', {
        method: 'POST',
        body: JSON.stringify({
          merchant: cMerchant,
          counterparty: cCounterparty,
          amount: Number(cAmount),
          currency: cCurrency,
          txType: cType,
          channel: cChannel,
          locationCity: cCity,
          locationCountry: cCountry,
          notes: cNotes
        })
      });
      setShowCreate(false);
      setCMerchant('');
      setCCounterparty('');
      setCAmount('');
      setCNotes('');
      setActionMsg({ text: 'Transaction created and evaluated by the deterministic rule engine.', variant: 'info' });
      await loadTransactions();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create transaction.');
    } finally {
      setCBusy(false);
    }
  }

  async function handleEditSubmit(e: FormEvent) {
    e.preventDefault();
    if (!editingTx) return;
    setCBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ transaction: TransactionRecord }>(`/api/transactions/${editingTx.id}`, {
        method: 'PUT',
        body: JSON.stringify({
          merchant: eMerchant,
          amount: Number(eAmount),
          status: eStatus,
          notes: eNotes
        })
      });
      setEditingTx(null);
      if (selectedTx?.id === res.transaction.id) setSelectedTx(res.transaction);
      setActionMsg({ text: `Updated transaction ${res.transaction.reference_code}.`, variant: 'info' });
      await loadTransactions();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to update transaction.');
    } finally {
      setCBusy(false);
    }
  }

  async function handleAnalyze(tx: TransactionRecord, useAi: boolean) {
    setAnalyzeBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ transaction: TransactionRecord; fallbackUsed?: boolean; providerError?: string | null }>(
        `/api/transactions/${tx.id}/analyze`,
        {
          method: 'POST',
          body: JSON.stringify({ useAi })
        }
      );
      setSelectedTx(res.transaction);
      if (res.fallbackUsed) {
        setActionMsg({
          text: `Gemini AI unavailable (${res.providerError || 'provider restricted'}). Applied clearly labeled deterministic fallback for ${res.transaction.reference_code}.`,
          variant: 'warning'
        });
      } else {
        setActionMsg({
          text: useAi
            ? `Gemini AI + rule assessment updated ${res.transaction.reference_code}.`
            : `Deterministic rule assessment updated ${res.transaction.reference_code}.`,
          variant: 'info'
        });
      }
      await loadTransactions();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Analysis failed.');
    } finally {
      setAnalyzeBusy(false);
    }
  }

  async function handleConfirmStatus() {
    if (!confirmState.tx) return;
    setConfirmBusy(true);
    setError(null);
    try {
      const res = await apiRequest<{ transaction: TransactionRecord }>(`/api/transactions/${confirmState.tx.id}`, {
        method: 'PUT',
        body: JSON.stringify({ status: confirmState.nextStatus })
      });
      if (selectedTx?.id === res.transaction.id) setSelectedTx(res.transaction);
      setConfirmState({ open: false, tx: null, nextStatus: 'ARCHIVED' });
      setActionMsg({ text: `Updated ${res.transaction.reference_code} status to ${confirmState.nextStatus}.`, variant: 'info' });
      await loadTransactions();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Action failed.');
    } finally {
      setConfirmBusy(false);
    }
  }

  async function handleExportCsv() {
    try {
      const csv = await apiRequest<string>('/api/transactions/export');
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'fraudshield-transactions.csv';
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed.');
    }
  }

  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const selectedFactors = selectedTx ? safeJsonParse<RiskFactor[]>(selectedTx.factors_json, []) : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-slate-100">Transaction Management</h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Create, filter, inspect, re-analyze, archive, or export persisted financial transactions.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={() => void handleExportCsv()}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Download className="h-4 w-4" />
            Export CSV
          </button>
          <button
            type="button"
            onClick={() => setShowCreate(true)}
            className="inline-flex items-center gap-1.5 rounded-md bg-blue-700 px-4 py-2 text-xs font-semibold text-white hover:bg-blue-800 whitespace-nowrap dark:bg-blue-600 dark:hover:bg-blue-700"
          >
            <Plus className="h-4 w-4" />
            New Transaction
          </button>
        </div>
      </div>

      {actionMsg && <NoticeBanner message={actionMsg.text} variant={actionMsg.variant} onDismiss={() => setActionMsg(null)} />}
      {error && <ErrorBanner message={error} onRetry={() => void loadTransactions()} onDismiss={() => setError(null)} />}

      <div className="rounded-lg border border-slate-200 bg-white p-4 space-y-3 dark:border-slate-800 dark:bg-slate-900">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-6">
          <div className="relative lg:col-span-2">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
            <input
              type="text"
              aria-label="Search transactions"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search merchant, ref code, counterparty, city..."
              className="w-full rounded-md border border-slate-300 bg-white py-2 pl-9 pr-3 text-xs text-slate-900 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
            />
          </div>

          <select aria-label="Filter by transaction type" value={txType} onChange={(e) => { setTxType(e.target.value); setPage(1); }} className={filterInputCls}>
            <option value="">All Types</option>
            <option value="CARD_CNP">CARD_CNP</option>
            <option value="WIRE_INTERNATIONAL">WIRE_INTERNATIONAL</option>
            <option value="CRYPTO_BRIDGE">CRYPTO_BRIDGE</option>
            <option value="ACH_CREDIT">ACH_CREDIT</option>
            <option value="GIFT_CARD_BULK">GIFT_CARD_BULK</option>
            <option value="P2P_INSTANT">P2P_INSTANT</option>
          </select>

          <select aria-label="Filter by risk level" value={riskLevel} onChange={(e) => { setRiskLevel(e.target.value); setPage(1); }} className={filterInputCls}>
            <option value="">All Risk Levels</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="HIGH">HIGH</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="LOW">LOW</option>
          </select>

          <select aria-label="Filter by status" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }} className={filterInputCls}>
            <option value="">All Active Statuses</option>
            <option value="CLEARED">CLEARED</option>
            <option value="UNDER_REVIEW">UNDER_REVIEW</option>
            <option value="FLAGGED">FLAGGED</option>
            <option value="BLOCKED">BLOCKED</option>
            <option value="ARCHIVED">ARCHIVED</option>
          </select>

          <select
            aria-label="Sort transactions"
            value={`${sortBy}:${sortDir}`}
            onChange={(e) => {
              const [col, dir] = e.target.value.split(':');
              setSortBy(col);
              setSortDir(dir as 'asc' | 'desc');
            }}
            className={filterInputCls}
          >
            <option value="occurred_at:desc">Newest First</option>
            <option value="occurred_at:asc">Oldest First</option>
            <option value="amount:desc">Amount: High to Low</option>
            <option value="amount:asc">Amount: Low to High</option>
            <option value="risk_score:desc">Risk Score: High to Low</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-3 pt-1 text-xs">
          <div className="flex items-center gap-1.5">
            <label htmlFor="tx-min-amt" className="text-slate-500 dark:text-slate-400">Min $</label>
            <input id="tx-min-amt" type="number" value={minAmount} onChange={(e) => { setMinAmount(e.target.value); setPage(1); }} className={`w-24 ${filterInputCls} py-1`} placeholder="0" />
          </div>
          <div className="flex items-center gap-1.5">
            <label htmlFor="tx-max-amt" className="text-slate-500 dark:text-slate-400">Max $</label>
            <input id="tx-max-amt" type="number" value={maxAmount} onChange={(e) => { setMaxAmount(e.target.value); setPage(1); }} className={`w-24 ${filterInputCls} py-1`} placeholder="100000" />
          </div>
          <div className="flex items-center gap-1.5">
            <label htmlFor="tx-date-from" className="text-slate-500 dark:text-slate-400">From</label>
            <input id="tx-date-from" type="date" value={dateFrom} onChange={(e) => { setDateFrom(e.target.value); setPage(1); }} className={`${filterInputCls} py-1`} />
          </div>
          <div className="flex items-center gap-1.5">
            <label htmlFor="tx-date-to" className="text-slate-500 dark:text-slate-400">To</label>
            <input id="tx-date-to" type="date" value={dateTo} onChange={(e) => { setDateTo(e.target.value); setPage(1); }} className={`${filterInputCls} py-1`} />
          </div>
          <label className="inline-flex items-center gap-1.5 text-slate-700 cursor-pointer dark:text-slate-300">
            <input type="checkbox" checked={includeArchived} onChange={(e) => { setIncludeArchived(e.target.checked); setPage(1); }} />
            Include Archived
          </label>
          <button
            type="button"
            onClick={() => {
              setSearch('');
              setTxType('');
              setRiskLevel('');
              setStatus('');
              setMinAmount('');
              setMaxAmount('');
              setDateFrom('');
              setDateTo('');
              setIncludeArchived(false);
              setPage(1);
            }}
            className="ml-auto text-blue-700 hover:underline dark:text-blue-400"
          >
            Reset Filters
          </button>
        </div>
      </div>

      <div className="overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
        {loading ? (
          <LoadingState message="Loading persisted transactions..." />
        ) : items.length === 0 ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">No transactions match the current filters.</p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Adjust filters or create a new transaction to score it.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
                <tr>
                  <th className="px-4 py-3">Ref / Date</th>
                  <th className="px-4 py-3">Merchant &amp; Type</th>
                  <th className="px-4 py-3">Location</th>
                  <th className="px-4 py-3 text-right">Amount</th>
                  <th className="px-4 py-3 text-right">Assessment</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {items.map((tx) => (
                  <tr key={tx.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="px-4 py-3">
                      <p className="font-mono text-xs font-semibold text-slate-900 dark:text-slate-100">{tx.reference_code}</p>
                      <p className="text-xs text-slate-500 dark:text-slate-400">{formatDateTime(tx.occurred_at)}</p>
                    </td>
                    <td className="px-4 py-3">
                      <p className="font-medium text-slate-900 max-w-[230px] truncate dark:text-slate-100">{tx.merchant}</p>
                      <p className="font-mono text-xs text-slate-500 dark:text-slate-400">
                        {tx.tx_type} · {tx.channel}
                      </p>
                    </td>
                    <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-400">
                      {tx.location_city}, {tx.location_country}
                    </td>
                    <td className="px-4 py-3 text-right font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                      {formatMoney(tx.amount, tx.currency)}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <RiskBadge level={tx.risk_level} score={tx.risk_score} />
                    </td>
                    <td className="px-4 py-3">
                      <StatusBadge status={tx.status} />
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => setSelectedTx(tx)}
                          className="rounded p-1.5 text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
                          title="Inspect Details & Analyze"
                          aria-label={`Inspect details for ${tx.reference_code}`}
                        >
                          <Eye className="h-4 w-4" />
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setEditingTx(tx);
                            setEMerchant(tx.merchant);
                            setEAmount(String(tx.amount));
                            setEStatus(tx.status);
                            setENotes(tx.notes);
                          }}
                          className="rounded p-1.5 text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white"
                          title="Edit Transaction"
                          aria-label={`Edit transaction ${tx.reference_code}`}
                        >
                          <Edit3 className="h-4 w-4" />
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            setConfirmState({
                              open: true,
                              tx,
                              nextStatus: tx.status === 'ARCHIVED' ? 'CLEARED' : 'ARCHIVED'
                            })
                          }
                          className="rounded p-1.5 text-slate-600 hover:bg-slate-100 hover:text-red-700 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-red-400"
                          title={tx.status === 'ARCHIVED' ? 'Restore Transaction' : 'Archive Transaction'}
                          aria-label={`${tx.status === 'ARCHIVED' ? 'Restore' : 'Archive'} transaction ${tx.reference_code}`}
                        >
                          <Archive className="h-4 w-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="flex items-center justify-between border-t border-slate-200 px-4 py-3 text-xs text-slate-600 dark:border-slate-800 dark:text-slate-400">
          <span className="font-mono tabular-nums">
            Total: {total} · Page {page} of {totalPages}
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="rounded border border-slate-300 px-3 py-1 hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:hover:bg-slate-800"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              className="rounded border border-slate-300 px-3 py-1 hover:bg-slate-50 disabled:opacity-40 dark:border-slate-700 dark:hover:bg-slate-800"
            >
              Next
            </button>
          </div>
        </div>
      </div>

      {showCreate && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/55 p-4 dark:bg-slate-950/75"
          role="dialog"
          aria-modal="true"
          aria-labelledby="tx-create-title"
          onClick={(e) => {
            if (e.target === e.currentTarget && !cBusy) setShowCreate(false);
          }}
        >
          <div className="w-full max-w-lg rounded-lg border border-slate-200 bg-white p-6 shadow-xl dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <h2 id="tx-create-title" className="text-lg font-bold text-slate-900 dark:text-slate-100">Record &amp; Evaluate Transaction</h2>
              <button type="button" onClick={() => setShowCreate(false)} aria-label="Close modal" className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleCreate} className="mt-4 space-y-3">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="tx-c-merchant" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Merchant / Recipient *</label>
                  <input id="tx-c-merchant" type="text" required value={cMerchant} onChange={(e) => setCMerchant(e.target.value)} className={inputCls} placeholder="Offshore Wire Desk" />
                </div>
                <div>
                  <label htmlFor="tx-c-counterparty" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Counterparty Account / Email</label>
                  <input id="tx-c-counterparty" type="text" value={cCounterparty} onChange={(e) => setCCounterparty(e.target.value)} className={inputCls} placeholder="acct@counterparty.example" />
                </div>
              </div>

              <div className="grid grid-cols-3 gap-3">
                <div className="col-span-2">
                  <label htmlFor="tx-c-amount" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Amount *</label>
                  <input id="tx-c-amount" type="number" step="0.01" min="0.01" required value={cAmount} onChange={(e) => setCAmount(e.target.value)} className={`${inputCls} font-mono`} placeholder="9650.00" />
                </div>
                <div>
                  <label htmlFor="tx-c-curr" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Currency</label>
                  <input id="tx-c-curr" type="text" value={cCurrency} onChange={(e) => setCCurrency(e.target.value.toUpperCase())} maxLength={3} className={`${inputCls} font-mono`} />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label htmlFor="tx-c-type" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Transaction Type</label>
                  <select id="tx-c-type" value={cType} onChange={(e) => setCType(e.target.value)} className={inputCls}>
                    <option value="CARD_CNP">CARD_CNP</option>
                    <option value="WIRE_INTERNATIONAL">WIRE_INTERNATIONAL</option>
                    <option value="CRYPTO_BRIDGE">CRYPTO_BRIDGE</option>
                    <option value="ACH_CREDIT">ACH_CREDIT</option>
                    <option value="GIFT_CARD_BULK">GIFT_CARD_BULK</option>
                    <option value="P2P_INSTANT">P2P_INSTANT</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="tx-c-chan" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Channel</label>
                  <input id="tx-c-chan" type="text" value={cChannel} onChange={(e) => setCChannel(e.target.value)} className={inputCls} />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label htmlFor="tx-c-city" className="block text-xs font-medium text-slate-700 dark:text-slate-300">City</label>
                  <input id="tx-c-city" type="text" value={cCity} onChange={(e) => setCCity(e.target.value)} className={inputCls} />
                </div>
                <div>
                  <label htmlFor="tx-c-country" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Country</label>
                  <input id="tx-c-country" type="text" value={cCountry} onChange={(e) => setCCountry(e.target.value)} className={inputCls} />
                </div>
              </div>

              <div>
                <label htmlFor="tx-c-notes" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Notes</label>
                <textarea id="tx-c-notes" rows={2} value={cNotes} onChange={(e) => setCNotes(e.target.value)} className={inputCls} />
              </div>

              <div className="flex justify-end gap-3 pt-2">
                <button type="button" onClick={() => setShowCreate(false)} className="rounded-md border border-slate-300 px-4 py-2 text-sm text-slate-700 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800">
                  Cancel
                </button>
                <button type="submit" disabled={cBusy} className="rounded-md bg-blue-700 px-4 py-2 text-sm font-semibold text-white hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-700">
                  {cBusy ? 'Saving...' : 'Create & Score'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {editingTx && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/55 p-4 dark:bg-slate-950/75"
          role="dialog"
          aria-modal="true"
          aria-labelledby="tx-edit-title"
          onClick={(e) => {
            if (e.target === e.currentTarget && !cBusy) setEditingTx(null);
          }}
        >
          <div className="w-full max-w-md rounded-lg border border-slate-200 bg-white p-6 shadow-xl dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between">
              <h2 id="tx-edit-title" className="text-lg font-bold text-slate-900 dark:text-slate-100">Edit {editingTx.reference_code}</h2>
              <button type="button" onClick={() => setEditingTx(null)} aria-label="Close modal" className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200">
                <X className="h-5 w-5" />
              </button>
            </div>
            <form onSubmit={handleEditSubmit} className="mt-4 space-y-3">
              <div>
                <label htmlFor="tx-e-merchant" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Merchant</label>
                <input id="tx-e-merchant" type="text" required value={eMerchant} onChange={(e) => setEMerchant(e.target.value)} className={inputCls} />
              </div>
              <div>
                <label htmlFor="tx-e-amount" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Amount</label>
                <input id="tx-e-amount" type="number" step="0.01" min="0.01" required value={eAmount} onChange={(e) => setEAmount(e.target.value)} className={`${inputCls} font-mono`} />
              </div>
              <div>
                <label htmlFor="tx-e-status" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Status</label>
                <select id="tx-e-status" value={eStatus} onChange={(e) => setEStatus(e.target.value)} className={inputCls}>
                  <option value="CLEARED">CLEARED</option>
                  <option value="UNDER_REVIEW">UNDER_REVIEW</option>
                  <option value="FLAGGED">FLAGGED</option>
                  <option value="BLOCKED">BLOCKED</option>
                  <option value="ARCHIVED">ARCHIVED</option>
                </select>
              </div>
              <div>
                <label htmlFor="tx-e-notes" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Notes</label>
                <textarea id="tx-e-notes" rows={3} value={eNotes} onChange={(e) => setENotes(e.target.value)} className={inputCls} />
              </div>
              <div className="flex justify-end gap-3 pt-2">
                <button type="button" onClick={() => setEditingTx(null)} className="rounded-md border border-slate-300 px-4 py-2 text-sm text-slate-700 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800">
                  Cancel
                </button>
                <button type="submit" disabled={cBusy} className="rounded-md bg-blue-700 px-4 py-2 text-sm font-semibold text-white hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-700">
                  Save Changes
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {selectedTx && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/55 p-4 dark:bg-slate-950/75"
          role="dialog"
          aria-modal="true"
          aria-labelledby="tx-detail-title"
          onClick={(e) => {
            if (e.target === e.currentTarget && !analyzeBusy) setSelectedTx(null);
          }}
        >
          <div className="max-h-[90vh] w-full max-w-2xl overflow-y-auto rounded-lg border border-slate-200 bg-white p-6 shadow-xl dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-start justify-between gap-4">
              <div>
                <p className="font-mono text-xs text-slate-500 dark:text-slate-400">{selectedTx.reference_code}</p>
                <h2 id="tx-detail-title" className="mt-1 text-xl font-bold text-slate-900 dark:text-slate-100">{selectedTx.merchant}</h2>
              </div>
              <button type="button" onClick={() => setSelectedTx(null)} aria-label="Close transaction details" className="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200">
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="mt-4 grid grid-cols-2 gap-4 rounded-md border border-slate-200 bg-slate-50 p-4 text-sm sm:grid-cols-4 dark:border-slate-800 dark:bg-slate-950/60">
              <div>
                <p className="text-xs text-slate-500 dark:text-slate-400">Amount</p>
                <p className="mt-0.5 font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">{formatMoney(selectedTx.amount, selectedTx.currency)}</p>
              </div>
              <div>
                <p className="text-xs text-slate-500 dark:text-slate-400">Assessment Score</p>
                <p className={`mt-0.5 font-mono font-semibold tabular-nums ${riskTextColor(selectedTx.risk_level)}`}>
                  {selectedTx.risk_score}/100 ({selectedTx.risk_level})
                </p>
              </div>
              <div>
                <p className="text-xs text-slate-500 dark:text-slate-400">Status</p>
                <div className="mt-1"><StatusBadge status={selectedTx.status} /></div>
              </div>
              <div>
                <p className="text-xs text-slate-500 dark:text-slate-400">Origin IP</p>
                <p className="mt-0.5 font-mono text-xs text-slate-800 dark:text-slate-200">{selectedTx.ip_address}</p>
              </div>
            </div>

            <div className="mt-5 space-y-3 text-sm">
              <div>
                <p className="text-xs font-semibold text-slate-500 dark:text-slate-400">Analysis Engine</p>
                <p className="mt-0.5 font-mono text-xs text-slate-800 dark:text-slate-200">{selectedTx.analysis_engine}</p>
              </div>
              <div>
                <p className="text-xs font-semibold text-slate-500 dark:text-slate-400">Explanation (Assessment — Not Proof of Crime)</p>
                <p className="mt-1 text-slate-700 dark:text-slate-300">{selectedTx.explanation}</p>
              </div>
              <div>
                <p className="text-xs font-semibold text-slate-500 dark:text-slate-400">Recommended Action</p>
                <p className="mt-1 font-medium text-slate-900 dark:text-slate-100">{selectedTx.recommended_action}</p>
              </div>
              <div>
                <p className="text-xs font-semibold text-slate-500 dark:text-slate-400">Contributing Factors</p>
                <div className="mt-2 space-y-2">
                  {selectedFactors.length === 0 ? (
                    <p className="text-xs text-slate-500 dark:text-slate-400">No elevated risk factors triggered.</p>
                  ) : (
                    selectedFactors.map((f, idx) => (
                      <div key={idx} className="rounded border border-slate-200 bg-slate-50 px-3 py-2 text-xs dark:border-slate-800 dark:bg-slate-950/60">
                        <span className="font-mono font-semibold text-slate-800 dark:text-slate-200">
                          {f.rule} (+{f.weight})
                        </span>
                        <p className="mt-0.5 text-slate-600 dark:text-slate-400">{f.detail}</p>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>

            <div className="mt-6 flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-4 dark:border-slate-800">
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={analyzeBusy}
                  onClick={() => void handleAnalyze(selectedTx, false)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  <Cpu className="h-3.5 w-3.5" />
                  Re-Run Rule Engine
                </button>
                <button
                  type="button"
                  disabled={analyzeBusy}
                  onClick={() => void handleAnalyze(selectedTx, true)}
                  className="inline-flex items-center gap-1.5 rounded-md bg-blue-700 px-3 py-2 text-xs font-medium text-white hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-700"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  {analyzeBusy ? 'Analyzing...' : 'Analyze with Gemini AI'}
                </button>
              </div>

              {selectedTx.status !== 'BLOCKED' && (
                <button
                  type="button"
                  onClick={() => setConfirmState({ open: true, tx: selectedTx, nextStatus: 'BLOCKED' })}
                  className="rounded-md bg-red-700 px-3 py-2 text-xs font-medium text-white hover:bg-red-800 dark:bg-red-600 dark:hover:bg-red-700"
                >
                  Block Transaction
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={confirmState.open}
        title={
          confirmState.nextStatus === 'BLOCKED'
            ? `Block ${confirmState.tx?.reference_code}?`
            : confirmState.nextStatus === 'ARCHIVED'
              ? `Archive ${confirmState.tx?.reference_code}?`
              : `Restore ${confirmState.tx?.reference_code}?`
        }
        description={
          confirmState.nextStatus === 'BLOCKED'
            ? 'This protective action updates the transaction status to BLOCKED and records an entry in the audit log.'
            : 'Archiving removes this transaction from active operational views while preserving it in SQLite.'
        }
        confirmLabel={
          confirmState.nextStatus === 'BLOCKED'
            ? 'Confirm Block'
            : confirmState.nextStatus === 'ARCHIVED'
              ? 'Archive'
              : 'Restore'
        }
        variant={confirmState.nextStatus === 'CLEARED' ? 'primary' : 'danger'}
        busy={confirmBusy}
        onConfirm={() => void handleConfirmStatus()}
        onCancel={() => setConfirmState({ open: false, tx: null, nextStatus: 'ARCHIVED' })}
      />
    </div>
  );
}
