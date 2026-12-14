import { Bot, Download, FileText, Network, Plus, Printer, Send, Trash2, X, ZoomIn, ZoomOut } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { ConfirmDialog } from '../components/ConfirmDialog.tsx';
import {
  EmptyState,
  ErrorBanner,
  LoadingState,
  NoticeBanner,
  PageHeader,
  StatusBadge
} from '../components/UiPrimitives.tsx';
import { apiRequest, formatDateTime, formatMoney } from '../lib/api.ts';
import type { AssistantMessageRecord, ComplaintRecord, EvidenceRecord, TransactionRecord } from '../types.ts';

interface GraphNode {
  id: string;
  label: string;
  type: 'ACCOUNT' | 'TRANSACTION' | 'MERCHANT' | 'DEVICE' | 'IP';
  riskScore: number;
  meta: string;
}

interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
}

const inputCls =
  'mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500';
const labelCls = 'block text-xs font-medium text-slate-700 dark:text-slate-300';

export function RelationshipGraphPage() {
  const [nodes, setNodes] = useState<GraphNode[]>([]);
  const [edges, setEdges] = useState<GraphEdge[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [typeFilter, setTypeFilter] = useState<string>('ALL');
  const [minRisk, setMinRisk] = useState<number>(0);
  const [zoom, setZoom] = useState<number>(1);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);

  const loadGraph = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{ nodes: GraphNode[]; edges: GraphEdge[] }>('/api/graph');
      setNodes(res.nodes);
      setEdges(res.edges);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load relationship graph.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadGraph();
  }, [loadGraph]);

  const filteredNodes = useMemo(() => {
    return nodes.filter((n) => (typeFilter === 'ALL' || n.type === typeFilter) && n.riskScore >= minRisk);
  }, [nodes, typeFilter, minRisk]);

  const positioned = useMemo(() => {
    const columns: Record<GraphNode['type'], number> = {
      ACCOUNT: 110,
      DEVICE: 260,
      TRANSACTION: 440,
      IP: 620,
      MERCHANT: 790
    };
    const buckets: Record<string, GraphNode[]> = { ACCOUNT: [], DEVICE: [], TRANSACTION: [], IP: [], MERCHANT: [] };
    for (const n of filteredNodes) buckets[n.type].push(n);

    const pos = new Map<string, { x: number; y: number; node: GraphNode }>();
    for (const [type, list] of Object.entries(buckets)) {
      const colX = columns[type as GraphNode['type']];
      const spacing = Math.max(58, 420 / Math.max(1, list.length));
      list.forEach((n, idx) => {
        pos.set(n.id, {
          x: colX,
          y: 55 + idx * spacing,
          node: n
        });
      });
    }
    return pos;
  }, [filteredNodes]);

  const svgHeight = useMemo(() => {
    let maxY = 460;
    positioned.forEach((p) => {
      if (p.y + 60 > maxY) maxY = p.y + 60;
    });
    return maxY;
  }, [positioned]);

  const nodeColor = (type: GraphNode['type'], riskScore: number) => {
    if (riskScore >= 70) return '#b91c1c';
    switch (type) {
      case 'ACCOUNT':
        return '#1d4ed8';
      case 'DEVICE':
        return '#0f766e';
      case 'TRANSACTION':
        return '#b45309';
      case 'IP':
        return '#475569';
      case 'MERCHANT':
        return '#334155';
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Fraud-Intelligence Relationship Graph"
        subtitle="Interactive entity-link graph generated directly from persisted accounts, devices, transactions, merchants, and origin IPs."
        actions={
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(0.7, Number((z - 0.1).toFixed(1))))}
              className="rounded border border-slate-300 bg-white p-2 text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
              aria-label="Zoom out"
            >
              <ZoomOut className="h-4 w-4" />
            </button>
            <span className="font-mono text-xs text-slate-600 tabular-nums dark:text-slate-300">{Math.round(zoom * 100)}%</span>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(1.6, Number((z + 0.1).toFixed(1))))}
              className="rounded border border-slate-300 bg-white p-2 text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
              aria-label="Zoom in"
            >
              <ZoomIn className="h-4 w-4" />
            </button>
          </div>
        }
      />

      {error && <ErrorBanner message={error} onRetry={() => void loadGraph()} onDismiss={() => setError(null)} />}

      <div className="flex flex-wrap items-center gap-4 rounded-lg border border-slate-200 bg-white p-4 text-xs dark:border-slate-800 dark:bg-slate-900">
        <div className="flex items-center gap-2">
          <label htmlFor="graph-type-filter" className="font-medium text-slate-600 dark:text-slate-300">
            Entity Type:
          </label>
          <select
            id="graph-type-filter"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="rounded border border-slate-300 bg-white px-2.5 py-1.5 text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
          >
            <option value="ALL">All Entities</option>
            <option value="ACCOUNT">Accounts</option>
            <option value="DEVICE">Devices</option>
            <option value="TRANSACTION">Transactions</option>
            <option value="IP">IP Endpoints</option>
            <option value="MERCHANT">Merchants</option>
          </select>
        </div>
        <div className="flex items-center gap-2">
          <label htmlFor="graph-min-risk" className="font-medium text-slate-600 dark:text-slate-300">
            Min Risk ({minRisk}):
          </label>
          <input
            id="graph-min-risk"
            type="range"
            min={0}
            max={90}
            step={10}
            value={minRisk}
            onChange={(e) => setMinRisk(Number(e.target.value))}
          />
        </div>
        <span className="ml-auto font-mono text-slate-500 dark:text-slate-400">
          Nodes: {filteredNodes.length} · Edges: {edges.filter((e) => positioned.has(e.source) && positioned.has(e.target)).length}
        </span>
      </div>

      {loading ? (
        <LoadingState message="Building entity-link graph..." />
      ) : nodes.length === 0 ? (
        <EmptyState
          title="No graph entities available"
          description="Record transactions or devices to visualize fraud-intelligence relationships."
        />
      ) : (
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          <div className="overflow-auto rounded-lg border border-slate-200 bg-slate-950 p-4 lg:col-span-8 dark:border-slate-800">
            <svg
              viewBox={`0 0 920 ${svgHeight}`}
              style={{ width: `${Math.round(zoom * 100)}%`, minWidth: '680px' }}
              role="img"
              aria-label="Entity relationship graph"
            >
              {[
                { x: 110, t: 'ACCOUNTS' },
                { x: 260, t: 'DEVICES' },
                { x: 440, t: 'TRANSACTIONS' },
                { x: 620, t: 'IP ENDPOINTS' },
                { x: 790, t: 'MERCHANTS' }
              ].map((h) => (
                <text key={h.t} x={h.x} y={24} textAnchor="middle" className="fill-slate-400 text-[10px] font-mono">
                  {h.t}
                </text>
              ))}

              {edges.map((e) => {
                const s = positioned.get(e.source);
                const t = positioned.get(e.target);
                if (!s || !t) return null;
                const isHighlighted = selectedNode && (selectedNode.id === e.source || selectedNode.id === e.target);
                return (
                  <line
                    key={e.id}
                    x1={s.x}
                    y1={s.y}
                    x2={t.x}
                    y2={t.y}
                    stroke={isHighlighted ? '#60a5fa' : '#334155'}
                    strokeWidth={isHighlighted ? 2.2 : 1.2}
                  />
                );
              })}

              {Array.from(positioned.values()).map(({ x, y, node }) => {
                const isSel = selectedNode?.id === node.id;
                return (
                  <g
                    key={node.id}
                    tabIndex={0}
                    role="button"
                    aria-label={`${node.type}: ${node.label}, risk weight ${node.riskScore} of 100`}
                    onClick={() => setSelectedNode(node)}
                    onKeyDown={(ev) => {
                      if (ev.key === 'Enter' || ev.key === ' ') {
                        ev.preventDefault();
                        setSelectedNode(node);
                      }
                    }}
                    className="cursor-pointer focus:outline-none"
                  >
                    <circle
                      cx={x}
                      cy={y}
                      r={isSel ? 15 : 12}
                      fill={nodeColor(node.type, node.riskScore)}
                      stroke={isSel ? '#ffffff' : '#0f172a'}
                      strokeWidth="2"
                    />
                    <text x={x} y={y + 24} textAnchor="middle" className="fill-slate-200 text-[10px] font-mono">
                      {node.label.length > 20 ? `${node.label.slice(0, 18)}..` : node.label}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-6 lg:col-span-4 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center gap-2">
              <Network className="h-4 w-4 text-blue-700 dark:text-blue-400" />
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Entity Inspector</h2>
            </div>
            {!selectedNode ? (
              <p className="mt-4 text-sm text-slate-500 dark:text-slate-400">
                Click or focus any node in the graph to inspect entity risk weight and connected edges.
              </p>
            ) : (
              <div className="mt-4 space-y-3 text-sm">
                <div>
                  <p className="font-mono text-xs text-blue-700 dark:text-blue-400">{selectedNode.type}</p>
                  <p className="mt-0.5 font-semibold text-slate-900 dark:text-slate-100">{selectedNode.label}</p>
                  <p className="mt-0.5 text-xs text-slate-600 dark:text-slate-300">{selectedNode.meta}</p>
                </div>
                <p className="font-mono text-xs text-slate-700 dark:text-slate-300">
                  Assessment Risk Weight: {selectedNode.riskScore}/100
                </p>
                <div className="border-t border-slate-200 pt-3 dark:border-slate-800">
                  <p className="text-xs font-semibold text-slate-500 dark:text-slate-400">Connected Relationships</p>
                  <ul className="mt-2 space-y-1.5 text-xs text-slate-700 dark:text-slate-300">
                    {edges
                      .filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
                      .map((e) => (
                        <li key={e.id} className="rounded bg-slate-50 px-2.5 py-1.5 font-mono dark:bg-slate-800/70">
                          {e.source === selectedNode.id ? `→ ${e.label} → ${e.target}` : `← ${e.label} ← ${e.source}`}
                        </li>
                      ))}
                  </ul>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export function ComplaintsPage() {
  const [items, setItems] = useState<ComplaintRecord[]>([]);
  const [transactions, setTransactions] = useState<TransactionRecord[]>([]);
  const [evidence, setEvidence] = useState<EvidenceRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [title, setTitle] = useState('');
  const [incidentType, setIncidentType] = useState('Authorized Push Payment / Wire Fraud');
  const [amountLost, setAmountLost] = useState('');
  const [suspectInfo, setSuspectInfo] = useState('');
  const [narrative, setNarrative] = useState('');
  const [selectedTxIds, setSelectedTxIds] = useState<string[]>([]);
  const [selectedEvIds, setSelectedEvIds] = useState<string[]>([]);

  const [dossier, setDossier] = useState<{ caseNumber: string; documentText: string } | null>(null);
  const [busy, setBusy] = useState(false);

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [cmpRes, txRes, evRes] = await Promise.all([
        apiRequest<{ items: ComplaintRecord[] }>('/api/complaints'),
        apiRequest<{ items: TransactionRecord[] }>('/api/transactions?pageSize=30'),
        apiRequest<{ items: EvidenceRecord[] }>('/api/evidence')
      ]);
      setItems(cmpRes.items);
      setTransactions(txRes.items);
      setEvidence(evRes.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load complaints workspace.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function createComplaint(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiRequest('/api/complaints', {
        method: 'POST',
        body: JSON.stringify({
          title,
          incidentType,
          amountLost: Number(amountLost) || 0,
          suspectInfo,
          narrative,
          linkedTxIds: selectedTxIds,
          linkedEvidenceIds: selectedEvIds
        })
      });
      setTitle('');
      setAmountLost('');
      setSuspectInfo('');
      setNarrative('');
      setSelectedTxIds([]);
      setSelectedEvIds([]);
      setNotice('Cybercrime complaint draft saved.');
      await loadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save complaint draft.');
    } finally {
      setBusy(false);
    }
  }

  async function openDossier(id: string) {
    setError(null);
    try {
      const res = await apiRequest<{ caseNumber: string; documentText: string }>(`/api/complaints/${id}/dossier`);
      setDossier(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate dossier.');
    }
  }

  function downloadDossierTxt() {
    if (!dossier) return;
    const blob = new Blob([dossier.documentText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${dossier.caseNumber}-cybercrime-dossier.txt`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      <div className="no-print">
        <PageHeader
          title="Cybercrime Complaints & Document Generation"
          subtitle="Compile structured incident dossiers with linked transaction IDs and SHA-256 evidence hashes. Generated documents are drafts for you to submit to authorities or banks; no external automatic filing is claimed."
        />
      </div>

      {notice && <NoticeBanner variant="success" message={notice} onDismiss={() => setNotice(null)} />}
      {error && <ErrorBanner message={error} onRetry={() => void loadAll()} onDismiss={() => setError(null)} />}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12 no-print">
        <form
          onSubmit={createComplaint}
          className="rounded-lg border border-slate-200 bg-white p-6 space-y-4 lg:col-span-5 dark:border-slate-800 dark:bg-slate-900"
        >
          <div className="flex items-center gap-2">
            <Plus className="h-4 w-4 text-blue-700 dark:text-blue-400" />
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Create Cybercrime Report Draft</h2>
          </div>

          <div>
            <label htmlFor="cmp-title" className={labelCls}>
              Case Title *
            </label>
            <input
              id="cmp-title"
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className={inputCls}
              placeholder="Unauthorized wire transfer impersonation"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="cmp-type" className={labelCls}>
                Incident Type
              </label>
              <select
                id="cmp-type"
                value={incidentType}
                onChange={(e) => setIncidentType(e.target.value)}
                className={inputCls}
              >
                <option value="Authorized Push Payment / Wire Fraud">Wire / APP Fraud</option>
                <option value="Account Takeover & Business Email Compromise">Account Takeover / BEC</option>
                <option value="Phishing / Credential Theft">Phishing / Smishing</option>
                <option value="Cryptocurrency Scam">Crypto Transfer Fraud</option>
              </select>
            </div>
            <div>
              <label htmlFor="cmp-amount" className={labelCls}>
                Estimated Loss (USD)
              </label>
              <input
                id="cmp-amount"
                type="number"
                min="0"
                step="0.01"
                value={amountLost}
                onChange={(e) => setAmountLost(e.target.value)}
                className={`${inputCls} font-mono`}
                placeholder="0.00"
              />
            </div>
          </div>

          <div>
            <label htmlFor="cmp-suspect" className={labelCls}>
              Suspect / Technical Indicators
            </label>
            <input
              id="cmp-suspect"
              type="text"
              value={suspectInfo}
              onChange={(e) => setSuspectInfo(e.target.value)}
              className={inputCls}
              placeholder="IPs, domains, beneficiary IBANs, phone numbers"
            />
          </div>

          <div>
            <label htmlFor="cmp-narrative" className={labelCls}>
              Chronological Narrative *
            </label>
            <textarea
              id="cmp-narrative"
              rows={3}
              required
              value={narrative}
              onChange={(e) => setNarrative(e.target.value)}
              className={inputCls}
              placeholder="Describe sequence of events..."
            />
          </div>

          <div>
            <p className={labelCls}>Link Transactions ({selectedTxIds.length})</p>
            <div className="mt-1 max-h-28 overflow-y-auto rounded border border-slate-200 p-2 space-y-1 text-xs dark:border-slate-700 dark:bg-slate-950/60">
              {transactions.length === 0 ? (
                <p className="text-slate-400">No transactions available to link.</p>
              ) : (
                transactions.map((t) => (
                  <label key={t.id} className="flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-300">
                    <input
                      type="checkbox"
                      checked={selectedTxIds.includes(t.id)}
                      onChange={(e) =>
                        setSelectedTxIds((prev) => (e.target.checked ? [...prev, t.id] : prev.filter((id) => id !== t.id)))
                      }
                    />
                    <span className="font-mono">{t.reference_code}</span> · {t.merchant} ({formatMoney(t.amount)})
                  </label>
                ))
              )}
            </div>
          </div>

          <div>
            <p className={labelCls}>Link Evidence Vault Items ({selectedEvIds.length})</p>
            <div className="mt-1 max-h-24 overflow-y-auto rounded border border-slate-200 p-2 space-y-1 text-xs dark:border-slate-700 dark:bg-slate-950/60">
              {evidence.length === 0 ? (
                <p className="text-slate-400">No evidence vault artifacts available.</p>
              ) : (
                evidence.map((ev) => (
                  <label key={ev.id} className="flex items-center gap-2 cursor-pointer text-slate-700 dark:text-slate-300">
                    <input
                      type="checkbox"
                      checked={selectedEvIds.includes(ev.id)}
                      onChange={(e) =>
                        setSelectedEvIds((prev) => (e.target.checked ? [...prev, ev.id] : prev.filter((id) => id !== ev.id)))
                      }
                    />
                    <span>{ev.title}</span>
                  </label>
                ))
              )}
            </div>
          </div>

          <button
            type="submit"
            disabled={busy}
            className="w-full rounded-md bg-blue-700 px-4 py-2.5 text-sm font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400"
          >
            {busy ? 'Saving...' : 'Save Complaint Draft'}
          </button>
        </form>

        <div className="space-y-4 lg:col-span-7">
          {loading ? (
            <LoadingState message="Loading complaint case files..." />
          ) : items.length === 0 ? (
            <EmptyState
              title="No cybercrime complaint drafts yet"
              description="Fill out the form on the left to create a case draft and generate a formal submission dossier."
            />
          ) : (
            items.map((c) => (
              <div
                key={c.id}
                className="rounded-lg border border-slate-200 bg-white p-5 space-y-3 dark:border-slate-800 dark:bg-slate-900"
              >
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs text-slate-500 dark:text-slate-400">{c.case_number}</span>
                      <StatusBadge status={c.status} />
                      <span className="font-mono text-xs text-slate-600 dark:text-slate-300">
                        Loss {formatMoney(c.amount_lost, c.currency)}
                      </span>
                    </div>
                    <h3 className="mt-1.5 text-base font-semibold text-slate-900 dark:text-slate-100">{c.title}</h3>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      {c.incident_type} · Updated {formatDateTime(c.updated_at)}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => void openDossier(c.id)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
                  >
                    <FileText className="h-3.5 w-3.5" />
                    Generate Dossier
                  </button>
                </div>
                <p className="text-sm text-slate-700 dark:text-slate-300">{c.narrative}</p>
                {c.investigator_notes && (
                  <p className="rounded bg-slate-50 px-3 py-2 text-xs text-slate-700 dark:bg-slate-800/70 dark:text-slate-300">
                    <strong>Investigator Notes:</strong> {c.investigator_notes}
                  </p>
                )}
              </div>
            ))
          )}
        </div>
      </div>

      {dossier && (
        <div className="rounded-lg border border-slate-300 bg-white p-6 dark:border-slate-700 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4 no-print dark:border-slate-800">
            <h2 className="text-base font-bold text-slate-900 dark:text-slate-100">
              Generated Dossier Preview: {dossier.caseNumber}
            </h2>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => window.print()}
                className="inline-flex items-center gap-1.5 rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                <Printer className="h-3.5 w-3.5" />
                Print / Save PDF
              </button>
              <button
                type="button"
                onClick={downloadDossierTxt}
                className="inline-flex items-center gap-1.5 rounded bg-blue-700 px-3 py-1.5 text-xs font-medium text-white hover:bg-blue-800"
              >
                <Download className="h-3.5 w-3.5" />
                Download .TXT
              </button>
              <button
                type="button"
                onClick={() => setDossier(null)}
                aria-label="Close dossier preview"
                className="inline-flex items-center gap-1 rounded border border-slate-200 px-2.5 py-1.5 text-xs text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                <X className="h-3.5 w-3.5" />
                Close
              </button>
            </div>
          </div>
          <pre className="mt-4 whitespace-pre-wrap font-mono text-xs leading-relaxed text-slate-800 dark:text-slate-200">
            {dossier.documentText}
          </pre>
        </div>
      )}
    </div>
  );
}

export function AiAssistantPage() {
  const [messages, setMessages] = useState<AssistantMessageRecord[]>([]);
  const [geminiConfigured, setGeminiConfigured] = useState(true);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [input, setInput] = useState('');
  const [includeContext, setIncludeContext] = useState(true);
  const [busy, setBusy] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [providerNotice, setProviderNotice] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);
  const messagesEndRef = useRef<HTMLDivElement | null>(null);

  const load = useCallback(async () => {
    setLoadingHistory(true);
    setError(null);
    try {
      const res = await apiRequest<{ items: AssistantMessageRecord[]; geminiConfigured: boolean }>('/api/assistant');
      setMessages(res.items);
      setGeminiConfigured(res.geminiConfigured);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load assistant history.');
    } finally {
      setLoadingHistory(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, busy]);

  async function submitPrompt(promptText: string) {
    const trimmed = promptText.trim();
    if (!trimmed || busy) return;

    setBusy(true);
    setError(null);
    setProviderNotice(null);

    try {
      const res = await apiRequest<{
        reply: string;
        modelUsed: string;
        fallbackUsed?: boolean;
        providerError?: string | null;
        userMessage: AssistantMessageRecord;
        assistantMessage: AssistantMessageRecord;
      }>('/api/assistant', {
        method: 'POST',
        body: JSON.stringify({ message: trimmed, includeWorkspaceContext: includeContext })
      });

      if (!res.assistantMessage?.content?.trim()) {
        throw new Error('Assistant returned an empty response. Your prompt has been preserved.');
      }

      setMessages((prev) => [...prev, res.userMessage, res.assistantMessage]);
      setInput('');

      if (res.fallbackUsed && res.providerError) {
        setProviderNotice(
          `Gemini AI unavailable (${res.providerError}). Showing a deterministic rule-based summary from your authorized workspace records instead.`
        );
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Assistant request failed.');
    } finally {
      setBusy(false);
    }
  }

  async function sendMessage(e: FormEvent) {
    e.preventDefault();
    await submitPrompt(input);
  }

  async function clearHistory() {
    setClearing(true);
    setError(null);
    try {
      await apiRequest('/api/assistant', { method: 'DELETE' });
      setConfirmClear(false);
      setProviderNotice(null);
      setMessages([]);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to clear conversation history.');
    } finally {
      setClearing(false);
    }
  }

  const starterPrompts = [
    'Summarize my open alerts and highest-risk transactions',
    'What evidence artifacts should I attach to a cybercrime dossier?',
    'Review device trust and impossible-travel flags in my workspace'
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Fraud Investigation AI Assistant"
        subtitle="Multi-turn guidance backed server-side by Gemini with persisted conversation history and an authorized deterministic fallback when Gemini is unavailable."
        actions={
          messages.length > 0 ? (
            <button
              type="button"
              onClick={() => setConfirmClear(true)}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Clear Conversation
            </button>
          ) : undefined
        }
      />

      {!geminiConfigured && (
        <NoticeBanner
          variant="warning"
          message="Server notice: GEMINI_API_KEY is not configured in environment secrets. Prompts use the clearly labeled deterministic workspace summary fallback."
        />
      )}

      {providerNotice && (
        <NoticeBanner variant="warning" message={providerNotice} onDismiss={() => setProviderNotice(null)} />
      )}

      {error && <ErrorBanner message={error} onRetry={() => void load()} onDismiss={() => setError(null)} />}

      <div className="flex flex-col rounded-lg border border-slate-200 bg-white h-[560px] dark:border-slate-800 dark:bg-slate-900">
        <div className="flex-1 overflow-y-auto p-6 space-y-4">
          {loadingHistory ? (
            <LoadingState message="Loading conversation history..." />
          ) : messages.length === 0 && !busy ? (
            <div className="flex h-full flex-col items-center justify-center text-center">
              <Bot className="h-10 w-10 text-slate-400 dark:text-slate-500" />
              <p className="mt-3 text-sm font-semibold text-slate-900 dark:text-slate-100">
                Ask an investigation or cybercrime preparation question
              </p>
              <p className="mt-1 max-w-md text-xs text-slate-500 dark:text-slate-400">
                Select a starter prompt below or type your own question. Your authorized alerts and transactions can be included as context.
              </p>
              <div className="mt-4 flex flex-wrap justify-center gap-2 max-w-xl">
                {starterPrompts.map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => void submitPrompt(p)}
                    className="rounded-md border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                  >
                    {p}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <>
              {messages.map((m) => {
                const isFallback =
                  m.model_used.toLowerCase().includes('fallback') || m.model_used.toLowerCase().includes('deterministic');
                return (
                  <div
                    key={m.id}
                    className={`max-w-3xl rounded-lg border px-4 py-3 text-sm leading-relaxed ${
                      m.role === 'user'
                        ? 'ml-auto border-blue-200 bg-blue-50 text-slate-900 dark:border-blue-800 dark:bg-blue-950/60 dark:text-slate-100'
                        : isFallback
                          ? 'mr-auto border-amber-200 bg-amber-50/60 text-slate-800 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-slate-100'
                          : 'mr-auto border-slate-200 bg-slate-50 text-slate-800 dark:border-slate-700 dark:bg-slate-800/70 dark:text-slate-100'
                    }`}
                  >
                    <p className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {m.role === 'user'
                        ? 'You'
                        : isFallback
                          ? 'Deterministic Fallback (Rule-Based · Not Gemini/AI)'
                          : `Gemini AI (${m.model_used})`}{' '}
                      · {formatDateTime(m.created_at)}
                    </p>
                    <div className="mt-1 whitespace-pre-wrap">{m.content}</div>
                  </div>
                );
              })}

              {busy && (
                <div className="mr-auto max-w-md rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-sm text-slate-600 dark:border-slate-700 dark:bg-slate-800/70 dark:text-slate-300">
                  <p className="font-mono text-[11px] text-slate-400">Investigation Assistant</p>
                  <p className="mt-1">Analyzing authorized workspace records...</p>
                </div>
              )}
              <div ref={messagesEndRef} />
            </>
          )}
        </div>

        <form onSubmit={sendMessage} className="border-t border-slate-200 p-4 space-y-3 dark:border-slate-800">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600 dark:text-slate-300">
            <label htmlFor="assistant-include-ctx" className="inline-flex items-center gap-2 cursor-pointer">
              <input
                id="assistant-include-ctx"
                type="checkbox"
                checked={includeContext}
                onChange={(e) => setIncludeContext(e.target.checked)}
              />
              Include my authorized alerts, transactions &amp; evidence snapshot as context
            </label>
          </div>
          <div className="flex gap-2">
            <input
              type="text"
              aria-label="Investigation prompt"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              disabled={busy}
              placeholder="Ask about fraud indicators, evidence preservation, or incident triage..."
              className="flex-1 rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none disabled:bg-slate-50 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:disabled:bg-slate-900"
            />
            <button
              type="submit"
              disabled={busy || !input.trim()}
              className="inline-flex items-center gap-1.5 rounded-md bg-blue-700 px-4 py-2 text-sm font-semibold text-white hover:bg-blue-800 disabled:bg-blue-400"
            >
              <Send className="h-4 w-4" />
              {busy ? 'Analyzing...' : 'Send'}
            </button>
          </div>
        </form>
      </div>

      <ConfirmDialog
        open={confirmClear}
        title="Clear Assistant History?"
        description="Delete all persisted assistant messages for your account?"
        confirmLabel="Clear History"
        busy={clearing}
        onConfirm={() => void clearHistory()}
        onCancel={() => setConfirmClear(false)}
      />
    </div>
  );
}
