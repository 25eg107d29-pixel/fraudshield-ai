import { ArrowRight, CheckCircle2, Download, FileWarning, Lock, Network, Shield, ShieldAlert } from 'lucide-react';
import { useEffect, useState, type FormEvent } from 'react';
import { apiRequest, getDefaultConsoleRoute } from '../lib/api.ts';
import type { AuthUser, PageRoute, RuntimeCapabilities } from '../types.ts';

interface PublicPagesProps {
  page: PageRoute;
  user: AuthUser | null;
  onNavigate: (page: PageRoute) => void;
}

const MYSQL_REFERENCE_DDL = `-- FraudShield AI — Reference MySQL 8 Schema (Target Enterprise Deployment)
-- Note: Live AI Studio backend connects to Supabase PostgreSQL (dedicated schema: fraudshield).
CREATE DATABASE IF NOT EXISTS fraudshield CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE fraudshield;

CREATE TABLE users (
  id CHAR(36) PRIMARY KEY,
  email VARCHAR(255) NOT NULL UNIQUE,
  name VARCHAR(255) NOT NULL,
  role ENUM('USER','INVESTIGATOR','ADMIN','SUPER_ADMIN') NOT NULL DEFAULT 'USER',
  password_hash VARCHAR(255) NOT NULL,
  status ENUM('ACTIVE','SUSPENDED') NOT NULL DEFAULT 'ACTIVE',
  mfa_enabled TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME(3) NOT NULL
);

CREATE TABLE transactions (
  id CHAR(36) PRIMARY KEY,
  user_id CHAR(36) NOT NULL,
  reference_code VARCHAR(64) NOT NULL UNIQUE,
  merchant VARCHAR(255) NOT NULL,
  amount DECIMAL(14,2) NOT NULL,
  currency CHAR(3) NOT NULL DEFAULT 'USD',
  tx_type VARCHAR(64) NOT NULL,
  risk_score INT NOT NULL,
  risk_level VARCHAR(16) NOT NULL,
  status VARCHAR(32) NOT NULL,
  occurred_at DATETIME(3) NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE evidence_items (
  id CHAR(36) PRIMARY KEY,
  user_id CHAR(36) NOT NULL,
  file_name VARCHAR(255) NOT NULL,
  sha256_hash CHAR(64) NOT NULL,
  entropy_score DECIMAL(4,2) NOT NULL,
  integrity_status VARCHAR(32) NOT NULL,
  created_at DATETIME(3) NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id)
);`;

const inputCls =
  'mt-1 w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-blue-600 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100 dark:placeholder:text-slate-500 dark:focus:border-blue-500';

export function PublicPages({ page, user, onNavigate }: PublicPagesProps) {
  const [capabilities, setCapabilities] = useState<RuntimeCapabilities | null>(null);
  const [heroImgError, setHeroImgError] = useState(false);
  const [vaultImgError, setVaultImgError] = useState(false);
  const [analystImgError, setAnalystImgError] = useState(false);

  const [cName, setCName] = useState('');
  const [cEmail, setCEmail] = useState('');
  const [cOrg, setCOrg] = useState('');
  const [cSubject, setCSubject] = useState('');
  const [cMessage, setCMessage] = useState('');
  const [cBusy, setCBusy] = useState(false);
  const [cStatus, setCStatus] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    if (page === 'security-architecture' || page === 'ai-technology') {
      apiRequest<{ runtime: RuntimeCapabilities }>('/api/system/capabilities')
        .then((d) => setCapabilities(d.runtime))
        .catch(() => setCapabilities(null));
    }
  }, [page]);

  async function handleContactSubmit(e: FormEvent) {
    e.preventDefault();
    setCBusy(true);
    setCStatus(null);
    try {
      const res = await apiRequest<{ message: string }>('/api/contact', {
        method: 'POST',
        body: JSON.stringify({
          name: cName,
          email: cEmail,
          organization: cOrg,
          subject: cSubject,
          message: cMessage
        })
      });
      setCStatus({ type: 'ok', text: res.message });
      setCName('');
      setCEmail('');
      setCOrg('');
      setCSubject('');
      setCMessage('');
    } catch (err) {
      setCStatus({ type: 'err', text: err instanceof Error ? err.message : 'Unable to send message.' });
    } finally {
      setCBusy(false);
    }
  }

  function downloadMysqlSchema() {
    const blob = new Blob([MYSQL_REFERENCE_DDL], { type: 'text/sql;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'fraudshield-mysql8-reference.sql';
    a.click();
    URL.revokeObjectURL(url);
  }

  if (page === 'home') {
    return (
      <div>
        <section className="border-b border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="mx-auto grid max-w-7xl grid-cols-1 items-stretch gap-10 px-6 py-16 lg:grid-cols-12 lg:py-20">
            <div className="flex flex-col justify-center lg:col-span-6">
              <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
                Financial Fraud Operations · Static Evidence Custody · Incident Response
              </p>
              <h1 className="mt-4 text-4xl font-bold tracking-tight text-slate-900 sm:text-5xl leading-[1.1] dark:text-white">
                Detect financial anomalies, preserve evidence, and coordinate investigations.
              </h1>
              <p className="mt-5 max-w-xl text-base leading-relaxed text-slate-600 dark:text-slate-300">
                FraudShield AI unifies deterministic transaction rule scoring, URL/SMS/email threat inspection, SHA-256 static evidence custody, relationship graphs, and cybercrime dossier generation in one role-controlled workspace.
              </p>

              <div className="mt-8 flex flex-wrap items-center gap-4">
                <button
                  type="button"
                  onClick={() => onNavigate(user ? getDefaultConsoleRoute(user.role) : 'login')}
                  className="inline-flex items-center gap-2 rounded-md bg-blue-700 px-5 py-3 text-sm font-semibold text-white hover:bg-blue-800 transition-colors whitespace-nowrap dark:bg-blue-600 dark:hover:bg-blue-700"
                >
                  {user ? 'Open Operations Console' : 'Sign In to Demo Console'}
                  <ArrowRight className="h-4 w-4" />
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('security-architecture')}
                  className="rounded-md border border-slate-300 bg-white px-5 py-3 text-sm font-medium text-slate-700 hover:bg-slate-50 transition-colors whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  Inspect Architecture
                </button>
              </div>
            </div>

            <div className="lg:col-span-6">
              <div className="h-full min-h-[300px] overflow-hidden rounded-lg border border-slate-200 bg-slate-900 dark:border-slate-800">
                {!heroImgError ? (
                  <img
                    src="/src/assets/images/hero_fraud_operations_1797231940438.jpg"
                    alt="FraudShield AI financial threat monitoring operations room"
                    referrerPolicy="no-referrer"
                    onError={() => setHeroImgError(true)}
                    className="h-full w-full object-cover"
                  />
                ) : (
                  <div className="flex h-full min-h-[300px] flex-col items-center justify-center p-8 text-center text-slate-200">
                    <Shield className="h-12 w-12 text-blue-400" />
                    <p className="mt-3 font-display text-lg font-semibold">Financial Operations Console</p>
                    <p className="mt-1 text-sm text-slate-400">Deterministic Risk Rules · Static Vault · Case Dossiers</p>
                  </div>
                )}
              </div>
            </div>
          </div>

          <div className="border-t border-slate-200 bg-slate-50 dark:border-slate-800 dark:bg-slate-950/60">
            <div className="mx-auto grid max-w-7xl grid-cols-1 divide-y divide-slate-200 dark:divide-slate-800 sm:grid-cols-2 sm:divide-y-0 sm:divide-x lg:grid-cols-4">
              <div className="px-6 py-6">
                <p className="font-mono text-xs font-medium text-slate-500 dark:text-slate-400">01 · RISK SCORING</p>
                <p className="mt-1 font-display text-base font-semibold text-slate-900 dark:text-slate-100">Transparent Rule + AI Engine</p>
                <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">Weighted deterministic thresholds paired with optional server-side Gemini explanations.</p>
              </div>
              <div className="px-6 py-6">
                <p className="font-mono text-xs font-medium text-slate-500 dark:text-slate-400">02 · EVIDENCE CUSTODY</p>
                <p className="mt-1 font-display text-base font-semibold text-slate-900 dark:text-slate-100">Static SHA-256 Inspection</p>
                <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">Uploaded artifacts are hashed, entropy-checked, and never executed on the server.</p>
              </div>
              <div className="px-6 py-6">
                <p className="font-mono text-xs font-medium text-slate-500 dark:text-slate-400">03 · GRAPH &amp; GEO</p>
                <p className="mt-1 font-display text-base font-semibold text-slate-900 dark:text-slate-100">Entity &amp; Velocity Mapping</p>
                <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">Connects accounts, devices, IPs, and impossible-travel events from live SQLite records.</p>
              </div>
              <div className="px-6 py-6">
                <p className="font-mono text-xs font-medium text-slate-500 dark:text-slate-400">04 · GOVERNANCE</p>
                <p className="mt-1 font-display text-base font-semibold text-slate-900 dark:text-slate-100">4-Role RBAC &amp; Audit Trail</p>
                <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">Dedicated User, Investigator, Admin, and Super-Admin consoles with confirmation gates.</p>
              </div>
            </div>
          </div>
        </section>

        <section className="mx-auto max-w-7xl px-6 py-16">
          <div className="max-w-2xl">
            <h2 className="text-3xl font-bold tracking-tight text-slate-900 dark:text-white">Built for verifiable fraud operations</h2>
            <p className="mt-3 text-base text-slate-600 dark:text-slate-400">
              Every risk indicator, alert escalation, containment rule, and complaint dossier traces back to persisted SQL records and explicit audit trails.
            </p>
          </div>

          <div className="mt-10 grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="rounded-lg border border-slate-200 bg-white p-8 lg:col-span-7 dark:border-slate-800 dark:bg-slate-900">
              <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Transaction &amp; Threat Workspace</p>
              <h3 className="mt-2 text-xl font-semibold text-slate-900 dark:text-slate-100">Full lifecycle from detection to dossier export</h3>
              <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                Create, filter, sort, export, and re-analyze transactions; inspect URLs, SMS smishing lures, and email headers without triggering outbound SSRF requests; and assemble print-ready cybercrime dossiers linking SHA-256 evidence artifacts.
              </p>
              <div className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-2 text-sm text-slate-700 dark:text-slate-300">
                <div className="flex items-start gap-2.5">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-blue-700 dark:text-blue-400" />
                  <span>All dashboard KPIs computed directly from SQLite tables</span>
                </div>
                <div className="flex items-start gap-2.5">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-blue-700 dark:text-blue-400" />
                  <span>Protective actions require explicit user confirmation</span>
                </div>
                <div className="flex items-start gap-2.5">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-blue-700 dark:text-blue-400" />
                  <span>Express firewall middleware enforces IP &amp; pattern rules</span>
                </div>
                <div className="flex items-start gap-2.5">
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-blue-700 dark:text-blue-400" />
                  <span>Risk scores explicitly framed as assessments, not proof</span>
                </div>
              </div>
            </div>

            <div className="rounded-lg border border-slate-200 bg-white p-8 lg:col-span-5 flex flex-col justify-between dark:border-slate-800 dark:bg-slate-900">
              <div>
                <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Preview Access</p>
                <h3 className="mt-2 text-xl font-semibold text-slate-900 dark:text-slate-100">Explore all four role consoles</h3>
                <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
                  Register your own account or use clearly labeled synthetic demo role credentials on the Sign In screen to inspect User, Investigator, Admin, and Super-Admin workflows.
                </p>
              </div>
              <div className="mt-6 flex flex-wrap gap-3">
                <button
                  type="button"
                  onClick={() => onNavigate('login')}
                  className="rounded-md bg-slate-900 px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 whitespace-nowrap dark:bg-slate-100 dark:text-slate-900 dark:hover:bg-white"
                >
                  Go to Sign In
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('register')}
                  className="rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
                >
                  Register Account
                </button>
              </div>
            </div>
          </div>
        </section>
      </div>
    );
  }

  if (page === 'about') {
    return (
      <section className="mx-auto max-w-6xl px-6 py-16">
        <div className="grid grid-cols-1 items-center gap-12 lg:grid-cols-12">
          <div className="lg:col-span-7">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">About FraudShield AI</p>
            <h1 className="mt-3 text-4xl font-bold tracking-tight text-slate-900 dark:text-white">
              Evidence-first financial crime defense without black-box claims.
            </h1>
            <p className="mt-5 text-base leading-relaxed text-slate-600 dark:text-slate-300">
              Financial fraud investigations fail when analysts cannot explain why an alert fired or when evidence lacks cryptographic integrity. FraudShield AI is designed around transparent scoring rules, human-in-the-loop confirmation, and verifiable audit records.
            </p>
            <div className="mt-8 space-y-4 border-t border-slate-200 pt-6 dark:border-slate-800">
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Assessments, Never Verdicts</h2>
                <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
                  Every risk score (0–100) indicates statistical or rule-based anomaly weight to prioritize review—never legal proof of criminal intent.
                </p>
              </div>
              <div>
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Safe Static Handling</h2>
                <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
                  Suspicious URLs and uploaded attachments are inspected statically in memory for headers, magic bytes, entropy, and string IOCs rather than executed or probed blindly.
                </p>
              </div>
            </div>
          </div>

          <div className="lg:col-span-5">
            <div className="overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
              {!analystImgError ? (
                <img
                  src="/src/assets/images/avatar_lead_analyst_1797231939171.jpg"
                  alt="Senior financial fraud investigation lead portrait"
                  referrerPolicy="no-referrer"
                  onError={() => setAnalystImgError(true)}
                  className="aspect-square w-full object-cover"
                />
              ) : (
                <div className="flex aspect-square items-center justify-center bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400">
                  Investigation Leadership
                </div>
              )}
              <div className="border-t border-slate-200 p-5 dark:border-slate-800">
                <p className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">Elena Vance · Synthetic Demo Lead</p>
                <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">Financial Crimes Unit · Role-Based Investigation Workflow</p>
              </div>
            </div>
          </div>
        </div>
      </section>
    );
  }

  if (page === 'features') {
    const modules = [
      { title: '01. Transaction Ledger & Rule Scoring', desc: 'Full CRUD, CSV export, multi-factor search/sort/pagination, archive lifecycle, and deterministic risk re-evaluation.' },
      { title: '02. Multi-Channel Threat Scanners', desc: 'Dedicated static analyzers for financial transactions, URLs (IDN/typosquatting/TLD), SMS smishing, and Email BEC/SPF/DKIM headers.' },
      { title: '03. Static Evidence Vault', desc: 'In-memory SHA-256 hashing, magic-byte signature verification, Shannon entropy scoring, and safe IOC string extraction.' },
      { title: '04. Location & Device Monitoring', desc: 'Haversine impossible-travel velocity computation alongside device trust states (Trusted, Unverified, Quarantined, Revoked).' },
      { title: '05. Behavioral & Graph Intelligence', desc: 'Baseline spend deviation (z-score outliers), 24h UTC distribution, and interactive SVG entity relationship graph.' },
      { title: '06. Cybercrime Dossiers & Incident Response', desc: 'Generate structured printable/downloadable report dossiers and execute confirmed containment playbooks with full audit logs.' }
    ];
    return (
      <section className="mx-auto max-w-7xl px-6 py-16">
        <div className="max-w-2xl">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Platform Capabilities</p>
          <h1 className="mt-3 text-4xl font-bold tracking-tight text-slate-900 dark:text-white">Every operational module connected to live persistence.</h1>
          <p className="mt-4 text-base text-slate-600 dark:text-slate-300">
            Designed for retail account holders, financial crime investigators, platform admins, and security governance teams.
          </p>
        </div>

        <div className="mt-12 grid grid-cols-1 gap-6 md:grid-cols-2 lg:grid-cols-3">
          {modules.map((m) => (
            <div key={m.title} className="rounded-lg border border-slate-200 bg-white p-6 dark:border-slate-800 dark:bg-slate-900">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">{m.title}</h2>
              <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-400">{m.desc}</p>
            </div>
          ))}
        </div>
      </section>
    );
  }

  if (page === 'how-it-works') {
    const steps = [
      { n: '01', title: 'Ingest & Calibrate', body: 'Transactions, URLs, messages, devices, and files enter through validated REST endpoints backed by SQLite relational tables and configurable Super-Admin thresholds.' },
      { n: '02', title: 'Deterministic Rules + Optional AI', body: 'Every event is evaluated immediately by transparent weighted rules. Analysts may optionally invoke server-side Gemini AI for deeper narrative reasoning.' },
      { n: '03', title: 'Investigate Relationships', body: 'High-risk items trigger alerts, populate the Entity Relationship Graph, and compute travel velocity across recent location checkpoints.' },
      { n: '04', title: 'Confirm Containment & Export Dossier', body: 'Investigators confirm protective actions (quarantine device, block IP in Express firewall) and compile SHA-256-backed cybercrime report drafts.' }
    ];
    return (
      <section className="mx-auto max-w-5xl px-6 py-16">
        <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Operational Workflow</p>
        <h1 className="mt-3 text-4xl font-bold tracking-tight text-slate-900 dark:text-white">How FraudShield AI operates end to end.</h1>
        <div className="mt-12 space-y-6">
          {steps.map((s) => (
            <div key={s.n} className="grid grid-cols-1 gap-4 rounded-lg border border-slate-200 bg-white p-6 sm:grid-cols-12 dark:border-slate-800 dark:bg-slate-900">
              <div className="font-mono text-2xl font-bold text-blue-700 sm:col-span-2 dark:text-blue-400">{s.n}</div>
              <div className="sm:col-span-10">
                <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">{s.title}</h2>
                <p className="mt-2 text-sm leading-relaxed text-slate-600 dark:text-slate-400">{s.body}</p>
              </div>
            </div>
          ))}
        </div>
      </section>
    );
  }

  if (page === 'ai-technology') {
    return (
      <section className="mx-auto max-w-6xl px-6 py-16">
        <p className="text-xs font-medium text-slate-500 dark:text-slate-400">AI &amp; Rule Transparency</p>
        <h1 className="mt-3 text-4xl font-bold tracking-tight text-slate-900 dark:text-white">
          Deterministic rules first, server-side Gemini AI when requested.
        </h1>
        <p className="mt-4 max-w-3xl text-base leading-relaxed text-slate-600 dark:text-slate-300">
          FraudShield AI strictly separates deterministic rule scoring from generative AI assessment—and never claims an unsupported external Python ML service is running when none exists in this runtime.
        </p>

        <div className="mt-10 grid grid-cols-1 gap-6 md:grid-cols-2">
          <div className="rounded-lg border border-slate-200 bg-white p-7 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center gap-3">
              <ShieldAlert className="h-5 w-5 text-blue-700 dark:text-blue-400" />
              <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">Deterministic Rule Engine (Always Active)</h2>
            </div>
            <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
              Evaluates amount thresholds, $9,000–$9,999 structuring proximity, payment rail irreversibility, compromised/unverified devices, 24h velocity spikes, off-hour UTC activity, and firewall IP blocklist hits using live Super-Admin calibrated values in SQLite.
            </p>
          </div>

          <div className="rounded-lg border border-slate-200 bg-white p-7 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center gap-3">
              <Network className="h-5 w-5 text-blue-700 dark:text-blue-400" />
              <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">Server-Side Gemini AI (Optional Deep Analysis)</h2>
            </div>
            <p className="mt-3 text-sm leading-relaxed text-slate-600 dark:text-slate-400">
              When toggled on Scanners or invoked in the Investigation Assistant, Express attempts <span className="font-mono text-xs">gemini-4-hydrogen</span> server-side using <span className="font-mono text-xs">GEMINI_API_KEY</span>. If the upstream API is unavailable or restricted, FraudShield falls back cleanly to a clearly labeled deterministic rule summary.
            </p>
            {capabilities && (
              <p className="mt-4 font-mono text-xs text-slate-700 dark:text-slate-300">
                Current Runtime Gemini Status: {capabilities.geminiConfigured ? 'Configured on Server (with Deterministic Fallback)' : 'Not Configured (Deterministic Engine Active)'}
              </p>
            )}
          </div>
        </div>
      </section>
    );
  }

  if (page === 'security-architecture') {
    return (
      <section className="mx-auto max-w-6xl px-6 py-16">
        <div className="grid grid-cols-1 items-center gap-10 lg:grid-cols-12">
          <div className="lg:col-span-7">
            <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Security Architecture &amp; Runtime Honesty</p>
            <h1 className="mt-3 text-4xl font-bold tracking-tight text-slate-900 dark:text-white">
              Defense-in-depth tailored cleanly to the verified runtime.
            </h1>
            <p className="mt-4 text-base leading-relaxed text-slate-600 dark:text-slate-300">
              We preserve your requested enterprise topology as our deployment target while accurately disclosing the live components running inside this Node.js AI Studio container.
            </p>
            <div className="mt-6">
              <button
                type="button"
                onClick={downloadMysqlSchema}
                className="inline-flex items-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
              >
                <Download className="h-4 w-4" />
                Download Reference MySQL 8 DDL (.sql)
              </button>
            </div>
          </div>

          <div className="lg:col-span-5">
            <div className="overflow-hidden rounded-lg border border-slate-200 bg-slate-900 dark:border-slate-800">
              {!vaultImgError ? (
                <img
                  src="/src/assets/images/arch_security_vault_1797231942018.jpg"
                  alt="Isometric multi-layered digital security vault architecture"
                  referrerPolicy="no-referrer"
                  onError={() => setVaultImgError(true)}
                  className="aspect-[4/3] w-full object-cover"
                />
              ) : (
                <div className="flex aspect-[4/3] items-center justify-center text-slate-300">
                  <Lock className="h-10 w-10" />
                </div>
              )}
            </div>
          </div>
        </div>

        <div className="mt-12 overflow-hidden rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="border-b border-slate-200 px-6 py-4 dark:border-slate-800">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Live Runtime Mapping vs. Target Production Stack</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-300">
                <tr>
                  <th className="px-6 py-3">Layer</th>
                  <th className="px-6 py-3">Target Reference Stack</th>
                  <th className="px-6 py-3">Live AI Studio Runtime</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                <tr>
                  <td className="px-6 py-4 font-medium text-slate-900 dark:text-slate-100">Frontend SPA</td>
                  <td className="px-6 py-4 text-slate-600 dark:text-slate-400">React 19 + TypeScript + Tailwind</td>
                  <td className="px-6 py-4 text-emerald-700 font-medium dark:text-emerald-400">Supported &amp; Running (Vite 8 + React 19)</td>
                </tr>
                <tr>
                  <td className="px-6 py-4 font-medium text-slate-900 dark:text-slate-100">Backend API</td>
                  <td className="px-6 py-4 text-slate-600 dark:text-slate-400">Java 21 Spring Boot REST API</td>
                  <td className="px-6 py-4 text-slate-700 dark:text-slate-300">{capabilities?.apiServer || 'Node.js 22 Express REST API (JDK absent in container)'}</td>
                </tr>
                <tr>
                  <td className="px-6 py-4 font-medium text-slate-900 dark:text-slate-100">Relational Database</td>
                  <td className="px-6 py-4 text-slate-600 dark:text-slate-400">MySQL 8 Server</td>
                  <td className="px-6 py-4 text-slate-700 dark:text-slate-300">{capabilities?.database || 'Supabase PostgreSQL (dedicated schema: fraudshield; MySQL 8 daemon absent)'}</td>
                </tr>
                <tr>
                  <td className="px-6 py-4 font-medium text-slate-900 dark:text-slate-100">Scoring / AI</td>
                  <td className="px-6 py-4 text-slate-600 dark:text-slate-400">Python FastAPI ML Service</td>
                  <td className="px-6 py-4 text-slate-700 dark:text-slate-300">{capabilities?.mlEngine || 'Deterministic Rule Engine + Server-Side Gemini AI (no FastAPI)'}</td>
                </tr>
                <tr>
                  <td className="px-6 py-4 font-medium text-slate-900 dark:text-slate-100">Firewall / Edge</td>
                  <td className="px-6 py-4 text-slate-600 dark:text-slate-400">Docker + Nginx / ModSecurity WAF</td>
                  <td className="px-6 py-4 text-slate-700 dark:text-slate-300">{capabilities?.firewallLayer || 'Express Application-Layer Middleware (no Docker/Nginx proxy)'}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>
    );
  }

  if (page === 'privacy') {
    return (
      <section className="mx-auto max-w-4xl px-6 py-16">
        <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Privacy Policy</p>
        <h1 className="mt-3 text-3xl font-bold text-slate-900 dark:text-white">Data Handling, Evidence Custody &amp; Privacy</h1>
        <div className="mt-8 space-y-6 rounded-lg border border-slate-200 bg-white p-8 text-sm leading-relaxed text-slate-700 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">1. Relational Persistence</h2>
            <p className="mt-1">Account profiles, transactions, alerts, evidence metadata, and audit logs are stored in a dedicated PostgreSQL schema (`fraudshield`). Passwords are salted and hashed with Node `scrypt`.</p>
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">2. In-Memory Session Tokens</h2>
            <p className="mt-1">Bearer session tokens are held exclusively in client memory during active browsing and are never stored in browser `localStorage` or `sessionStorage`.</p>
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">3. Static Evidence Analysis</h2>
            <p className="mt-1">Uploaded evidence files are hashed (SHA-256) and inspected statically in memory. Files are never executed, and URL scanners do not issue outbound SSRF fetches to arbitrary third-party targets.</p>
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">4. Optional Gemini AI Processing</h2>
            <p className="mt-1">When you explicitly invoke AI-assisted scoring or the Investigation Assistant, only the submitted payload or prompt context is sent server-side to the Gemini API; secrets stay strictly on the server.</p>
          </div>
        </div>
      </section>
    );
  }

  if (page === 'terms') {
    return (
      <section className="mx-auto max-w-4xl px-6 py-16">
        <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Terms of Service</p>
        <h1 className="mt-3 text-3xl font-bold text-slate-900 dark:text-white">Operational Terms &amp; Disclaimers</h1>
        <div className="mt-8 space-y-6 rounded-lg border border-slate-200 bg-white p-8 text-sm leading-relaxed text-slate-700 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">1. Decision Support Only</h2>
            <p className="mt-1">Risk scores, rule triggers, and AI explanations generated by FraudShield AI are analytical assessments designed to assist human review. They do not constitute legal proof of fraud, guilt, or criminal conduct.</p>
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">2. Cybercrime Dossier Drafts</h2>
            <p className="mt-1">Generated cybercrime complaint dossiers are structured report drafts prepared for the user to review and submit independently to financial institutions or law enforcement agencies. FraudShield AI does not transmit filings automatically to external authorities.</p>
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">3. Synthetic Demo Data Notice</h2>
            <p className="mt-1">Pre-populated sample records labeled `[DEMO DATA]` are synthetic placeholders provided to verify dashboard workflows and role permissions.</p>
          </div>
        </div>
      </section>
    );
  }

  return (
    <section className="mx-auto max-w-5xl px-6 py-16">
      <div className="grid grid-cols-1 gap-10 lg:grid-cols-12">
        <div className="lg:col-span-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">Contact &amp; Inquiries</p>
          <h1 className="mt-3 text-3xl font-bold tracking-tight text-slate-900 dark:text-white">Reach the FraudShield Operations Team</h1>
          <p className="mt-4 text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            Submissions are validated and persisted directly to the SQLite database (`contact_submissions`), where Administrators can triage and update inquiry status.
          </p>
          <div className="mt-6 rounded-lg border border-slate-200 bg-white p-5 text-sm text-slate-700 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300">
            <div className="flex items-start gap-3">
              <FileWarning className="mt-0.5 h-5 w-5 shrink-0 text-blue-700 dark:text-blue-400" />
              <p>For active incident triage or evidence preservation, sign in to use the Incident Response and Cybercrime Dossier tools directly.</p>
            </div>
          </div>
        </div>

        <div className="lg:col-span-7">
          <form onSubmit={handleContactSubmit} className="rounded-lg border border-slate-200 bg-white p-6 sm:p-8 space-y-4 dark:border-slate-800 dark:bg-slate-900">
            {cStatus && (
              <div
                role={cStatus.type === 'err' ? 'alert' : 'status'}
                className={`rounded-md border px-4 py-3 text-sm ${
                  cStatus.type === 'ok'
                    ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900/70 dark:bg-emerald-950/50 dark:text-emerald-200'
                    : 'border-red-200 bg-red-50 text-red-800 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-200'
                }`}
              >
                {cStatus.text}
              </div>
            )}

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="c-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Full Name *</label>
                <input id="c-name" type="text" required value={cName} onChange={(e) => setCName(e.target.value)} className={inputCls} placeholder="Alex Mercer" />
              </div>
              <div>
                <label htmlFor="c-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Work Email *</label>
                <input id="c-email" type="email" required value={cEmail} onChange={(e) => setCEmail(e.target.value)} className={inputCls} placeholder="alex@institution.org" />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="c-org" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Organization</label>
                <input id="c-org" type="text" value={cOrg} onChange={(e) => setCOrg(e.target.value)} className={inputCls} placeholder="Regional Credit Union" />
              </div>
              <div>
                <label htmlFor="c-subject" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Subject *</label>
                <input id="c-subject" type="text" required value={cSubject} onChange={(e) => setCSubject(e.target.value)} className={inputCls} placeholder="Architecture review or compliance request" />
              </div>
            </div>

            <div>
              <label htmlFor="c-message" className="block text-xs font-medium text-slate-700 dark:text-slate-300">Message *</label>
              <textarea id="c-message" rows={4} required value={cMessage} onChange={(e) => setCMessage(e.target.value)} className={inputCls} placeholder="Describe your fraud prevention or compliance workflow requirements..." />
            </div>

            <button
              type="submit"
              disabled={cBusy}
              className="rounded-md bg-blue-700 px-5 py-2.5 text-sm font-medium text-white hover:bg-blue-800 disabled:bg-blue-400 dark:bg-blue-600 dark:hover:bg-blue-700"
            >
              {cBusy ? 'Submitting...' : 'Submit Inquiry'}
            </button>
          </form>
        </div>
      </div>
    </section>
  );
}
