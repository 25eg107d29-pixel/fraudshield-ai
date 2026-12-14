import crypto from 'node:crypto';
import { db } from './db.ts';
import { evaluateTransactionRules } from './rules.ts';
import { hashPassword } from './security.ts';

export const DEMO_ACCOUNTS = [
  {
    id: 'usr-demo-user',
    email: 'analyst.demo@fraudshield.local',
    name: 'Maya Lin (Demo User)',
    role: 'USER' as const,
    department: 'Retail Treasury Account',
    password: 'DemoUser!2026'
  },
  {
    id: 'usr-demo-inv',
    email: 'investigator.demo@fraudshield.local',
    name: 'Elena Vance (Demo Investigator)',
    role: 'INVESTIGATOR' as const,
    department: 'Financial Crimes Unit',
    password: 'DemoInvestigator!2026'
  },
  {
    id: 'usr-demo-admin',
    email: 'admin.demo@fraudshield.local',
    name: 'Marcus Reid (Demo Admin)',
    role: 'ADMIN' as const,
    department: 'Risk Operations Admin',
    password: 'DemoAdmin!2026'
  },
  {
    id: 'usr-demo-super',
    email: 'superadmin.demo@fraudshield.local',
    name: 'Devon Park (Demo Super-Admin)',
    role: 'SUPER_ADMIN' as const,
    department: 'Platform Security Governance',
    password: 'DemoSuperAdmin!2026'
  }
];

export function seedDemoDataIfEmpty(forceReset = false): void {
  const userCount = (db.prepare('SELECT COUNT(*) as cnt FROM users').get() as { cnt: number }).cnt;
  if (userCount > 0 && !forceReset) {
    return;
  }

  const now = new Date();
  const isoAgo = (hours: number) => new Date(now.getTime() - hours * 3600_000).toISOString();

  if (forceReset) {
    db.exec(`
      DELETE FROM assistant_messages;
      DELETE FROM notifications;
      DELETE FROM audit_logs;
      DELETE FROM incidents;
      DELETE FROM security_events;
      DELETE FROM firewall_rules;
      DELETE FROM complaints;
      DELETE FROM evidence_items;
      DELETE FROM location_events;
      DELETE FROM devices;
      DELETE FROM scan_history;
      DELETE FROM alerts;
      DELETE FROM transactions;
      DELETE FROM contact_submissions;
      DELETE FROM password_resets;
      DELETE FROM sessions;
      DELETE FROM users;
      DELETE FROM system_settings;
    `);
  }

  // System settings
  const defaultSettings: Array<[string, string]> = [
    ['highRiskThreshold', '70'],
    ['mediumRiskThreshold', '40'],
    ['largeAmountThreshold', '5000'],
    ['velocityAlertCount', '4'],
    ['rateLimitPerMin', '120'],
    ['demoDataSeeded', 'true']
  ];
  const insertSetting = db.prepare(
    'INSERT OR REPLACE INTO system_settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)'
  );
  for (const [k, v] of defaultSettings) {
    insertSetting.run(k, v, now.toISOString(), 'system-seed');
  }

  // Demo users
  const insertUser = db.prepare(`
    INSERT INTO users (id, email, name, role, department, password_hash, status, mfa_enabled, mfa_backup_code, created_at, last_login_at)
    VALUES (?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?)
  `);
  for (const acc of DEMO_ACCOUNTS) {
    insertUser.run(
      acc.id,
      acc.email,
      acc.name,
      acc.role,
      acc.department,
      hashPassword(acc.password),
      acc.role === 'SUPER_ADMIN' || acc.role === 'ADMIN' ? 1 : 0,
      `FS-${acc.role.slice(0, 3)}-8492`,
      isoAgo(240),
      isoAgo(4)
    );
  }

  // Firewall rules (actively enforced by Express middleware)
  const insertFw = db.prepare(`
    INSERT INTO firewall_rules (id, name, rule_type, pattern, action, enabled, hit_count, created_by, created_at)
    VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)
  `);
  insertFw.run('fw-1', 'Block Known Demo Malicious Relay IP', 'IP_BLOCK', '198.51.100.44', 'BLOCK', 14, 'usr-demo-super', isoAgo(120));
  insertFw.run('fw-2', 'Block SQLi Union Select Probe', 'PATTERN_BLOCK', '(union\\s+select|drop\\s+table|<script>)', 'BLOCK', 9, 'usr-demo-super', isoAgo(96));
  insertFw.run('fw-3', 'API Burst Rate Guard', 'RATE_LIMIT', '120', 'BLOCK', 3, 'usr-demo-super', isoAgo(72));
  insertFw.run('fw-4', 'Log Admin Route Access', 'PATH_PROTECT', '/api/admin', 'LOG', 42, 'usr-demo-admin', isoAgo(48));

  // Devices
  const insertDev = db.prepare(`
    INSERT INTO devices (id, user_id, device_name, device_type, os, browser, fingerprint, ip_address, location, trust_status, risk_score, last_seen_at, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  insertDev.run('dev-1', 'usr-demo-user', 'MacBook Pro 14 (Workstation)', 'Desktop', 'macOS 15.2', 'Chrome 131', 'fp-9b84a1c0e2', '203.0.113.18', 'Seattle, US', 'TRUSTED', 8, isoAgo(1), isoAgo(300));
  insertDev.run('dev-2', 'usr-demo-user', 'iPhone 16 Pro (Primary)', 'Mobile', 'iOS 18.2', 'Safari Mobile', 'fp-33d9f01b4a', '203.0.113.18', 'Seattle, US', 'TRUSTED', 12, isoAgo(3), isoAgo(250));
  insertDev.run('dev-3', 'usr-demo-user', 'Unknown Linux Headless Browser', 'Server/VM', 'Ubuntu 24.04', 'Chromium Headless', 'fp-77e01cc9aa', '198.51.100.44', 'Bucharest, RO', 'QUARANTINED', 91, isoAgo(6), isoAgo(8));
  insertDev.run('dev-4', 'usr-demo-inv', 'Investigator ThinkPad X1', 'Desktop', 'Windows 11 Pro', 'Edge 131', 'fp-51c22da812', '192.0.2.40', 'New York, US', 'TRUSTED', 5, isoAgo(1), isoAgo(200));

  // Location events
  const insertLoc = db.prepare(`
    INSERT INTO location_events (id, user_id, city, country, lat, lng, ip_address, velocity_kmh, impossible_travel, recorded_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  insertLoc.run('loc-1', 'usr-demo-user', 'Seattle', 'United States', 47.6062, -122.3321, '203.0.113.18', 0, 0, isoAgo(24));
  insertLoc.run('loc-2', 'usr-demo-user', 'Portland', 'United States', 45.5152, -122.6784, '203.0.113.22', 235, 0, isoAgo(14));
  insertLoc.run('loc-3', 'usr-demo-user', 'Bucharest', 'Romania', 44.4268, 26.1025, '198.51.100.44', 4480, 1, isoAgo(6));
  insertLoc.run('loc-4', 'usr-demo-user', 'Seattle', 'United States', 47.6062, -122.3321, '203.0.113.18', 4480, 1, isoAgo(2));

  // Synthetic DEMO transactions (scored through deterministic rule engine)
  const demoTxs = [
    {
      id: 'tx-demo-101',
      userId: 'usr-demo-user',
      ref: 'FS-TX-2026-101',
      merchant: '[DEMO DATA] Offshore Crypto-OTC Escrow Desk',
      counterparty: 'otc-bridge-441@anonymous-relay.xyz',
      amount: 14850,
      currency: 'USD',
      txType: 'CRYPTO_BRIDGE',
      channel: 'Web API',
      ip: '198.51.100.44',
      deviceId: 'dev-3',
      city: 'Bucharest',
      country: 'Romania',
      lat: 44.4268,
      lng: 26.1025,
      status: 'FLAGGED',
      hoursAgo: 6,
      notes: 'Synthetic demo high-risk crypto bridge transfer from quarantined device.'
    },
    {
      id: 'tx-demo-102',
      userId: 'usr-demo-user',
      ref: 'FS-TX-2026-102',
      merchant: '[DEMO DATA] Northwind Cloud Infrastructure',
      counterparty: 'billing@northwind-cloud.example',
      amount: 1240,
      currency: 'USD',
      txType: 'CARD_CNP',
      channel: 'Corporate Card',
      ip: '203.0.113.18',
      deviceId: 'dev-1',
      city: 'Seattle',
      country: 'United States',
      lat: 47.6062,
      lng: -122.3321,
      status: 'CLEARED',
      hoursAgo: 18,
      notes: 'Routine monthly cloud infrastructure invoice.'
    },
    {
      id: 'tx-demo-103',
      userId: 'usr-demo-user',
      ref: 'FS-TX-2026-103',
      merchant: '[DEMO DATA] Urgent Supplier Wire Update',
      counterparty: 'IBAN-RO88-DEMO-9921',
      amount: 9650,
      currency: 'USD',
      txType: 'WIRE_INTERNATIONAL',
      channel: 'Treasury Portal',
      ip: '203.0.113.18',
      deviceId: 'dev-1',
      city: 'Seattle',
      country: 'United States',
      lat: 47.6062,
      lng: -122.3321,
      status: 'UNDER_REVIEW',
      hoursAgo: 32,
      notes: 'Near-$10k international wire following unverified vendor email.'
    },
    {
      id: 'tx-demo-104',
      userId: 'usr-demo-user',
      ref: 'FS-TX-2026-104',
      merchant: '[DEMO DATA] Pacific Logistics Freight',
      counterparty: 'ar@pacificlogistics.example',
      amount: 3420,
      currency: 'USD',
      txType: 'ACH_CREDIT',
      channel: 'Batch ACH',
      ip: '203.0.113.18',
      deviceId: 'dev-1',
      city: 'Seattle',
      country: 'United States',
      lat: 47.6062,
      lng: -122.3321,
      status: 'CLEARED',
      hoursAgo: 54,
      notes: 'Verified recurring freight vendor.'
    },
    {
      id: 'tx-demo-105',
      userId: 'usr-demo-user',
      ref: 'FS-TX-2026-105',
      merchant: '[DEMO DATA] Rapid GiftCard Bulk Outlet',
      counterparty: 'bulk-cards@discount-vault.top',
      amount: 6200,
      currency: 'USD',
      txType: 'GIFT_CARD_BULK',
      channel: 'Mobile App',
      ip: '198.51.100.44',
      deviceId: 'dev-3',
      city: 'Bucharest',
      country: 'Romania',
      lat: 44.4268,
      lng: 26.1025,
      status: 'BLOCKED',
      hoursAgo: 70,
      notes: 'Blocked synthetic gift card bulk purchase attempt.'
    },
    {
      id: 'tx-demo-106',
      userId: 'usr-demo-user',
      ref: 'FS-TX-2026-106',
      merchant: '[DEMO DATA] Cascade Payroll Clearing',
      counterparty: 'payroll@cascadepay.example',
      amount: 4890,
      currency: 'USD',
      txType: 'ACH_CREDIT',
      channel: 'Treasury Portal',
      ip: '203.0.113.18',
      deviceId: 'dev-2',
      city: 'Seattle',
      country: 'United States',
      lat: 47.6062,
      lng: -122.3321,
      status: 'CLEARED',
      hoursAgo: 96,
      notes: 'Scheduled payroll settlement.'
    }
  ];

  const insertTx = db.prepare(`
    INSERT INTO transactions (
      id, user_id, reference_code, merchant, counterparty, amount, currency, tx_type, channel,
      ip_address, device_id, location_city, location_country, lat, lng,
      risk_score, risk_level, fraud_category, factors_json, explanation, recommended_action, analysis_engine,
      status, notes, occurred_at, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  for (const t of demoTxs) {
    const occurredAt = isoAgo(t.hoursAgo);
    const assessment = evaluateTransactionRules({
      amount: t.amount,
      currency: t.currency,
      merchant: t.merchant,
      counterparty: t.counterparty,
      txType: t.txType,
      channel: t.channel,
      ipAddress: t.ip,
      deviceId: t.deviceId,
      locationCountry: t.country,
      occurredAt
    });
    insertTx.run(
      t.id,
      t.userId,
      t.ref,
      t.merchant,
      t.counterparty,
      t.amount,
      t.currency,
      t.txType,
      t.channel,
      t.ip,
      t.deviceId,
      t.city,
      t.country,
      t.lat,
      t.lng,
      assessment.riskScore,
      assessment.riskLevel,
      assessment.category,
      JSON.stringify(assessment.factors),
      assessment.explanation,
      assessment.recommendedAction,
      assessment.analysisEngine,
      t.status,
      t.notes,
      occurredAt,
      occurredAt,
      occurredAt
    );
  }

  // Alerts
  const insertAlert = db.prepare(`
    INSERT INTO alerts (id, user_id, transaction_id, title, severity, category, description, status, assigned_to, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  insertAlert.run(
    'alt-demo-1',
    'usr-demo-user',
    'tx-demo-101',
    '[DEMO DATA] High-Risk Crypto Bridge from Quarantined Device',
    'CRITICAL',
    'Account Takeover Indicator',
    'Transaction FS-TX-2026-101 ($14,850) originated from quarantined IP 198.51.100.44 with impossible-travel velocity from Seattle to Bucharest.',
    'OPEN',
    'usr-demo-inv',
    isoAgo(6),
    isoAgo(6)
  );
  insertAlert.run(
    'alt-demo-2',
    'usr-demo-user',
    'tx-demo-103',
    '[DEMO DATA] International Wire Near $10k Structuring Threshold',
    'HIGH',
    'Authorized Push Payment / Wire Risk',
    'Transaction FS-TX-2026-103 ($9,650) initiated following urgent counterparty bank change instructions.',
    'ACKNOWLEDGED',
    'usr-demo-inv',
    isoAgo(31),
    isoAgo(20)
  );
  insertAlert.run(
    'alt-demo-3',
    'usr-demo-user',
    'tx-demo-105',
    '[DEMO DATA] Bulk Gift Card Purchase Blocked',
    'HIGH',
    'Monetization Velocity',
    'Repeated bulk gift card checkout from unverified device was halted prior to settlement.',
    'ESCALATED',
    'usr-demo-inv',
    isoAgo(70),
    isoAgo(40)
  );

  // Scan history
  const insertScan = db.prepare(`
    INSERT INTO scan_history (id, user_id, scan_type, target_summary, payload_json, risk_score, risk_level, category, factors_json, explanation, recommended_action, analysis_engine, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  insertScan.run(
    'scan-demo-1',
    'usr-demo-user',
    'URL',
    'https://paypa1-security-verify.xyz/login-secure',
    JSON.stringify({ url: 'https://paypa1-security-verify.xyz/login-secure' }),
    84,
    'CRITICAL',
    'Phishing / Brand Impersonation Risk',
    JSON.stringify([
      { rule: 'TYPOSQUAT_PATTERN', weight: 38, detail: 'Hostname matches known lookalike pattern (paypa1).' },
      { rule: 'HIGH_ABUSE_TLD', weight: 18, detail: 'Top-level domain (.xyz) has elevated phishing abuse prevalence.' },
      { rule: 'CREDENTIAL_LURE_KEYWORDS', weight: 18, detail: 'Path includes verify, login-secure.' }
    ]),
    'Static lexical inspection flagged 3 structural indicators on paypa1-security-verify.xyz.',
    'Block domain in firewall/browser policy, do not submit credentials.',
    'Static Lexical URL Analyzer (No Outbound Network Fetch)',
    isoAgo(12)
  );
  insertScan.run(
    'scan-demo-2',
    'usr-demo-user',
    'SMS',
    'URGENT: Your bank KYC expired. Update within 24 hours at http://198.51.100.44/kyc',
    JSON.stringify({ sender: '+15550192834', message: 'URGENT: Your bank KYC expired. Update within 24 hours at http://198.51.100.44/kyc' }),
    88,
    'CRITICAL',
    'SMS Phishing (Smishing) Indicator',
    JSON.stringify([
      { rule: 'COERCIVE_URGENCY', weight: 28, detail: 'Urgency language detected: 24 hours, urgent.' },
      { rule: 'EMBEDDED_RISKY_LINK', weight: 25, detail: 'Embedded raw IP URL http://198.51.100.44/kyc.' }
    ]),
    'Rule-based SMS inspection identified coercive urgency and raw IP phishing link.',
    'Do not tap links or reply with OTPs.',
    'Deterministic SMS Smishing Rule Engine',
    isoAgo(28)
  );

  // Evidence item (synthetic text artifact hashed properly)
  const sampleEvidenceText = 'From: billing-update@supplier-verify.xyz\nSubject: Urgent Routing Change\nReply-To: offshore-desk@anonymous-relay.xyz\nLink: https://paypa1-security-verify.xyz/invoice.html\nIP: 198.51.100.44\n';
  const evHash = crypto.createHash('sha256').update(sampleEvidenceText).digest('hex');
  db.prepare(`
    INSERT INTO evidence_items (
      id, user_id, title, file_name, mime_type, file_size, sha256_hash, magic_bytes_hex, detected_format,
      entropy_score, extracted_strings_json, static_findings_json, linked_tx_id, linked_complaint_id, integrity_status, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    'ev-demo-1',
    'usr-demo-user',
    '[DEMO DATA] Spoofed Supplier Wire Email Headers (.eml)',
    'demo_spoofed_invoice_header.eml',
    'message/rfc822',
    Buffer.byteLength(sampleEvidenceText),
    evHash,
    Buffer.from(sampleEvidenceText).subarray(0, 16).toString('hex').toUpperCase(),
    'Plain Text / Structured Log / CSV / JSON',
    4.62,
    JSON.stringify(['https://paypa1-security-verify.xyz/invoice.html', '198.51.100.44', 'billing-update@supplier-verify.xyz']),
    JSON.stringify(['Static inspection completed: extracted 3 network IOCs without executing attachment.']),
    'tx-demo-103',
    'cmp-demo-1',
    'VERIFIED',
    isoAgo(15)
  );

  // Complaint
  db.prepare(`
    INSERT INTO complaints (
      id, user_id, case_number, title, incident_type, amount_lost, currency, suspect_info, narrative,
      linked_tx_ids_json, linked_evidence_ids_json, status, assigned_investigator_id, investigator_notes, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    'cmp-demo-1',
    'usr-demo-user',
    'CASE-2026-0419',
    '[DEMO DATA] Unauthorized Crypto Bridge & Wire Impersonation Attempt',
    'Account Takeover & Business Email Compromise',
    14850,
    'USD',
    'Relay IP 198.51.100.44 · Domain paypa1-security-verify.xyz · Counterparty otc-bridge-441@anonymous-relay.xyz',
    'Synthetic demonstration case: An unauthorized session originated from Bucharest (198.51.100.44) roughly 2 hours after a legitimate Seattle login, attempting a $14,850 crypto bridge transfer alongside a supplier wire-change email.',
    JSON.stringify(['tx-demo-101', 'tx-demo-103']),
    JSON.stringify(['ev-demo-1']),
    'UNDER_INVESTIGATION',
    'usr-demo-inv',
    'Preserved SHA-256 email header evidence and quarantined headless Linux session fp-77e01cc9aa.',
    isoAgo(14),
    isoAgo(5)
  );

  // Security events
  const insertSec = db.prepare(`
    INSERT INTO security_events (id, event_type, severity, source_ip, path, user_id, rule_id, details, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  insertSec.run('sec-demo-1', 'FIREWALL_IP_BLOCK', 'HIGH', '198.51.100.44', '/api/transactions', 'usr-demo-user', 'fw-1', '[DEMO DATA] Blocked request from IP matching firewall block rule', isoAgo(5));
  insertSec.run('sec-demo-2', 'FIREWALL_PATTERN_MATCH', 'HIGH', '198.51.100.44', '/api/transactions?q=union+select', null, 'fw-2', '[DEMO DATA] Blocked SQLi pattern probe', isoAgo(11));
  insertSec.run('sec-demo-3', 'FAILED_LOGIN_BURST', 'MEDIUM', '203.0.113.99', '/api/auth/login', null, null, '[DEMO DATA] 4 failed sign-in attempts within 3 minutes', isoAgo(19));

  // Incidents
  db.prepare(`
    INSERT INTO incidents (id, incident_code, title, severity, status, source_ip, affected_user_id, summary, playbook_json, assigned_to, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    'inc-demo-1',
    'INC-2026-008',
    '[DEMO DATA] Suspected Headless Session Hijack & Crypto Bridge Attempt',
    'CRITICAL',
    'CONTAINED',
    '198.51.100.44',
    'usr-demo-user',
    'Quarantined unrecognized headless browser device and blocked relay IP 198.51.100.44 in Express application firewall.',
    JSON.stringify([
      { step: 'Quarantine suspicious device fingerprint', done: true },
      { step: 'Block source IP 198.51.100.44 in firewall rules', done: true },
      { step: 'Verify out-of-band with account owner and rotate credentials', done: false },
      { step: 'Finalize cybercrime dossier export', done: false }
    ]),
    'usr-demo-inv',
    isoAgo(6),
    isoAgo(2)
  );

  // Audit logs
  const insertAudit = db.prepare(`
    INSERT INTO audit_logs (id, actor_id, actor_email, actor_role, action, target_type, target_id, details, ip_address, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  insertAudit.run('aud-1', 'usr-demo-super', 'superadmin.demo@fraudshield.local', 'SUPER_ADMIN', 'DEMO_SEED_INITIALIZED', 'SYSTEM', 'fraudshield.db', 'Seeded clearly labeled synthetic DEMO DATA across all tables.', '127.0.0.1', isoAgo(24));
  insertAudit.run('aud-2', 'usr-demo-inv', 'investigator.demo@fraudshield.local', 'INVESTIGATOR', 'DEVICE_QUARANTINED', 'DEVICE', 'dev-3', 'Quarantined Linux Headless Browser fp-77e01cc9aa after impossible travel alert.', '192.0.2.40', isoAgo(5));

  // Notifications
  const insertNotif = db.prepare(`
    INSERT INTO notifications (id, user_id, title, message, category, is_read, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  insertNotif.run('not-1', 'usr-demo-user', 'High-Risk Transaction Flagged', 'Demo transaction FS-TX-2026-101 ($14,850) was flagged for review.', 'ALERT', 0, isoAgo(6));
  insertNotif.run('not-2', 'usr-demo-user', 'Device Quarantined by Investigator', 'Unrecognized device fp-77e01cc9aa was quarantined during review.', 'SECURITY', 0, isoAgo(5));
  insertNotif.run('not-3', 'usr-demo-inv', 'Case CASE-2026-0419 Assigned', 'New cybercrime dossier draft ready for investigator review.', 'CASE', 0, isoAgo(14));

  // Contact submission
  db.prepare(`
    INSERT INTO contact_submissions (id, name, email, organization, subject, message, status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, 'NEW', ?)
  `).run(
    'cnt-demo-1',
    'Clara Jensen (Demo Inquiry)',
    'clara.jensen@example.org',
    'Pacific Credit Union',
    'Compliance Audit & Evidence Export Inquiry',
    'Synthetic demo contact inquiry: Interested in reviewing your SHA-256 evidence vault and deterministic rule calibration controls.',
    isoAgo(30)
  );
}
