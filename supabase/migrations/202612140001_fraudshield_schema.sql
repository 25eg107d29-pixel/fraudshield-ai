-- FraudShield AI — Dedicated PostgreSQL Schema Migration
-- Target: Existing Supabase PostgreSQL project (schema: fraudshield)
-- Safety: Strictly scoped to schema "fraudshield". Does NOT touch or drop any "public" schema tables.

CREATE SCHEMA IF NOT EXISTS fraudshield;

CREATE TABLE IF NOT EXISTS fraudshield.users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('USER', 'INVESTIGATOR', 'ADMIN', 'SUPER_ADMIN')),
  department TEXT NOT NULL DEFAULT 'Personal Banking',
  password_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED')),
  mfa_enabled INTEGER NOT NULL DEFAULT 0 CHECK (mfa_enabled IN (0, 1)),
  mfa_backup_code TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_login_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS fraudshield.sessions (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL REFERENCES fraudshield.users(id) ON DELETE CASCADE,
  ip_address TEXT NOT NULL,
  user_agent TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1))
);

CREATE TABLE IF NOT EXISTS fraudshield.password_resets (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES fraudshield.users(id) ON DELETE CASCADE,
  token TEXT NOT NULL UNIQUE,
  expires_at TIMESTAMPTZ NOT NULL,
  used INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fraudshield.system_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fraudshield.devices (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES fraudshield.users(id) ON DELETE CASCADE,
  device_name TEXT NOT NULL,
  device_type TEXT NOT NULL,
  os TEXT NOT NULL,
  browser TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  ip_address TEXT NOT NULL,
  location TEXT NOT NULL,
  trust_status TEXT NOT NULL DEFAULT 'TRUSTED' CHECK (trust_status IN ('TRUSTED', 'UNVERIFIED', 'QUARANTINED', 'REVOKED')),
  risk_score INTEGER NOT NULL DEFAULT 10 CHECK (risk_score >= 0 AND risk_score <= 100),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fraudshield.transactions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES fraudshield.users(id) ON DELETE CASCADE,
  reference_code TEXT NOT NULL UNIQUE,
  merchant TEXT NOT NULL,
  counterparty TEXT NOT NULL,
  amount DOUBLE PRECISION NOT NULL CHECK (amount > 0),
  currency TEXT NOT NULL DEFAULT 'USD',
  tx_type TEXT NOT NULL,
  channel TEXT NOT NULL,
  ip_address TEXT NOT NULL,
  device_id TEXT REFERENCES fraudshield.devices(id) ON DELETE SET NULL,
  location_city TEXT NOT NULL,
  location_country TEXT NOT NULL,
  lat DOUBLE PRECISION NOT NULL DEFAULT 0,
  lng DOUBLE PRECISION NOT NULL DEFAULT 0,
  risk_score INTEGER NOT NULL DEFAULT 0 CHECK (risk_score >= 0 AND risk_score <= 100),
  risk_level TEXT NOT NULL DEFAULT 'LOW' CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  fraud_category TEXT NOT NULL DEFAULT 'None Detected',
  factors_json TEXT NOT NULL DEFAULT '[]',
  explanation TEXT NOT NULL DEFAULT '',
  recommended_action TEXT NOT NULL DEFAULT 'Monitor',
  analysis_engine TEXT NOT NULL DEFAULT 'Deterministic Rule Engine',
  status TEXT NOT NULL DEFAULT 'CLEARED' CHECK (status IN ('CLEARED', 'FLAGGED', 'UNDER_REVIEW', 'BLOCKED', 'ARCHIVED')),
  notes TEXT NOT NULL DEFAULT '',
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fraudshield.alerts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES fraudshield.users(id) ON DELETE CASCADE,
  transaction_id TEXT REFERENCES fraudshield.transactions(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  category TEXT NOT NULL,
  description TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'ACKNOWLEDGED', 'ESCALATED', 'RESOLVED', 'DISMISSED')),
  assigned_to TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fraudshield.scan_history (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES fraudshield.users(id) ON DELETE CASCADE,
  scan_type TEXT NOT NULL CHECK (scan_type IN ('TRANSACTION', 'URL', 'SMS', 'EMAIL')),
  target_summary TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  risk_level TEXT NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  category TEXT NOT NULL,
  factors_json TEXT NOT NULL,
  explanation TEXT NOT NULL,
  recommended_action TEXT NOT NULL,
  analysis_engine TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fraudshield.location_events (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES fraudshield.users(id) ON DELETE CASCADE,
  city TEXT NOT NULL,
  country TEXT NOT NULL,
  lat DOUBLE PRECISION NOT NULL,
  lng DOUBLE PRECISION NOT NULL,
  ip_address TEXT NOT NULL,
  velocity_kmh DOUBLE PRECISION NOT NULL DEFAULT 0,
  impossible_travel INTEGER NOT NULL DEFAULT 0 CHECK (impossible_travel IN (0, 1)),
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fraudshield.complaints (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES fraudshield.users(id) ON DELETE CASCADE,
  case_number TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  incident_type TEXT NOT NULL,
  amount_lost DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (amount_lost >= 0),
  currency TEXT NOT NULL DEFAULT 'USD',
  suspect_info TEXT NOT NULL DEFAULT '',
  narrative TEXT NOT NULL,
  linked_tx_ids_json TEXT NOT NULL DEFAULT '[]',
  linked_evidence_ids_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT', 'READY_FOR_FILING', 'UNDER_INVESTIGATION', 'CLOSED')),
  assigned_investigator_id TEXT,
  investigator_notes TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fraudshield.evidence_items (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES fraudshield.users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  file_name TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  file_size INTEGER NOT NULL CHECK (file_size > 0),
  sha256_hash TEXT NOT NULL,
  magic_bytes_hex TEXT NOT NULL,
  detected_format TEXT NOT NULL,
  entropy_score DOUBLE PRECISION NOT NULL,
  extracted_strings_json TEXT NOT NULL DEFAULT '[]',
  static_findings_json TEXT NOT NULL DEFAULT '[]',
  linked_tx_id TEXT REFERENCES fraudshield.transactions(id) ON DELETE SET NULL,
  linked_complaint_id TEXT REFERENCES fraudshield.complaints(id) ON DELETE SET NULL,
  integrity_status TEXT NOT NULL DEFAULT 'VERIFIED' CHECK (integrity_status IN ('VERIFIED', 'FLAGGED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fraudshield.firewall_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  rule_type TEXT NOT NULL CHECK (rule_type IN ('IP_BLOCK', 'PATTERN_BLOCK', 'RATE_LIMIT', 'PATH_PROTECT')),
  pattern TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('BLOCK', 'CHALLENGE', 'LOG')),
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  hit_count INTEGER NOT NULL DEFAULT 0 CHECK (hit_count >= 0),
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fraudshield.security_events (
  id TEXT PRIMARY KEY,
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  source_ip TEXT NOT NULL,
  path TEXT NOT NULL,
  user_id TEXT REFERENCES fraudshield.users(id) ON DELETE SET NULL,
  rule_id TEXT REFERENCES fraudshield.firewall_rules(id) ON DELETE SET NULL,
  details TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fraudshield.incidents (
  id TEXT PRIMARY KEY,
  incident_code TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
  status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'CONTAINED', 'ERADICATING', 'RESOLVED')),
  source_ip TEXT NOT NULL DEFAULT '',
  affected_user_id TEXT REFERENCES fraudshield.users(id) ON DELETE SET NULL,
  summary TEXT NOT NULL,
  playbook_json TEXT NOT NULL DEFAULT '[]',
  assigned_to TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fraudshield.audit_logs (
  id TEXT PRIMARY KEY,
  actor_id TEXT,
  actor_email TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  details TEXT NOT NULL,
  ip_address TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fraudshield.notifications (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES fraudshield.users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  category TEXT NOT NULL,
  is_read INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0, 1)),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fraudshield.assistant_messages (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES fraudshield.users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
  content TEXT NOT NULL,
  model_used TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fraudshield.contact_submissions (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  organization TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL,
  message TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'NEW' CHECK (status IN ('NEW', 'REVIEWED', 'REPLIED')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_fs_sessions_user_id ON fraudshield.sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_fs_sessions_expires_at ON fraudshield.sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_fs_password_resets_user_id ON fraudshield.password_resets (user_id);
CREATE INDEX IF NOT EXISTS idx_fs_devices_user_last_seen ON fraudshield.devices (user_id, last_seen_at DESC);
CREATE INDEX IF NOT EXISTS idx_fs_transactions_user_occurred ON fraudshield.transactions (user_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_fs_transactions_status_risk ON fraudshield.transactions (status, risk_level, risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_fs_alerts_user_status ON fraudshield.alerts (user_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_fs_scan_history_user_created ON fraudshield.scan_history (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_fs_location_events_user_recorded ON fraudshield.location_events (user_id, recorded_at DESC);
CREATE INDEX IF NOT EXISTS idx_fs_complaints_user_created ON fraudshield.complaints (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_fs_evidence_items_user_created ON fraudshield.evidence_items (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_fs_firewall_rules_enabled_type ON fraudshield.firewall_rules (enabled, rule_type);
CREATE INDEX IF NOT EXISTS idx_fs_security_events_created_type ON fraudshield.security_events (created_at DESC, event_type);
CREATE INDEX IF NOT EXISTS idx_fs_incidents_created_status ON fraudshield.incidents (created_at DESC, status);
CREATE INDEX IF NOT EXISTS idx_fs_audit_logs_created_at ON fraudshield.audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_fs_notifications_user_created ON fraudshield.notifications (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_fs_assistant_messages_user_created ON fraudshield.assistant_messages (user_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_fs_contact_submissions_created ON fraudshield.contact_submissions (created_at DESC);
