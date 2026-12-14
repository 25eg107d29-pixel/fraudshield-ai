export type UserRole = 'USER' | 'INVESTIGATOR' | 'ADMIN' | 'SUPER_ADMIN';

export type PageRoute =
  | 'home'
  | 'about'
  | 'features'
  | 'how-it-works'
  | 'ai-technology'
  | 'security-architecture'
  | 'privacy'
  | 'contact'
  | 'terms'
  | 'login'
  | 'register'
  | 'forgot-password'
  | 'dashboard'
  | 'transactions'
  | 'scanner'
  | 'alerts'
  | 'threat-scanners'
  | 'evidence'
  | 'location-intel'
  | 'devices'
  | 'behavioral'
  | 'graph'
  | 'complaints'
  | 'assistant'
  | 'notifications'
  | 'profile'
  | 'investigator'
  | 'admin'
  | 'super-admin'
  | 'firewall'
  | 'security-monitoring'
  | 'incidents';

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  role: UserRole;
  department: string;
  status: string;
  mfaEnabled: boolean;
}

export interface RiskFactor {
  rule: string;
  weight: number;
  detail: string;
}

export interface RiskAssessment {
  riskScore: number;
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  category: string;
  factors: RiskFactor[];
  explanation: string;
  recommendedAction: string;
  analysisEngine: string;
}

export interface TransactionRecord {
  id: string;
  user_id: string;
  reference_code: string;
  merchant: string;
  counterparty: string;
  amount: number;
  currency: string;
  tx_type: string;
  channel: string;
  ip_address: string;
  device_id: string | null;
  location_city: string;
  location_country: string;
  lat: number;
  lng: number;
  risk_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  fraud_category: string;
  factors_json: string;
  explanation: string;
  recommended_action: string;
  analysis_engine: string;
  status: 'CLEARED' | 'FLAGGED' | 'UNDER_REVIEW' | 'BLOCKED' | 'ARCHIVED';
  notes: string;
  occurred_at: string;
  created_at: string;
  updated_at: string;
}

export interface AlertRecord {
  id: string;
  user_id: string;
  transaction_id: string | null;
  title: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  category: string;
  description: string;
  status: 'OPEN' | 'ACKNOWLEDGED' | 'ESCALATED' | 'RESOLVED' | 'DISMISSED';
  assigned_to: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScanRecord {
  id: string;
  user_id: string;
  scan_type: 'TRANSACTION' | 'URL' | 'SMS' | 'EMAIL';
  target_summary: string;
  payload_json: string;
  risk_score: number;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  category: string;
  factors_json: string;
  explanation: string;
  recommended_action: string;
  analysis_engine: string;
  created_at: string;
}

export interface DeviceRecord {
  id: string;
  user_id: string;
  device_name: string;
  device_type: string;
  os: string;
  browser: string;
  fingerprint: string;
  ip_address: string;
  location: string;
  trust_status: 'TRUSTED' | 'UNVERIFIED' | 'QUARANTINED' | 'REVOKED';
  risk_score: number;
  last_seen_at: string;
  created_at: string;
}

export interface LocationEventRecord {
  id: string;
  user_id: string;
  city: string;
  country: string;
  lat: number;
  lng: number;
  ip_address: string;
  velocity_kmh: number;
  impossible_travel: number;
  recorded_at: string;
}

export interface EvidenceRecord {
  id: string;
  user_id: string;
  title: string;
  file_name: string;
  mime_type: string;
  file_size: number;
  sha256_hash: string;
  magic_bytes_hex: string;
  detected_format: string;
  entropy_score: number;
  extracted_strings_json: string;
  static_findings_json: string;
  linked_tx_id: string | null;
  linked_complaint_id: string | null;
  integrity_status: 'VERIFIED' | 'FLAGGED';
  created_at: string;
}

export interface ComplaintRecord {
  id: string;
  user_id: string;
  case_number: string;
  title: string;
  incident_type: string;
  amount_lost: number;
  currency: string;
  suspect_info: string;
  narrative: string;
  linked_tx_ids_json: string;
  linked_evidence_ids_json: string;
  status: 'DRAFT' | 'READY_FOR_FILING' | 'UNDER_INVESTIGATION' | 'CLOSED';
  assigned_investigator_id: string | null;
  investigator_notes: string;
  created_at: string;
  updated_at: string;
  reporter_email?: string;
  reporter_name?: string;
}

export interface FirewallRuleRecord {
  id: string;
  name: string;
  rule_type: 'IP_BLOCK' | 'PATTERN_BLOCK' | 'RATE_LIMIT' | 'PATH_PROTECT';
  pattern: string;
  action: 'BLOCK' | 'CHALLENGE' | 'LOG';
  enabled: number;
  hit_count: number;
  created_by: string;
  created_at: string;
}

export interface SecurityEventRecord {
  id: string;
  event_type: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  source_ip: string;
  path: string;
  user_id: string | null;
  rule_id: string | null;
  details: string;
  created_at: string;
}

export interface IncidentRecord {
  id: string;
  incident_code: string;
  title: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  status: 'OPEN' | 'CONTAINED' | 'ERADICATING' | 'RESOLVED';
  source_ip: string;
  affected_user_id: string | null;
  summary: string;
  playbook_json: string;
  assigned_to: string | null;
  created_at: string;
  updated_at: string;
}

export interface AuditLogRecord {
  id: string;
  actor_id: string | null;
  actor_email: string;
  actor_role: string;
  action: string;
  target_type: string;
  target_id: string;
  details: string;
  ip_address: string;
  created_at: string;
}

export interface NotificationRecord {
  id: string;
  user_id: string;
  title: string;
  message: string;
  category: string;
  is_read: number;
  created_at: string;
}

export interface AssistantMessageRecord {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  model_used: string;
  created_at: string;
}

export interface RuntimeCapabilities {
  nodeVersion: string;
  webFramework: string;
  apiServer: string;
  database: string;
  mlEngine: string;
  firewallLayer: string;
  geminiConfigured: boolean;
  smtpConfigured: boolean;
}
