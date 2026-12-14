import crypto from 'node:crypto';
import { rawQueryOne, type QueryExecutor } from './db.ts';
import { getSettingNumber } from './security.ts';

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

function classifyScore(score: number, medThreshold: number, highThreshold: number): 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' {
  if (score >= 85) return 'CRITICAL';
  if (score >= highThreshold) return 'HIGH';
  if (score >= medThreshold) return 'MEDIUM';
  return 'LOW';
}

export async function evaluateTransactionRules(
  input: {
    userId?: string;
    amount: number;
    currency?: string;
    merchant: string;
    counterparty?: string;
    txType: string;
    channel: string;
    ipAddress?: string;
    deviceId?: string | null;
    locationCountry?: string;
    occurredAt?: string;
  },
  executor?: QueryExecutor
): Promise<RiskAssessment> {
  const highThreshold = await getSettingNumber('highRiskThreshold', 70, executor);
  const medThreshold = await getSettingNumber('mediumRiskThreshold', 40, executor);
  const largeAmount = await getSettingNumber('largeAmountThreshold', 5000, executor);
  const velocityLimit = await getSettingNumber('velocityAlertCount', 4, executor);

  let score = 6;
  const factors: RiskFactor[] = [];

  if (input.amount >= largeAmount * 2.5) {
    score += 36;
    factors.push({
      rule: 'LARGE_VALUE_OUTLIER',
      weight: 36,
      detail: `Amount (${input.amount.toLocaleString()} ${input.currency || 'USD'}) exceeds 2.5x configured threshold (${largeAmount.toLocaleString()}).`
    });
  } else if (input.amount >= largeAmount) {
    score += 22;
    factors.push({
      rule: 'ABOVE_THRESHOLD_AMOUNT',
      weight: 22,
      detail: `Amount meets or exceeds calibrated threshold (${largeAmount.toLocaleString()}).`
    });
  }

  // Structuring pattern check (just under common $10k reporting threshold)
  if (input.amount >= 9000 && input.amount < 10000) {
    score += 14;
    factors.push({
      rule: 'STRUCTURING_PROXIMITY',
      weight: 14,
      detail: 'Transaction amount falls in $9,000-$9,999 band just beneath standard $10,000 CTR threshold.'
    });
  }

  const txTypeUpper = input.txType.toUpperCase();
  if (['CRYPTO_BRIDGE', 'WIRE_INTERNATIONAL', 'GIFT_CARD_BULK'].includes(txTypeUpper)) {
    score += 18;
    factors.push({
      rule: 'HIGH_IRREVERSIBILITY_RAIL',
      weight: 18,
      detail: `Payment rail (${input.txType}) has low chargeback reversibility.`
    });
  } else if (['P2P_INSTANT', 'API_PAYOUT'].includes(txTypeUpper)) {
    score += 10;
    factors.push({
      rule: 'INSTANT_SETTLEMENT_CHANNEL',
      weight: 10,
      detail: `Instant settlement channel (${input.txType}) limits post-authorization recall.`
    });
  }

  const merchantLower = `${input.merchant} ${input.counterparty || ''}`.toLowerCase();
  const suspiciousKeywords = ['mixer', 'escrow', 'offshore', 'giftcard', 'urgent', 'crypto-otc', 'anonymous', 'unknown'];
  const matchedKw = suspiciousKeywords.filter((kw) => merchantLower.includes(kw));
  if (matchedKw.length > 0) {
    score += 20;
    factors.push({
      rule: 'COUNTERPARTY_KEYWORD_MATCH',
      weight: 20,
      detail: `Counterparty/merchant description contains elevated-risk terms: ${matchedKw.join(', ')}.`
    });
  }

  // Check device trust status in PostgreSQL if deviceId provided
  if (input.deviceId) {
    const device = await rawQueryOne<{ trust_status: string; device_name: string }>(
      'SELECT trust_status, device_name FROM fraudshield.devices WHERE id = $1',
      [input.deviceId],
      executor
    );
    if (device) {
      if (device.trust_status === 'QUARANTINED' || device.trust_status === 'REVOKED') {
        score += 35;
        factors.push({
          rule: 'COMPROMISED_DEVICE',
          weight: 35,
          detail: `Device "${device.device_name}" is currently marked ${device.trust_status}.`
        });
      } else if (device.trust_status === 'UNVERIFIED') {
        score += 16;
        factors.push({
          rule: 'UNVERIFIED_DEVICE',
          weight: 16,
          detail: `Device "${device.device_name}" has not been verified.`
        });
      }
    }
  }

  // Check recent velocity in PostgreSQL if userId provided
  if (input.userId) {
    const recentRow = await rawQueryOne<{ cnt: number }>(
      `SELECT COUNT(*)::int AS cnt FROM fraudshield.transactions
       WHERE user_id = $1 AND status != 'ARCHIVED' AND occurred_at >= NOW() - INTERVAL '24 hours'`,
      [input.userId],
      executor
    );
    if (recentRow && recentRow.cnt >= velocityLimit) {
      score += 16;
      factors.push({
        rule: 'TX_VELOCITY_SPIKE',
        weight: 16,
        detail: `${recentRow.cnt} transactions recorded in trailing 24h (limit: ${velocityLimit}).`
      });
    }
  }

  // Off-hour UTC execution check
  if (input.occurredAt) {
    const hour = new Date(input.occurredAt).getUTCHours();
    if (!Number.isNaN(hour) && hour >= 0 && hour <= 4) {
      score += 8;
      factors.push({
        rule: 'OFF_HOUR_WINDOW',
        weight: 8,
        detail: `Transaction timestamp (${String(hour).padStart(2, '0')}:00 UTC) falls outside normal daytime window.`
      });
    }
  }

  // IP check against firewall blocklist
  if (input.ipAddress) {
    const blockedIp = await rawQueryOne<{ name: string }>(
      "SELECT name FROM fraudshield.firewall_rules WHERE rule_type = 'IP_BLOCK' AND enabled = 1 AND pattern = $1",
      [input.ipAddress],
      executor
    );
    if (blockedIp) {
      score += 30;
      factors.push({
        rule: 'FIREWALL_BLOCKLIST_IP',
        weight: 30,
        detail: `Source IP ${input.ipAddress} matches active firewall rule "${blockedIp.name}".`
      });
    }
  }

  const boundedScore = Math.max(0, Math.min(100, score));
  const riskLevel = classifyScore(boundedScore, medThreshold, highThreshold);

  let category = 'Nominal Activity';
  if (factors.some((f) => f.rule === 'COMPROMISED_DEVICE' || f.rule === 'FIREWALL_BLOCKLIST_IP')) {
    category = 'Account Takeover / Compromised Endpoint Indicator';
  } else if (factors.some((f) => f.rule === 'STRUCTURING_PROXIMITY')) {
    category = 'Potential Structuring / Threshold Splitting';
  } else if (factors.some((f) => f.rule === 'HIGH_IRREVERSIBILITY_RAIL' || f.rule === 'COUNTERPARTY_KEYWORD_MATCH')) {
    category = 'High-Risk Transfer / Possible Authorized Push Fraud';
  } else if (riskLevel !== 'LOW') {
    category = 'Velocity or Amount Anomaly';
  }

  const recommendedAction =
    riskLevel === 'CRITICAL'
      ? 'Hold settlement immediately, verify out-of-band with account holder, and escalate to Incident Response.'
      : riskLevel === 'HIGH'
        ? 'Place under investigator review and require step-up MFA confirmation before release.'
        : riskLevel === 'MEDIUM'
          ? 'Monitor counterparty and confirm device trust posture.'
          : 'No intervention required; retain standard audit record.';

  const explanation =
    factors.length === 0
      ? 'Deterministic rule checks found no elevated risk indicators against calibrated thresholds. Note: Risk assessments are decision-support signals, not proof of wrongdoing.'
      : `Deterministic rule engine triggered ${factors.length} indicator(s) totaling an assessment score of ${boundedScore}/100. Note: Risk scores are rule-based assessments, not proof of crime.`;

  return {
    riskScore: boundedScore,
    riskLevel,
    category,
    factors,
    explanation,
    recommendedAction,
    analysisEngine: 'Deterministic Rule Engine (Calibrated SQL Thresholds)'
  };
}

export function scanUrlStatic(rawUrl: string): RiskAssessment {
  const factors: RiskFactor[] = [];
  let score = 5;

  const trimmed = rawUrl.trim();
  let parsed: URL | null = null;
  try {
    parsed = new URL(trimmed.startsWith('http://') || trimmed.startsWith('https://') ? trimmed : `https://${trimmed}`);
  } catch {
    return {
      riskScore: 75,
      riskLevel: 'HIGH',
      category: 'Malformed / Obfuscated URL',
      factors: [{ rule: 'INVALID_URL_SYNTAX', weight: 75, detail: 'Input could not be parsed as a standard HTTP/HTTPS URL.' }],
      explanation: 'Static lexical parser rejected malformed URL syntax often seen in obfuscated phishing payloads.',
      recommendedAction: 'Do not open link; verify domain independently via official bookmark.',
      analysisEngine: 'Static Lexical URL Analyzer (Offline — No Outbound Fetch)'
    };
  }

  const host = parsed.hostname.toLowerCase();
  const fullLower = parsed.href.toLowerCase();

  if (parsed.protocol === 'http:') {
    score += 18;
    factors.push({ rule: 'CLEARTEXT_HTTP', weight: 18, detail: 'URL uses unencrypted http:// transport.' });
  }

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
    score += 34;
    factors.push({ rule: 'RAW_IP_HOST', weight: 34, detail: `Host uses a raw IP literal (${host}) instead of a registered domain.` });
  }

  if (host.includes('xn--')) {
    score += 32;
    factors.push({ rule: 'PUNYCODE_IDN_HOMOGLYPH', weight: 32, detail: 'Domain contains Punycode (xn--) which can mask homoglyph spoofing.' });
  }

  const suspiciousTlds = ['.xyz', '.top', '.click', '.tk', '.ml', '.ga', '.zip', '.icu', '.rest', '.cfd'];
  const hitTld = suspiciousTlds.find((t) => host.endsWith(t));
  if (hitTld) {
    score += 18;
    factors.push({ rule: 'HIGH_ABUSE_TLD', weight: 18, detail: `Top-level domain (${hitTld}) has elevated phishing abuse prevalence.` });
  }

  const dotCount = (host.match(/\./g) || []).length;
  if (dotCount >= 3) {
    score += 16;
    factors.push({ rule: 'DEEP_SUBDOMAIN_CHAIN', weight: 16, detail: `Host contains ${dotCount + 1} labels, commonly used to imitate legitimate brand prefixes.` });
  }

  if (parsed.username || parsed.password || trimmed.includes('@')) {
    score += 28;
    factors.push({ rule: 'USERINFO_AT_MASKING', weight: 28, detail: 'URL contains "@" userinfo syntax capable of masking the real destination host.' });
  }

  const brandLookalikes = ['paypa1', 'arnazon', 'micros0ft', 'g00gle', 'app1e', 'chase-verify', 'sbi-kyc', 'hdfc-update', 'binance-claim'];
  const hitBrand = brandLookalikes.find((b) => host.includes(b));
  if (hitBrand) {
    score += 38;
    factors.push({ rule: 'TYPOSQUAT_PATTERN', weight: 38, detail: `Hostname matches known lookalike pattern (${hitBrand}).` });
  }

  const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'rb.gy', 'ow.ly', 'is.gd'];
  if (shorteners.includes(host)) {
    score += 15;
    factors.push({ rule: 'URL_SHORTENER_OPAQUE', weight: 15, detail: 'Shortened link conceals ultimate destination without expansion.' });
  }

  const lurePaths = ['verify', 'suspend', 'kyc', 'wallet-connect', 'seed-phrase', 'login-secure', 'urgent-refund'];
  const hitPaths = lurePaths.filter((p) => fullLower.includes(p));
  if (hitPaths.length > 0) {
    score += 18;
    factors.push({ rule: 'CREDENTIAL_LURE_KEYWORDS', weight: 18, detail: `Path/query includes credential-harvesting keywords: ${hitPaths.join(', ')}.` });
  }

  const bounded = Math.min(100, score);
  const riskLevel = classifyScore(bounded, 35, 65);
  return {
    riskScore: bounded,
    riskLevel,
    category: riskLevel === 'LOW' ? 'No Static Phishing Indicators' : 'Phishing / Brand Impersonation Risk',
    factors,
    explanation:
      factors.length === 0
        ? `Static lexical inspection of ${host} found no common phishing syntax indicators. Note: Static analysis does not probe remote servers.`
        : `Static lexical inspection flagged ${factors.length} structural indicator(s) on ${host}.`,
    recommendedAction:
      riskLevel === 'HIGH' || riskLevel === 'CRITICAL'
        ? 'Block domain in firewall/browser policy, do not submit credentials, and preserve URL in Evidence Vault.'
        : riskLevel === 'MEDIUM'
          ? 'Verify domain ownership independently before interacting.'
          : 'No obvious structural threat detected; remain cautious with credential prompts.',
    analysisEngine: 'Static Lexical URL Analyzer (No Outbound Network Fetch)'
  };
}

export function scanSmsStatic(message: string, sender = ''): RiskAssessment {
  const factors: RiskFactor[] = [];
  let score = 5;
  const lower = message.toLowerCase();

  const urgencyTerms = ['immediately', '24 hours', 'suspended', 'blocked', 'final notice', 'unauthorized', 'act now', 'deactivated'];
  const urgencyHits = urgencyTerms.filter((t) => lower.includes(t));
  if (urgencyHits.length > 0) {
    score += Math.min(30, urgencyHits.length * 14);
    factors.push({ rule: 'COERCIVE_URGENCY', weight: Math.min(30, urgencyHits.length * 14), detail: `Urgency language detected: ${urgencyHits.join(', ')}.` });
  }

  const financialLures = ['kyc', 'otp', 'cvv', 'pin', 'tax refund', 'lottery', 'prize', 'bank account', 'upi', 'parcel fee', 'customs fee'];
  const lureHits = financialLures.filter((t) => lower.includes(t));
  if (lureHits.length > 0) {
    score += Math.min(30, lureHits.length * 12);
    factors.push({ rule: 'FINANCIAL_LURE_TERMS', weight: Math.min(30, lureHits.length * 12), detail: `Sensitive financial/credential lure terms: ${lureHits.join(', ')}.` });
  }

  const urlMatches = message.match(/https?:\/\/[^\s]+|[a-z0-9.-]+\.[a-z]{2,}\/[^\s]*/gi) || [];
  for (const urlStr of urlMatches.slice(0, 3)) {
    const urlRes = scanUrlStatic(urlStr);
    if (urlRes.riskScore >= 35) {
      score += 25;
      factors.push({ rule: 'EMBEDDED_RISKY_LINK', weight: 25, detail: `Embedded link "${urlStr}" scored ${urlRes.riskScore}/100 (${urlRes.category}).` });
    } else {
      score += 8;
      factors.push({ rule: 'EMBEDDED_LINK_PRESENT', weight: 8, detail: `Message contains clickable URL (${urlStr}).` });
    }
  }

  if (sender && /^\+?\d{10,15}$/.test(sender.trim()) && lureHits.length > 0) {
    score += 14;
    factors.push({ rule: 'CONSUMER_NUMBER_IMPERSONATION', weight: 14, detail: `Institutional financial request sent from standard long-code number (${sender}).` });
  }

  const bounded = Math.min(100, score);
  const riskLevel = classifyScore(bounded, 35, 65);
  return {
    riskScore: bounded,
    riskLevel,
    category: riskLevel === 'LOW' ? 'Low Smishing Signal' : 'SMS Phishing (Smishing) Indicator',
    factors,
    explanation:
      factors.length === 0
        ? 'Rule-based SMS inspection found no common smishing lures or suspicious links.'
        : `Rule-based SMS inspection identified ${factors.length} smishing indicator(s).`,
    recommendedAction:
      riskLevel === 'HIGH' || riskLevel === 'CRITICAL'
        ? 'Do not tap links or reply with OTPs. Report sender to carrier and save screenshot to Evidence Vault.'
        : 'Verify via official banking app rather than SMS links.',
    analysisEngine: 'Deterministic SMS Smishing Rule Engine'
  };
}

export function scanEmailStatic(params: { sender: string; subject: string; headers?: string; body: string }): RiskAssessment {
  const factors: RiskFactor[] = [];
  let score = 5;
  const combined = `${params.subject} ${params.body}`.toLowerCase();
  const headersLower = (params.headers || '').toLowerCase();

  if (headersLower.includes('spf=fail') || headersLower.includes('spf=softfail')) {
    score += 24;
    factors.push({ rule: 'SPF_AUTH_FAILURE', weight: 24, detail: 'Pasted headers indicate SPF validation failure.' });
  }
  if (headersLower.includes('dkim=fail')) {
    score += 24;
    factors.push({ rule: 'DKIM_AUTH_FAILURE', weight: 24, detail: 'Pasted headers indicate DKIM signature failure.' });
  }
  if (headersLower.includes('dmarc=fail')) {
    score += 24;
    factors.push({ rule: 'DMARC_AUTH_FAILURE', weight: 24, detail: 'Pasted headers indicate DMARC policy failure.' });
  }

  const becPhrases = ['wire transfer', 'change bank details', 'updated routing', 'gift cards', 'confidential favor', 'invoice overdue', 'reset password', 'verify your account'];
  const becHits = becPhrases.filter((p) => combined.includes(p));
  if (becHits.length > 0) {
    score += Math.min(35, becHits.length * 14);
    factors.push({ rule: 'BEC_OR_PHISHING_CUES', weight: Math.min(35, becHits.length * 14), detail: `Detected BEC/phishing phrases: ${becHits.join(', ')}.` });
  }

  const dangerousExts = ['.exe', '.scr', '.iso', '.html', '.htm', '.js', '.vbs', '.xlsm', '.zip'];
  const extHits = dangerousExts.filter((ext) => combined.includes(ext));
  if (extHits.length > 0) {
    score += 18;
    factors.push({ rule: 'RISKY_ATTACHMENT_MENTION', weight: 18, detail: `References potentially high-risk file extension(s): ${extHits.join(', ')}.` });
  }

  const urlMatches = params.body.match(/https?:\/\/[^\s<"']+/gi) || [];
  for (const urlStr of urlMatches.slice(0, 3)) {
    const urlRes = scanUrlStatic(urlStr);
    if (urlRes.riskScore >= 40) {
      score += 22;
      factors.push({ rule: 'PHISHING_URL_IN_BODY', weight: 22, detail: `Link "${urlStr}" scored ${urlRes.riskScore}/100.` });
    }
  }

  const senderLower = params.sender.toLowerCase();
  if (senderLower.endsWith('.ru') || senderLower.endsWith('.xyz') || senderLower.includes('support-verify') || senderLower.includes('no-reply-security')) {
    score += 16;
    factors.push({ rule: 'SUSPICIOUS_SENDER_DOMAIN', weight: 16, detail: `Sender address (${params.sender}) matches suspicious domain patterns.` });
  }

  const bounded = Math.min(100, score);
  const riskLevel = classifyScore(bounded, 35, 65);
  return {
    riskScore: bounded,
    riskLevel,
    category: riskLevel === 'LOW' ? 'Low Email Phishing Signal' : 'Phishing / Business Email Compromise Indicator',
    factors,
    explanation:
      factors.length === 0
        ? 'Static email rule inspection found no authentication failures or high-risk BEC phrases.'
        : `Static email inspection identified ${factors.length} phishing/BEC indicator(s).`,
    recommendedAction:
      riskLevel === 'HIGH' || riskLevel === 'CRITICAL'
        ? 'Quarantine message, verify payment requests via out-of-band phone call, and log evidence.'
        : 'Confirm sender domain and avoid opening unexpected links.',
    analysisEngine: 'Deterministic Email & Header Rule Analyzer'
  };
}

export function analyzeFileStatic(params: {
  fileName: string;
  mimeType: string;
  buffer: Buffer;
}): {
  sha256Hash: string;
  magicBytesHex: string;
  detectedFormat: string;
  entropyScore: number;
  extractedStrings: string[];
  staticFindings: string[];
  integrityStatus: 'VERIFIED' | 'FLAGGED';
} {
  const sha256Hash = crypto.createHash('sha256').update(params.buffer).digest('hex');
  const head = params.buffer.subarray(0, 16);
  const magicBytesHex = head.toString('hex').toUpperCase();

  let detectedFormat = 'Unknown Binary / Data';
  if (magicBytesHex.startsWith('25504446')) detectedFormat = 'PDF Document (%PDF)';
  else if (magicBytesHex.startsWith('89504E470D0A1A0A')) detectedFormat = 'PNG Image';
  else if (magicBytesHex.startsWith('FFD8FF')) detectedFormat = 'JPEG Image';
  else if (magicBytesHex.startsWith('504B0304')) detectedFormat = 'ZIP / Office OpenXML Archive';
  else if (magicBytesHex.startsWith('4D5A')) detectedFormat = 'Windows PE Executable (MZ)';
  else if (magicBytesHex.startsWith('7F454C46')) detectedFormat = 'Linux ELF Executable';
  else {
    const sample = params.buffer.subarray(0, Math.min(params.buffer.length, 512));
    let printable = 0;
    for (const byte of sample) {
      if ((byte >= 32 && byte <= 126) || byte === 9 || byte === 10 || byte === 13) printable += 1;
    }
    if (sample.length > 0 && printable / sample.length > 0.88) {
      detectedFormat = 'Plain Text / Structured Log / CSV / JSON';
    }
  }

  const freq = new Array<number>(256).fill(0);
  for (const byte of params.buffer) {
    freq[byte] += 1;
  }
  let entropy = 0;
  const len = params.buffer.length || 1;
  for (let i = 0; i < 256; i++) {
    if (freq[i] > 0) {
      const p = freq[i] / len;
      entropy -= p * Math.log2(p);
    }
  }
  const entropyScore = Number(entropy.toFixed(2));

  const asciiText = params.buffer.subarray(0, 128_000).toString('latin1');
  const iocRegex = /(https?:\/\/[^\s"'<>]{4,80}|[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|\b\d{1,3}(?:\.\d{1,3}){3}\b|<script|powershell|cmd\.exe|CreateObject)/gi;
  const matches = asciiText.match(iocRegex) || [];
  const extractedStrings = Array.from(new Set(matches)).slice(0, 25);

  const staticFindings: string[] = [];
  let integrityStatus: 'VERIFIED' | 'FLAGGED' = 'VERIFIED';

  if (detectedFormat.includes('Executable')) {
    staticFindings.push(`Executable binary signature detected (${detectedFormat}). File held statically and never executed.`);
    integrityStatus = 'FLAGGED';
  }
  if (params.fileName.toLowerCase().endsWith('.pdf') && !detectedFormat.includes('PDF')) {
    staticFindings.push(`Extension mismatch: filename ends with .pdf but magic bytes indicate ${detectedFormat}.`);
    integrityStatus = 'FLAGGED';
  }
  if (entropyScore >= 7.3) {
    staticFindings.push(`High Shannon entropy (${entropyScore}/8.00) suggests compressed, encrypted, or packed payload.`);
  }
  if (extractedStrings.some((s) => /<script|powershell|cmd\.exe|CreateObject/i.test(s))) {
    staticFindings.push('Suspicious script/command strings detected inside static payload.');
    integrityStatus = 'FLAGGED';
  }
  if (staticFindings.length === 0) {
    staticFindings.push('Static inspection completed: no executable magic bytes, extension mismatches, or script markers found.');
  }

  return {
    sha256Hash,
    magicBytesHex,
    detectedFormat,
    entropyScore,
    extractedStrings,
    staticFindings,
    integrityStatus
  };
}
