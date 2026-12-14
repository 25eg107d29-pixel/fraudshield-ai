import crypto from 'node:crypto';
import net from 'node:net';
import type { NextFunction, Request, Response } from 'express';
import { query, queryOne, rawQueryOne, type QueryExecutor } from './db.ts';

export type UserRole = 'USER' | 'INVESTIGATOR' | 'ADMIN' | 'SUPER_ADMIN';
export type FirewallRuleType = 'IP_BLOCK' | 'PATTERN_BLOCK' | 'RATE_LIMIT' | 'PATH_PROTECT';
export type FirewallAction = 'BLOCK' | 'CHALLENGE' | 'LOG';

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  role: UserRole;
  department: string;
  status: string;
  mfaEnabled: boolean;
}

declare global {
  namespace Express {
    interface Request {
      authUser?: AuthUser;
      sessionId?: string;
    }
  }
}

export function asyncHandler(
  fn: (req: Request, res: Response, next: NextFunction) => Promise<void> | void
) {
  return (req: Request, res: Response, next: NextFunction): void => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

const rateBuckets = new Map<string, { count: number; windowStart: number }>();

function pruneRateBuckets(now: number): void {
  if (rateBuckets.size < 400) return;
  for (const [k, v] of rateBuckets.entries()) {
    if (now - v.windowStart > 60_000) {
      rateBuckets.delete(k);
    }
  }
}

export function isLoopbackIp(ip: string): boolean {
  const clean = ip.trim().toLowerCase();
  return clean === '127.0.0.1' || clean === '::1' || clean === '::ffff:127.0.0.1' || clean === 'localhost';
}

export function isSafeBoundedRegex(pattern: string): { valid: boolean; reason?: string; regex?: RegExp } {
  const trimmed = pattern.trim();
  if (trimmed.length < 3 || trimmed.length > 120) {
    return { valid: false, reason: 'PATTERN_BLOCK regex must be between 3 and 120 characters.' };
  }
  // Reject nested/adjacent quantifiers prone to catastrophic backtracking (ReDoS)
  if (
    /(?:\+|\*|\{\d+,?\d*\})\s*(?:\+|\*|\?|\{)/.test(trimmed) ||
    /\([^)]*(?:\+|\*|\{[^}]*\})[^)]*\)\s*(?:\+|\*|\?|\{)/.test(trimmed) ||
    trimmed === '.*' ||
    trimmed === '.+'
  ) {
    return { valid: false, reason: 'Regex rejected: nested quantifiers or wildcard catch-alls are unsafe.' };
  }
  try {
    const regex = new RegExp(trimmed, 'i');
    if (regex.test('') || regex.test('/api/health') || regex.test('/api/auth/login') || regex.test('/api/firewall/rules')) {
      return {
        valid: false,
        reason: 'Regex is too broad and would match standard health, auth, or firewall endpoints.'
      };
    }
    return { valid: true, regex };
  } catch {
    return { valid: false, reason: 'Invalid regular expression syntax.' };
  }
}

export function validateFirewallRuleInput(input: {
  name: unknown;
  ruleType: unknown;
  pattern: unknown;
  action: unknown;
}): { ok: true; name: string; ruleType: FirewallRuleType; pattern: string; action: FirewallAction } | { ok: false; error: string } {
  const name = typeof input.name === 'string' ? input.name.trim() : '';
  const ruleType = typeof input.ruleType === 'string' ? input.ruleType.trim() : '';
  const pattern = typeof input.pattern === 'string' ? input.pattern.trim() : '';
  const action = typeof input.action === 'string' ? input.action.trim() : 'BLOCK';

  if (name.length < 2 || name.length > 100) {
    return { ok: false, error: 'Rule name must be between 2 and 100 characters.' };
  }
  if (!['IP_BLOCK', 'PATTERN_BLOCK', 'RATE_LIMIT', 'PATH_PROTECT'].includes(ruleType)) {
    return { ok: false, error: 'Invalid ruleType. Allowed: IP_BLOCK, PATTERN_BLOCK, RATE_LIMIT, PATH_PROTECT.' };
  }
  if (!['BLOCK', 'CHALLENGE', 'LOG'].includes(action)) {
    return { ok: false, error: 'Invalid action. Allowed: BLOCK, CHALLENGE, LOG.' };
  }

  if (ruleType === 'IP_BLOCK') {
    if (net.isIP(pattern) === 0) {
      return { ok: false, error: 'IP_BLOCK pattern must be a valid IPv4 or IPv6 address.' };
    }
    if (isLoopbackIp(pattern)) {
      return { ok: false, error: 'Loopback addresses (127.0.0.1 / ::1) cannot be blocked.' };
    }
  } else if (ruleType === 'PATTERN_BLOCK') {
    const check = isSafeBoundedRegex(pattern);
    if (!check.valid) {
      return { ok: false, error: check.reason || 'Unsafe pattern.' };
    }
  } else if (ruleType === 'RATE_LIMIT') {
    if (!/^\d+$/.test(pattern)) {
      return { ok: false, error: 'RATE_LIMIT pattern must be a positive integer (requests per minute).' };
    }
    const num = Number(pattern);
    if (!Number.isInteger(num) || num < 5 || num > 10000) {
      return { ok: false, error: 'RATE_LIMIT must be between 5 and 10,000 requests per minute.' };
    }
  } else if (ruleType === 'PATH_PROTECT') {
    if (!pattern.startsWith('/api/') || /\s/.test(pattern) || pattern.length > 120) {
      return { ok: false, error: 'PATH_PROTECT pattern must be an /api/... path prefix without whitespace (max 120 chars).' };
    }
    if (
      action !== 'LOG' &&
      (pattern.startsWith('/api/health') || pattern.startsWith('/api/auth') || pattern.startsWith('/api/firewall'))
    ) {
      return { ok: false, error: 'Cannot set BLOCK/CHALLENGE on /api/health, /api/auth, or /api/firewall.' };
    }
  }

  return {
    ok: true,
    name,
    ruleType: ruleType as FirewallRuleType,
    pattern,
    action: action as FirewallAction
  };
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split(':');
  if (parts.length !== 2) return false;
  const [salt, keyHex] = parts;
  const keyBuf = Buffer.from(keyHex, 'hex');
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  if (keyBuf.length !== derivedBuf.length) return false;
  return crypto.timingSafeEqual(keyBuf, derivedBuf);
}

export function generateToken(): string {
  return crypto.randomBytes(32).toString('hex');
}

export function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim().length > 0) {
    return forwarded.split(',')[0].trim();
  }
  return req.ip || req.socket.remoteAddress || '127.0.0.1';
}

export async function writeAuditLog(params: {
  actorId?: string | null;
  actorEmail: string;
  actorRole: string;
  action: string;
  targetType: string;
  targetId: string;
  details: string;
  ipAddress: string;
}): Promise<void> {
  await query(
    `INSERT INTO fraudshield.audit_logs (id, actor_id, actor_email, actor_role, action, target_type, target_id, details, ip_address, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
    [
      crypto.randomUUID(),
      params.actorId ?? null,
      params.actorEmail,
      params.actorRole,
      params.action,
      params.targetType,
      params.targetId,
      params.details,
      params.ipAddress,
      new Date().toISOString()
    ]
  );
}

export async function recordSecurityEvent(params: {
  eventType: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  sourceIp: string;
  path: string;
  userId?: string | null;
  ruleId?: string | null;
  details: string;
}): Promise<void> {
  await query(
    `INSERT INTO fraudshield.security_events (id, event_type, severity, source_ip, path, user_id, rule_id, details, created_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
    [
      crypto.randomUUID(),
      params.eventType,
      params.severity,
      params.sourceIp,
      params.path,
      params.userId ?? null,
      params.ruleId ?? null,
      params.details,
      new Date().toISOString()
    ]
  );
}

export async function createNotification(params: {
  userId: string;
  title: string;
  message: string;
  category: string;
}): Promise<void> {
  await query(
    `INSERT INTO fraudshield.notifications (id, user_id, title, message, category, is_read, created_at)
     VALUES ($1, $2, $3, $4, $5, 0, $6)`,
    [
      crypto.randomUUID(),
      params.userId,
      params.title,
      params.message,
      params.category,
      new Date().toISOString()
    ]
  );
}

export async function getSettingNumber(
  key: string,
  fallback: number,
  executor?: QueryExecutor
): Promise<number> {
  const row = executor
    ? await rawQueryOne<{ value: string }>('SELECT value FROM fraudshield.system_settings WHERE key = $1', [key], executor)
    : await queryOne<{ value: string }>('SELECT value FROM fraudshield.system_settings WHERE key = $1', [key]);
  if (!row) return fallback;
  const parsed = Number(row.value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function pathMatchesPrefix(reqPath: string, prefix: string): boolean {
  const normPath = reqPath.split('?')[0];
  const normPrefix = prefix.endsWith('/') && prefix.length > 1 ? prefix.slice(0, -1) : prefix;
  return normPath === normPrefix || normPath.startsWith(`${normPrefix}/`);
}

/**
 * Pure read-only dry-run evaluator for Admin Firewall testing.
 * Never mutates hit_count, security_events, or live rate-limit buckets.
 */
export async function evaluateFirewallDryRun(params: {
  testIp: string;
  testPath: string;
  testPayload: string;
  simulatedRequestCount: number;
}): Promise<{
  dryRun: true;
  decision: 'BLOCKED' | 'CHALLENGED' | 'LOGGED' | 'ALLOWED';
  matchedRules: Array<{ id: string; name: string; ruleType: string; action: string; reason: string }>;
  enforcementLayer: string;
}> {
  const { rows: rules } = await query<{
    id: string;
    name: string;
    rule_type: string;
    pattern: string;
    action: string;
  }>('SELECT id, name, rule_type, pattern, action FROM fraudshield.firewall_rules WHERE enabled = 1');

  const inspect = `${params.testPath} ${params.testPayload}`.slice(0, 8192);
  const matched: Array<{ id: string; name: string; ruleType: string; action: string; reason: string }> = [];

  for (const r of rules) {
    if (r.rule_type === 'IP_BLOCK' && params.testIp.trim() === r.pattern.trim()) {
      matched.push({ id: r.id, name: r.name, ruleType: r.rule_type, action: r.action, reason: `Source IP matched ${r.pattern}` });
    } else if (r.rule_type === 'PATTERN_BLOCK') {
      const check = isSafeBoundedRegex(r.pattern);
      if (check.valid && check.regex && !params.testPath.startsWith('/api/firewall') && check.regex.test(inspect)) {
        matched.push({ id: r.id, name: r.name, ruleType: r.rule_type, action: r.action, reason: `Matched bounded regex "${r.pattern}"` });
      }
    } else if (r.rule_type === 'PATH_PROTECT' && pathMatchesPrefix(params.testPath, r.pattern)) {
      matched.push({ id: r.id, name: r.name, ruleType: r.rule_type, action: r.action, reason: `Path matched protected prefix "${r.pattern}"` });
    } else if (r.rule_type === 'RATE_LIMIT') {
      const limit = Math.max(5, Number(r.pattern) || 120);
      if (params.simulatedRequestCount > limit) {
        matched.push({
          id: r.id,
          name: r.name,
          ruleType: r.rule_type,
          action: r.action,
          reason: `Simulated rate ${params.simulatedRequestCount}/min exceeds limit ${limit}/min`
        });
      }
    }
  }

  let decision: 'BLOCKED' | 'CHALLENGED' | 'LOGGED' | 'ALLOWED' = 'ALLOWED';
  if (matched.some((m) => m.action === 'BLOCK')) decision = 'BLOCKED';
  else if (matched.some((m) => m.action === 'CHALLENGE')) decision = 'CHALLENGED';
  else if (matched.length > 0) decision = 'LOGGED';

  return {
    dryRun: true,
    decision,
    matchedRules: matched,
    enforcementLayer: 'Express Application-Layer Middleware (Dry-Run Simulation — No Live Counters Modified)'
  };
}

/**
 * Application-layer Express middleware enforcing persisted firewall rules on /api/* requests.
 * Note: This is Express middleware inside Node.js, not an external Nginx/ModSecurity WAF.
 */
export async function firewallMiddleware(req: Request, res: Response, next: NextFunction): Promise<void> {
  if (!req.path.startsWith('/api') || req.path === '/api/health' || req.path === '/api/system/capabilities') {
    next();
    return;
  }

  try {
    const now = Date.now();
    pruneRateBuckets(now);

    const clientIp = getClientIp(req);

    const { rows: rules } = await query<{
      id: string;
      name: string;
      rule_type: string;
      pattern: string;
      action: string;
    }>('SELECT id, name, rule_type, pattern, action FROM fraudshield.firewall_rules WHERE enabled = 1');

    // Baseline auth endpoint brute-force protection (independent of configurable rules)
    if (req.path === '/api/auth/login' || req.path === '/api/auth/forgot-password' || req.path === '/api/auth/reset-password') {
      const authKey = `auth:${clientIp}:${req.path}`;
      const authBucket = rateBuckets.get(authKey);
      if (!authBucket || now - authBucket.windowStart > 60_000) {
        rateBuckets.set(authKey, { count: 1, windowStart: now });
      } else {
        authBucket.count += 1;
        if (authBucket.count > 30) {
          await recordSecurityEvent({
            eventType: 'AUTH_RATE_LIMIT',
            severity: 'HIGH',
            sourceIp: clientIp,
            path: req.originalUrl,
            details: `Authentication endpoint exceeded 30 requests/min (${authBucket.count})`
          });
          res.setHeader('Retry-After', '60');
          res.status(429).json({
            error: 'Too many authentication attempts. Please wait 60 seconds and try again.',
            enforcementLayer: 'Express Application-Layer Middleware'
          });
          return;
        }
      }
    }

    const serializedBody = req.body ? JSON.stringify(req.body) : '';
    const inspectString = `${req.originalUrl} ${serializedBody}`.slice(0, 8192);

    for (const rule of rules) {
      if (rule.rule_type === 'IP_BLOCK' && clientIp === rule.pattern.trim()) {
        await query('UPDATE fraudshield.firewall_rules SET hit_count = hit_count + 1 WHERE id = $1', [rule.id]);
        await recordSecurityEvent({
          eventType: rule.action === 'CHALLENGE' ? 'FIREWALL_CHALLENGE' : 'FIREWALL_IP_BLOCK',
          severity: rule.action === 'LOG' ? 'LOW' : 'HIGH',
          sourceIp: clientIp,
          path: req.originalUrl,
          ruleId: rule.id,
          details: `Matched Express firewall rule "${rule.name}" (${rule.pattern}) [${rule.action}]`
        });
        if (rule.action === 'BLOCK' || rule.action === 'CHALLENGE') {
          res.status(403).json({
            error:
              rule.action === 'CHALLENGE'
                ? `Request challenged by Express firewall rule: ${rule.name}`
                : `Request blocked by Express firewall rule: ${rule.name}`,
            challengeRequired: rule.action === 'CHALLENGE',
            enforcementLayer: 'Express Application-Layer Middleware'
          });
          return;
        }
      }

      if (rule.rule_type === 'PATTERN_BLOCK' && !req.path.startsWith('/api/firewall')) {
        const check = isSafeBoundedRegex(rule.pattern);
        if (check.valid && check.regex && check.regex.test(inspectString)) {
          await query('UPDATE fraudshield.firewall_rules SET hit_count = hit_count + 1 WHERE id = $1', [rule.id]);
          await recordSecurityEvent({
            eventType: rule.action === 'CHALLENGE' ? 'FIREWALL_CHALLENGE' : 'FIREWALL_PATTERN_MATCH',
            severity: rule.action === 'LOG' ? 'MEDIUM' : 'HIGH',
            sourceIp: clientIp,
            path: req.originalUrl,
            ruleId: rule.id,
            details: `Payload/URL matched bounded rule "${rule.name}" [${rule.action}]`
          });
          if (rule.action === 'BLOCK' || rule.action === 'CHALLENGE') {
            res.status(403).json({
              error:
                rule.action === 'CHALLENGE'
                  ? `Request challenged by pattern rule: ${rule.name}`
                  : `Request blocked by pattern rule: ${rule.name}`,
              challengeRequired: rule.action === 'CHALLENGE',
              enforcementLayer: 'Express Application-Layer Middleware'
            });
            return;
          }
        }
      }

      if (rule.rule_type === 'PATH_PROTECT' && pathMatchesPrefix(req.path, rule.pattern)) {
        await query('UPDATE fraudshield.firewall_rules SET hit_count = hit_count + 1 WHERE id = $1', [rule.id]);
        await recordSecurityEvent({
          eventType: 'FIREWALL_PATH_PROTECT',
          severity: rule.action === 'LOG' ? 'LOW' : 'MEDIUM',
          sourceIp: clientIp,
          path: req.originalUrl,
          ruleId: rule.id,
          details: `Protected path access matched "${rule.name}" (${rule.pattern}) [${rule.action}]`
        });
        if (rule.action === 'BLOCK' || rule.action === 'CHALLENGE') {
          res.status(403).json({
            error: `Path protected by Express firewall rule: ${rule.name}`,
            challengeRequired: rule.action === 'CHALLENGE',
            enforcementLayer: 'Express Application-Layer Middleware'
          });
          return;
        }
      }

      if (rule.rule_type === 'RATE_LIMIT') {
        const limit = Math.max(5, Math.min(10000, Number(rule.pattern) || 120));
        const bucketKey = `${clientIp}:${rule.id}`;
        const existing = rateBuckets.get(bucketKey);
        let currentCount = 1;
        if (!existing || now - existing.windowStart > 60_000) {
          rateBuckets.set(bucketKey, { count: 1, windowStart: now });
        } else {
          existing.count += 1;
          currentCount = existing.count;
        }
        res.setHeader('X-RateLimit-Limit', String(limit));
        res.setHeader('X-RateLimit-Remaining', String(Math.max(0, limit - currentCount)));

        if (currentCount > limit) {
          await query('UPDATE fraudshield.firewall_rules SET hit_count = hit_count + 1 WHERE id = $1', [rule.id]);
          await recordSecurityEvent({
            eventType: 'RATE_LIMIT_EXCEEDED',
            severity: 'MEDIUM',
            sourceIp: clientIp,
            path: req.originalUrl,
            ruleId: rule.id,
            details: `Exceeded ${limit} requests/min (${currentCount}) [${rule.action}]`
          });
          if (rule.action === 'BLOCK' || rule.action === 'CHALLENGE') {
            res.setHeader('Retry-After', '60');
            res.status(429).json({
              error: `Rate limit exceeded (${limit}/min) enforced by rule: ${rule.name}`,
              enforcementLayer: 'Express Application-Layer Middleware'
            });
            return;
          }
        }
      }
    }

    next();
  } catch (err) {
    next(err);
  }
}

export async function requireAuth(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    const rawToken = header.slice('Bearer '.length).trim();
    if (!rawToken) {
      res.status(401).json({ error: 'Invalid authentication token' });
      return;
    }

    const tokenHash = hashToken(rawToken);
    const row = await queryOne<{
      session_id: string;
      expires_at: string;
      revoked: number;
      id: string;
      email: string;
      name: string;
      role: UserRole;
      department: string;
      status: string;
      mfa_enabled: number;
    }>(
      `SELECT s.id AS session_id, s.expires_at, s.revoked,
              u.id, u.email, u.name, u.role, u.department, u.status, u.mfa_enabled
       FROM fraudshield.sessions s
       JOIN fraudshield.users u ON u.id = s.user_id
       WHERE s.token_hash = $1`,
      [tokenHash]
    );

    if (!row || row.revoked === 1 || new Date(row.expires_at).getTime() < Date.now()) {
      res.status(401).json({ error: 'Session expired or revoked' });
      return;
    }

    if (row.status === 'SUSPENDED') {
      res.status(403).json({ error: 'Account is currently suspended' });
      return;
    }

    req.sessionId = row.session_id;
    req.authUser = {
      id: row.id,
      email: row.email,
      name: row.name,
      role: row.role,
      department: row.department,
      status: row.status,
      mfaEnabled: row.mfa_enabled === 1
    };
    next();
  } catch (err) {
    next(err);
  }
}

export function requireRole(...allowedRoles: UserRole[]) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    try {
      if (!req.authUser) {
        res.status(401).json({ error: 'Authentication required' });
        return;
      }
      if (!allowedRoles.includes(req.authUser.role)) {
        await recordSecurityEvent({
          eventType: 'RBAC_ACCESS_DENIED',
          severity: 'MEDIUM',
          sourceIp: getClientIp(req),
          path: req.originalUrl,
          userId: req.authUser.id,
          details: `Role ${req.authUser.role} attempted access requiring ${allowedRoles.join(', ')}`
        });
        res.status(403).json({ error: `Access restricted. Required role: ${allowedRoles.join(' or ')}` });
        return;
      }
      next();
    } catch (err) {
      next(err);
    }
  };
}
