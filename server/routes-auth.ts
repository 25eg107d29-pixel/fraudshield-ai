import crypto from 'node:crypto';
import type { Express, Request, Response } from 'express';
import { query, queryOne, withTransaction } from './db.ts';
import { DEMO_ACCOUNTS } from './seed.ts';
import {
  asyncHandler,
  generateToken,
  getClientIp,
  hashPassword,
  hashToken,
  recordSecurityEvent,
  requireAuth,
  verifyPassword,
  writeAuditLog
} from './security.ts';

export function registerAuthRoutes(app: Express): void {
  // Public Contact Form
  app.post(
    '/api/contact',
    asyncHandler(async (req: Request, res: Response) => {
      const { name, email, organization, subject, message } = req.body ?? {};
      if (!name || !email || !subject || !message) {
        res.status(400).json({ error: 'Name, email, subject, and message are required.' });
        return;
      }
      if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        res.status(400).json({ error: 'Please provide a valid email address.' });
        return;
      }
      const id = crypto.randomUUID();
      const now = new Date().toISOString();
      await query(
        `INSERT INTO fraudshield.contact_submissions (id, name, email, organization, subject, message, status, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, 'NEW', $7)`,
        [id, String(name).trim(), String(email).trim(), String(organization || '').trim(), String(subject).trim(), String(message).trim(), now]
      );

      await writeAuditLog({
        actorEmail: String(email).trim(),
        actorRole: 'PUBLIC',
        action: 'CONTACT_SUBMITTED',
        targetType: 'CONTACT',
        targetId: id,
        details: `Subject: ${String(subject).trim()}`,
        ipAddress: getClientIp(req)
      });

      res.status(201).json({ id, message: 'Inquiry recorded in PostgreSQL (fraudshield schema) for administrator review.' });
    })
  );

  // Public Register
  app.post(
    '/api/auth/register',
    asyncHandler(async (req: Request, res: Response) => {
      const { name, email, password, department } = req.body ?? {};
      if (!name || !email || !password) {
        res.status(400).json({ error: 'Full name, email, and password are required.' });
        return;
      }
      const cleanEmail = String(email).trim().toLowerCase();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
        res.status(400).json({ error: 'Invalid email address format.' });
        return;
      }
      if (String(password).length < 8) {
        res.status(400).json({ error: 'Password must be at least 8 characters long.' });
        return;
      }

      const existing = await queryOne<{ id: string }>('SELECT id FROM fraudshield.users WHERE email = $1', [cleanEmail]);
      if (existing) {
        res.status(409).json({ error: 'An account with this email already exists.' });
        return;
      }

      const id = crypto.randomUUID();
      const now = new Date().toISOString();
      const backupCode = `FS-USR-${Math.floor(1000 + Math.random() * 9000)}`;
      const cleanName = String(name).trim();
      const cleanDepartment = String(department || 'Personal Account').trim();
      const rawToken = generateToken();
      const sessionId = crypto.randomUUID();
      const expiresAt = new Date(Date.now() + 24 * 3600_000).toISOString();
      const ipAddress = getClientIp(req);

      await withTransaction(async (client) => {
        await client.query(
          `INSERT INTO fraudshield.users (id, email, name, role, department, password_hash, status, mfa_enabled, mfa_backup_code, created_at, last_login_at)
           VALUES ($1, $2, $3, 'USER', $4, $5, 'ACTIVE', 0, $6, $7, $8)`,
          [id, cleanEmail, cleanName, cleanDepartment, hashPassword(String(password)), backupCode, now, now]
        );

        await client.query(
          `INSERT INTO fraudshield.notifications (id, user_id, title, message, category, is_read, created_at)
           VALUES ($1, $2, $3, $4, 'SECURITY', 0, $5)`,
          [crypto.randomUUID(), id, 'Welcome to FraudShield AI', 'Your account is active. Review Profile & Security to enable MFA preferences.', now]
        );

        await client.query(
          `INSERT INTO fraudshield.sessions (id, token_hash, user_id, ip_address, user_agent, created_at, expires_at, revoked)
           VALUES ($1, $2, $3, $4, $5, $6, $7, 0)`,
          [sessionId, hashToken(rawToken), id, ipAddress, req.headers['user-agent'] || 'Unknown', now, expiresAt]
        );
      });

      await writeAuditLog({
        actorId: id,
        actorEmail: cleanEmail,
        actorRole: 'USER',
        action: 'USER_REGISTERED',
        targetType: 'USER',
        targetId: id,
        details: 'New account registered via public registration form.',
        ipAddress
      });

      res.status(201).json({
        token: rawToken,
        user: {
          id,
          email: cleanEmail,
          name: cleanName,
          role: 'USER',
          department: cleanDepartment,
          status: 'ACTIVE',
          mfaEnabled: false
        }
      });
    })
  );

  // Public Login
  app.post(
    '/api/auth/login',
    asyncHandler(async (req: Request, res: Response) => {
      const { email, password } = req.body ?? {};
      if (!email || !password) {
        res.status(400).json({ error: 'Email and password are required.' });
        return;
      }
      const cleanEmail = String(email).trim().toLowerCase();
      const user = await queryOne<{
        id: string;
        email: string;
        name: string;
        role: string;
        department: string;
        password_hash: string;
        status: string;
        mfa_enabled: number;
      }>('SELECT id, email, name, role, department, password_hash, status, mfa_enabled FROM fraudshield.users WHERE email = $1', [cleanEmail]);

      if (!user || !verifyPassword(String(password), user.password_hash)) {
        await recordSecurityEvent({
          eventType: 'LOGIN_FAILED',
          severity: 'MEDIUM',
          sourceIp: getClientIp(req),
          path: '/api/auth/login',
          userId: user?.id ?? null,
          details: `Failed sign-in attempt for ${cleanEmail}`
        });
        res.status(401).json({ error: 'Invalid email or password.' });
        return;
      }

      if (user.status === 'SUSPENDED') {
        res.status(403).json({ error: 'Account is suspended. Contact an administrator.' });
        return;
      }

      const now = new Date().toISOString();
      const rawToken = generateToken();
      const sessionId = crypto.randomUUID();
      const expiresAt = new Date(Date.now() + 24 * 3600_000).toISOString();
      const ipAddress = getClientIp(req);

      await withTransaction(async (client) => {
        await client.query('UPDATE fraudshield.users SET last_login_at = $1 WHERE id = $2', [now, user.id]);
        await client.query(
          `INSERT INTO fraudshield.sessions (id, token_hash, user_id, ip_address, user_agent, created_at, expires_at, revoked)
           VALUES ($1, $2, $3, $4, $5, $6, $7, 0)`,
          [sessionId, hashToken(rawToken), user.id, ipAddress, req.headers['user-agent'] || 'Unknown', now, expiresAt]
        );
      });

      await writeAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        actorRole: user.role,
        action: 'USER_LOGIN',
        targetType: 'SESSION',
        targetId: sessionId,
        details: 'Authenticated via password verification.',
        ipAddress
      });

      res.json({
        token: rawToken,
        user: {
          id: user.id,
          email: user.email,
          name: user.name,
          role: user.role,
          department: user.department,
          status: user.status,
          mfaEnabled: user.mfa_enabled === 1
        }
      });
    })
  );

  // Clearly labeled synthetic Demo Account list (emails + roles only, no password secrets leaked)
  app.get('/api/auth/demo-roles', (_req: Request, res: Response) => {
    res.json({
      demoMode: true,
      note: 'Synthetic demo accounts for previewing role-based access control.',
      accounts: DEMO_ACCOUNTS.map((a) => ({
        id: a.id,
        email: a.email,
        name: a.name,
        role: a.role,
        department: a.department
      }))
    });
  });

  // One-click Demo Role Switch / Sign-in (explicitly for synthetic demo accounts)
  app.post(
    '/api/auth/demo-login',
    asyncHandler(async (req: Request, res: Response) => {
      const { role } = req.body ?? {};
      const demoAcc = DEMO_ACCOUNTS.find((a) => a.role === role);
      if (!demoAcc) {
        res.status(400).json({ error: 'Unknown demo role requested.' });
        return;
      }

      const user = await queryOne<{
        id: string;
        email: string;
        name: string;
        role: string;
        department: string;
        status: string;
        mfa_enabled: number;
      }>('SELECT id, email, name, role, department, status, mfa_enabled FROM fraudshield.users WHERE id = $1', [demoAcc.id]);

      if (!user) {
        res.status(404).json({ error: 'Demo account not found. Super-Admin can re-seed demo data.' });
        return;
      }

      if (user.status === 'SUSPENDED') {
        res.status(403).json({ error: 'This demo account was suspended by an admin.' });
        return;
      }

      const now = new Date().toISOString();
      const rawToken = generateToken();
      const sessionId = crypto.randomUUID();
      const expiresAt = new Date(Date.now() + 24 * 3600_000).toISOString();
      const ipAddress = getClientIp(req);

      await withTransaction(async (client) => {
        await client.query('UPDATE fraudshield.users SET last_login_at = $1 WHERE id = $2', [now, user.id]);
        await client.query(
          `INSERT INTO fraudshield.sessions (id, token_hash, user_id, ip_address, user_agent, created_at, expires_at, revoked)
           VALUES ($1, $2, $3, $4, $5, $6, $7, 0)`,
          [sessionId, hashToken(rawToken), user.id, ipAddress, req.headers['user-agent'] || 'Unknown', now, expiresAt]
        );
      });

      await writeAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        actorRole: user.role,
        action: 'DEMO_ROLE_LOGIN',
        targetType: 'SESSION',
        targetId: sessionId,
        details: `Signed into synthetic demo role ${user.role}.`,
        ipAddress
      });

      res.json({
        token: rawToken,
        user: {
          id: user.id,
          email: user.email,
          name: user.name,
          role: user.role,
          department: user.department,
          status: user.status,
          mfaEnabled: user.mfa_enabled === 1
        }
      });
    })
  );

  app.post(
    '/api/auth/logout',
    requireAuth,
    asyncHandler(async (req: Request, res: Response) => {
      if (req.sessionId) {
        await query('UPDATE fraudshield.sessions SET revoked = 1 WHERE id = $1', [req.sessionId]);
      }
      if (req.authUser) {
        await writeAuditLog({
          actorId: req.authUser.id,
          actorEmail: req.authUser.email,
          actorRole: req.authUser.role,
          action: 'USER_LOGOUT',
          targetType: 'SESSION',
          targetId: req.sessionId || 'unknown',
          details: 'Session revoked via logout.',
          ipAddress: getClientIp(req)
        });
      }
      res.json({ ok: true });
    })
  );

  app.get('/api/auth/me', requireAuth, (req: Request, res: Response) => {
    res.json({ user: req.authUser });
  });

  // Forgot & Reset Password (persisted in PostgreSQL; returns preview reset code since no SMTP server is available)
  app.post(
    '/api/auth/forgot-password',
    asyncHandler(async (req: Request, res: Response) => {
      const { email } = req.body ?? {};
      const cleanEmail = String(email || '').trim().toLowerCase();
      if (!cleanEmail) {
        res.status(400).json({ error: 'Email is required.' });
        return;
      }

      const user = await queryOne<{ id: string; email: string; role: string }>(
        'SELECT id, email, role FROM fraudshield.users WHERE email = $1',
        [cleanEmail]
      );

      if (!user) {
        res.json({
          message: 'If an account matches that email, a reset token has been generated.',
          smtpAvailable: false
        });
        return;
      }

      const token = `RST-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
      const now = new Date();
      const expiresAt = new Date(now.getTime() + 30 * 60_000).toISOString();
      await query(
        `INSERT INTO fraudshield.password_resets (id, user_id, token, expires_at, used, created_at)
         VALUES ($1, $2, $3, $4, 0, $5)`,
        [crypto.randomUUID(), user.id, token, expiresAt, now.toISOString()]
      );

      await writeAuditLog({
        actorId: user.id,
        actorEmail: user.email,
        actorRole: user.role,
        action: 'PASSWORD_RESET_REQUESTED',
        targetType: 'USER',
        targetId: user.id,
        details: 'Generated time-limited password reset token.',
        ipAddress: getClientIp(req)
      });

      res.json({
        message: 'Reset token generated in PostgreSQL (fraudshield schema). Because no SMTP mail server runs in this preview container, the preview token is shown below.',
        smtpAvailable: false,
        previewResetToken: token,
        expiresAt
      });
    })
  );

  app.post(
    '/api/auth/reset-password',
    asyncHandler(async (req: Request, res: Response) => {
      const { token, newPassword } = req.body ?? {};
      if (!token || !newPassword || String(newPassword).length < 8) {
        res.status(400).json({ error: 'Valid reset token and new password (min 8 characters) are required.' });
        return;
      }

      const row = await queryOne<{
        id: string;
        user_id: string;
        expires_at: string;
        used: number;
        email: string;
        role: string;
      }>(
        `SELECT pr.id, pr.user_id, pr.expires_at, pr.used, u.email, u.role
         FROM fraudshield.password_resets pr
         JOIN fraudshield.users u ON u.id = pr.user_id
         WHERE pr.token = $1`,
        [String(token).trim()]
      );

      if (!row || row.used === 1 || new Date(row.expires_at).getTime() < Date.now()) {
        res.status(400).json({ error: 'Reset token is invalid or expired.' });
        return;
      }

      await withTransaction(async (client) => {
        await client.query('UPDATE fraudshield.users SET password_hash = $1 WHERE id = $2', [hashPassword(String(newPassword)), row.user_id]);
        await client.query('UPDATE fraudshield.password_resets SET used = 1 WHERE id = $1', [row.id]);
        await client.query('UPDATE fraudshield.sessions SET revoked = 1 WHERE user_id = $1', [row.user_id]);
      });

      await writeAuditLog({
        actorId: row.user_id,
        actorEmail: row.email,
        actorRole: row.role,
        action: 'PASSWORD_RESET_COMPLETED',
        targetType: 'USER',
        targetId: row.user_id,
        details: 'Password updated and prior active sessions revoked.',
        ipAddress: getClientIp(req)
      });

      res.json({ message: 'Password updated successfully. You may now sign in with your new password.' });
    })
  );

  // Profile & Security
  app.get(
    '/api/profile/sessions',
    requireAuth,
    asyncHandler(async (req: Request, res: Response) => {
      const userRow = await queryOne<{
        mfa_backup_code: string | null;
        created_at: string;
        last_login_at: string | null;
      }>('SELECT mfa_backup_code, created_at, last_login_at FROM fraudshield.users WHERE id = $1', [req.authUser!.id]);

      const { rows: sessions } = await query(
        `SELECT id, ip_address, user_agent, created_at, expires_at, revoked
         FROM fraudshield.sessions WHERE user_id = $1 ORDER BY created_at DESC LIMIT 15`,
        [req.authUser!.id]
      );

      res.json({
        mfaBackupCode: userRow?.mfa_backup_code || null,
        createdAt: userRow?.created_at,
        lastLoginAt: userRow?.last_login_at,
        currentSessionId: req.sessionId,
        sessions
      });
    })
  );

  app.put(
    '/api/profile',
    requireAuth,
    asyncHandler(async (req: Request, res: Response) => {
      const { name, department, mfaEnabled } = req.body ?? {};
      if (!name || String(name).trim().length < 2) {
        res.status(400).json({ error: 'Name must be at least 2 characters.' });
        return;
      }
      const mfaVal = typeof mfaEnabled === 'boolean' ? (mfaEnabled ? 1 : 0) : req.authUser!.mfaEnabled ? 1 : 0;
      const cleanName = String(name).trim();
      const cleanDept = String(department || req.authUser!.department).trim();

      await query('UPDATE fraudshield.users SET name = $1, department = $2, mfa_enabled = $3 WHERE id = $4', [
        cleanName,
        cleanDept,
        mfaVal,
        req.authUser!.id
      ]);

      await writeAuditLog({
        actorId: req.authUser!.id,
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.role,
        action: 'PROFILE_UPDATED',
        targetType: 'USER',
        targetId: req.authUser!.id,
        details: `Updated profile (MFA=${mfaVal === 1}).`,
        ipAddress: getClientIp(req)
      });

      res.json({
        user: {
          ...req.authUser!,
          name: cleanName,
          department: cleanDept,
          mfaEnabled: mfaVal === 1
        }
      });
    })
  );

  app.put(
    '/api/profile/password',
    requireAuth,
    asyncHandler(async (req: Request, res: Response) => {
      const { currentPassword, newPassword } = req.body ?? {};
      if (!currentPassword || !newPassword || String(newPassword).length < 8) {
        res.status(400).json({ error: 'Current password and new password (min 8 chars) are required.' });
        return;
      }
      const row = await queryOne<{ password_hash: string }>('SELECT password_hash FROM fraudshield.users WHERE id = $1', [req.authUser!.id]);
      if (!row || !verifyPassword(String(currentPassword), row.password_hash)) {
        res.status(400).json({ error: 'Current password is incorrect.' });
        return;
      }
      await query('UPDATE fraudshield.users SET password_hash = $1 WHERE id = $2', [hashPassword(String(newPassword)), req.authUser!.id]);
      await writeAuditLog({
        actorId: req.authUser!.id,
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.role,
        action: 'PASSWORD_CHANGED',
        targetType: 'USER',
        targetId: req.authUser!.id,
        details: 'User changed account password.',
        ipAddress: getClientIp(req)
      });
      res.json({ message: 'Password updated successfully.' });
    })
  );

  app.delete(
    '/api/profile/sessions/:sessionId',
    requireAuth,
    asyncHandler(async (req: Request, res: Response) => {
      const targetId = String(req.params.sessionId);
      const result = await query('UPDATE fraudshield.sessions SET revoked = 1 WHERE id = $1 AND user_id = $2', [targetId, req.authUser!.id]);
      if ((result.rowCount ?? 0) === 0) {
        res.status(404).json({ error: 'Session not found.' });
        return;
      }
      await writeAuditLog({
        actorId: req.authUser!.id,
        actorEmail: req.authUser!.email,
        actorRole: req.authUser!.role,
        action: 'SESSION_REVOKED',
        targetType: 'SESSION',
        targetId,
        details: 'User revoked an active session.',
        ipAddress: getClientIp(req)
      });
      res.json({ ok: true });
    })
  );
}
