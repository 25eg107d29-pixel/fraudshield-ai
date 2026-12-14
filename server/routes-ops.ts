import crypto from 'node:crypto';
import net from 'node:net';
import type { Express, Request, Response } from 'express';
import { db } from './db.ts';
import { formatGeminiError, isGeminiConfigured, runGeminiAssistantChat, runGeminiRiskAssessment } from './gemini.ts';
import {
  analyzeFileStatic,
  evaluateTransactionRules,
  scanEmailStatic,
  scanSmsStatic,
  scanUrlStatic
} from './rules.ts';
import {
  createNotification,
  evaluateFirewallDryRun,
  getClientIp,
  getSettingNumber,
  isLoopbackIp,
  recordSecurityEvent,
  requireAuth,
  requireRole,
  validateFirewallRuleInput,
  writeAuditLog
} from './security.ts';
import { seedDemoDataIfEmpty } from './seed.ts';

function isPrivileged(role: string): boolean {
  return role === 'INVESTIGATOR' || role === 'ADMIN' || role === 'SUPER_ADMIN';
}

function parseJsonStringArray(raw: unknown): string[] {
  if (typeof raw !== 'string' || !raw.trim()) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.map((v) => String(v)) : [];
  } catch {
    return [];
  }
}

function haversineKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const R = 6371;
  const dLat = ((lat2 - lat1) * Math.PI) / 180;
  const dLon = ((lon2 - lon1) * Math.PI) / 180;
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos((lat1 * Math.PI) / 180) * Math.cos((lat2 * Math.PI) / 180) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
  return 2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

export function registerOpsRoutes(app: Express): void {
  // System capability & runtime transparency endpoint
  app.get('/api/system/capabilities', (_req: Request, res: Response) => {
    res.json({
      runtime: {
        nodeVersion: process.version,
        webFramework: 'React 19 + TypeScript + Vite 8 + Tailwind CSS v4',
        apiServer: 'Node.js Express REST API (substituting Java 21 Spring Boot, as JDK/Maven are absent in container)',
        database: 'SQLite via Node 22 node:sqlite DatabaseSync (substituting MySQL 8 daemon, as mysqld is absent in container)',
        mlEngine: 'Transparent Deterministic Rule Engine + Optional Server-Side Gemini AI (gemini-4-hydrogen) — no Python FastAPI service running in container',
        firewallLayer: 'Express Application-Layer Middleware (IP block, regex pattern guard, burst rate-limiting persisted in SQLite) — no external Nginx/Docker WAF running',
        geminiConfigured: isGeminiConfigured(),
        smtpConfigured: false
      },
      architectureReferenceAvailable: true
    });
  });

  // Dashboard aggregates derived strictly from persisted SQLite rows
  app.get('/api/dashboard', requireAuth, (req: Request, res: Response) => {
    const user = req.authUser!;
    const scopeSql = isPrivileged(user.role) ? '1=1' : 'user_id = ?';
    const scopeParams = isPrivileged(user.role) ? [] : [user.id];

    const txStats = db.prepare(`
      SELECT
        COUNT(*) as totalCount,
        COALESCE(SUM(CASE WHEN status != 'ARCHIVED' THEN amount ELSE 0 END), 0) as totalVolume,
        COALESCE(SUM(CASE WHEN risk_level IN ('HIGH','CRITICAL') AND status != 'ARCHIVED' THEN 1 ELSE 0 END), 0) as highRiskCount,
        COALESCE(SUM(CASE WHEN status = 'BLOCKED' THEN 1 ELSE 0 END), 0) as blockedCount,
        COALESCE(AVG(CASE WHEN status != 'ARCHIVED' THEN risk_score END), 0) as avgRiskScore
      FROM transactions WHERE ${scopeSql} AND status != 'ARCHIVED'
    `).get(...scopeParams) as {
      totalCount: number;
      totalVolume: number;
      highRiskCount: number;
      blockedCount: number;
      avgRiskScore: number;
    };

    const openAlerts = (
      db.prepare(`SELECT COUNT(*) as cnt FROM alerts WHERE ${scopeSql} AND status IN ('OPEN','ACKNOWLEDGED','ESCALATED')`).get(...scopeParams) as {
        cnt: number;
      }
    ).cnt;

    const activeComplaints = (
      db.prepare(`SELECT COUNT(*) as cnt FROM complaints WHERE ${scopeSql} AND status != 'CLOSED'`).get(...scopeParams) as { cnt: number }
    ).cnt;

    const totalScans = (
      db.prepare(`SELECT COUNT(*) as cnt FROM scan_history WHERE ${scopeSql}`).get(...scopeParams) as { cnt: number }
    ).cnt;

    const evidenceCount = (
      db.prepare(`SELECT COUNT(*) as cnt FROM evidence_items WHERE ${scopeSql}`).get(...scopeParams) as { cnt: number }
    ).cnt;

    const riskDistribution = db.prepare(`
      SELECT risk_level as level, COUNT(*) as count
      FROM transactions WHERE ${scopeSql} AND status != 'ARCHIVED'
      GROUP BY risk_level
    `).all(...scopeParams) as Array<{ level: string; count: number }>;

    const recentTransactions = db.prepare(`
      SELECT id, reference_code, merchant, amount, currency, tx_type, risk_score, risk_level, status, occurred_at
      FROM transactions WHERE ${scopeSql} AND status != 'ARCHIVED'
      ORDER BY occurred_at DESC LIMIT 6
    `).all(...scopeParams);

    const recentAlerts = db.prepare(`
      SELECT id, title, severity, category, status, created_at
      FROM alerts WHERE ${scopeSql}
      ORDER BY created_at DESC LIMIT 5
    `).all(...scopeParams);

    const trendRows = db.prepare(`
      SELECT substr(occurred_at, 1, 10) as day,
             COUNT(*) as count,
             ROUND(AVG(risk_score), 1) as avgScore,
             COALESCE(SUM(amount), 0) as volume
      FROM transactions WHERE ${scopeSql} AND status != 'ARCHIVED'
      GROUP BY substr(occurred_at, 1, 10)
      ORDER BY day ASC LIMIT 14
    `).all(...scopeParams);

    res.json({
      kpis: {
        totalTransactions: txStats.totalCount,
        totalVolume: Math.round(txStats.totalVolume * 100) / 100,
        highRiskCount: txStats.highRiskCount,
        blockedCount: txStats.blockedCount,
        avgRiskScore: Math.round((txStats.avgRiskScore || 0) * 10) / 10,
        openAlerts,
        activeComplaints,
        totalScans,
        evidenceCount
      },
      riskDistribution,
      trendRows,
      recentTransactions,
      recentAlerts
    });
  });

  // TRANSACTIONS CRUD + ANALYZE + EXPORT
  app.get('/api/transactions', requireAuth, (req: Request, res: Response) => {
    const user = req.authUser!;
    const {
      search = '',
      txType = '',
      riskLevel = '',
      status = '',
      minAmount = '',
      maxAmount = '',
      dateFrom = '',
      dateTo = '',
      includeArchived = 'false',
      sortBy = 'occurred_at',
      sortDir = 'desc',
      page = '1',
      pageSize = '10'
    } = req.query as Record<string, string>;

    const where: string[] = [];
    const params: (string | number)[] = [];

    if (!isPrivileged(user.role)) {
      where.push('user_id = ?');
      params.push(user.id);
    }

    if (includeArchived !== 'true' && status !== 'ARCHIVED') {
      where.push("status != 'ARCHIVED'");
    }
    if (search.trim()) {
      where.push('(merchant LIKE ? OR reference_code LIKE ? OR counterparty LIKE ? OR location_city LIKE ?)');
      const pat = `%${search.trim()}%`;
      params.push(pat, pat, pat, pat);
    }
    if (txType) {
      where.push('tx_type = ?');
      params.push(txType);
    }
    if (riskLevel) {
      where.push('risk_level = ?');
      params.push(riskLevel);
    }
    if (status) {
      where.push('status = ?');
      params.push(status);
    }
    if (minAmount && !Number.isNaN(Number(minAmount))) {
      where.push('amount >= ?');
      params.push(Number(minAmount));
    }
    if (maxAmount && !Number.isNaN(Number(maxAmount))) {
      where.push('amount <= ?');
      params.push(Number(maxAmount));
    }
    if (dateFrom) {
      where.push('occurred_at >= ?');
      params.push(dateFrom);
    }
    if (dateTo) {
      where.push('occurred_at <= ?');
      params.push(`${dateTo}T23:59:59.999Z`);
    }

    const allowedSorts: Record<string, string> = {
      occurred_at: 'occurred_at',
      amount: 'amount',
      risk_score: 'risk_score',
      merchant: 'merchant'
    };
    const sortCol = allowedSorts[sortBy] || 'occurred_at';
    const dir = sortDir.toLowerCase() === 'asc' ? 'ASC' : 'DESC';

    const whereClause = where.length > 0 ? `WHERE ${where.join(' AND ')}` : '';
    const total = (db.prepare(`SELECT COUNT(*) as cnt FROM transactions ${whereClause}`).get(...params) as { cnt: number }).cnt;

    const p = Math.max(1, Number(page) || 1);
    const ps = Math.min(50, Math.max(1, Number(pageSize) || 10));
    const offset = (p - 1) * ps;

    const rows = db.prepare(`
      SELECT * FROM transactions ${whereClause}
      ORDER BY ${sortCol} ${dir}
      LIMIT ? OFFSET ?
    `).all(...params, ps, offset);

    res.json({ items: rows, total, page: p, pageSize: ps });
  });

  app.get('/api/transactions/export', requireAuth, (req: Request, res: Response) => {
    const user = req.authUser!;
    const rows = (
      isPrivileged(user.role)
        ? db.prepare('SELECT * FROM transactions ORDER BY occurred_at DESC').all()
        : db.prepare('SELECT * FROM transactions WHERE user_id = ? ORDER BY occurred_at DESC').all(user.id)
    ) as Array<Record<string, unknown>>;

    const headers = ['reference_code', 'merchant', 'counterparty', 'amount', 'currency', 'tx_type', 'channel', 'ip_address', 'location_city', 'location_country', 'risk_score', 'risk_level', 'status', 'occurred_at'];
    const csvLines = [
      headers.join(','),
      ...rows.map((r) =>
        headers
          .map((h) => `"${String(r[h] ?? '').replace(/"/g, '""')}"`)
          .join(',')
      )
    ];

    writeAuditLog({
      actorId: user.id,
      actorEmail: user.email,
      actorRole: user.role,
      action: 'TRANSACTIONS_EXPORTED',
      targetType: 'TRANSACTION',
      targetId: 'csv-export',
      details: `Exported ${rows.length} transaction records.`,
      ipAddress: getClientIp(req)
    });

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="fraudshield-transactions.csv"');
    res.send(csvLines.join('\n'));
  });

  app.get('/api/transactions/:id', requireAuth, (req: Request, res: Response) => {
    const tx = db.prepare('SELECT * FROM transactions WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!tx) {
      res.status(404).json({ error: 'Transaction not found.' });
      return;
    }
    if (!isPrivileged(req.authUser!.role) && tx.user_id !== req.authUser!.id) {
      res.status(403).json({ error: 'Access denied.' });
      return;
    }
    res.json({ transaction: tx });
  });

  app.post('/api/transactions', requireAuth, (req: Request, res: Response) => {
    const user = req.authUser!;
    const {
      merchant,
      counterparty = '',
      amount,
      currency = 'USD',
      txType = 'CARD_CNP',
      channel = 'Web Portal',
      ipAddress = getClientIp(req),
      deviceId = null,
      locationCity = 'Seattle',
      locationCountry = 'United States',
      lat = 47.6062,
      lng = -122.3321,
      notes = '',
      occurredAt = new Date().toISOString()
    } = req.body ?? {};

    const cleanMerchant = typeof merchant === 'string' ? merchant.trim() : '';
    const numAmount = Number(amount);
    if (!cleanMerchant || !Number.isFinite(numAmount) || numAmount <= 0 || numAmount > 1_000_000_000) {
      res.status(400).json({ error: 'Merchant and a valid positive transaction amount (<= 1,000,000,000) are required.' });
      return;
    }

    const numLat = Number(lat);
    const numLng = Number(lng);
    if (!Number.isFinite(numLat) || numLat < -90 || numLat > 90 || !Number.isFinite(numLng) || numLng < -180 || numLng > 180) {
      res.status(400).json({ error: 'Latitude (-90..90) and longitude (-180..180) must be valid numbers.' });
      return;
    }

    if (deviceId) {
      const dev = db.prepare('SELECT id, user_id FROM devices WHERE id = ?').get(String(deviceId)) as
        | { id: string; user_id: string }
        | undefined;
      if (!dev || (!isPrivileged(user.role) && dev.user_id !== user.id)) {
        res.status(403).json({ error: 'Referenced device does not exist or does not belong to this account.' });
        return;
      }
    }

    const assessment = evaluateTransactionRules({
      userId: user.id,
      amount: numAmount,
      currency: String(currency),
      merchant: cleanMerchant,
      counterparty: String(counterparty),
      txType: String(txType),
      channel: String(channel),
      ipAddress: String(ipAddress),
      deviceId: deviceId ? String(deviceId) : null,
      locationCountry: String(locationCountry),
      occurredAt: String(occurredAt)
    });

    const id = crypto.randomUUID();
    const ref = `FS-TX-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`;
    const now = new Date().toISOString();
    const status = assessment.riskLevel === 'CRITICAL' ? 'FLAGGED' : assessment.riskLevel === 'HIGH' ? 'UNDER_REVIEW' : 'CLEARED';

    db.prepare(`
      INSERT INTO transactions (
        id, user_id, reference_code, merchant, counterparty, amount, currency, tx_type, channel,
        ip_address, device_id, location_city, location_country, lat, lng,
        risk_score, risk_level, fraud_category, factors_json, explanation, recommended_action, analysis_engine,
        status, notes, occurred_at, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      user.id,
      ref,
      String(merchant).trim(),
      String(counterparty).trim(),
      Number(amount),
      String(currency),
      String(txType),
      String(channel),
      String(ipAddress),
      deviceId ? String(deviceId) : null,
      String(locationCity),
      String(locationCountry),
      Number(lat) || 0,
      Number(lng) || 0,
      assessment.riskScore,
      assessment.riskLevel,
      assessment.category,
      JSON.stringify(assessment.factors),
      assessment.explanation,
      assessment.recommendedAction,
      assessment.analysisEngine,
      status,
      String(notes),
      String(occurredAt),
      now,
      now
    );

    if (assessment.riskLevel === 'HIGH' || assessment.riskLevel === 'CRITICAL') {
      db.prepare(`
        INSERT INTO alerts (id, user_id, transaction_id, title, severity, category, description, status, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
      `).run(
        crypto.randomUUID(),
        user.id,
        id,
        `Risk Alert: ${String(merchant).trim()} (${ref})`,
        assessment.riskLevel,
        assessment.category,
        assessment.explanation,
        now,
        now
      );
      createNotification({
        userId: user.id,
        title: `${assessment.riskLevel} Risk Transaction Detected`,
        message: `${ref} (${amount} ${currency}) scored ${assessment.riskScore}/100 via deterministic rules.`,
        category: 'ALERT'
      });
    }

    writeAuditLog({
      actorId: user.id,
      actorEmail: user.email,
      actorRole: user.role,
      action: 'TRANSACTION_CREATED',
      targetType: 'TRANSACTION',
      targetId: id,
      details: `Created ${ref} ($${amount} ${currency}), rule score ${assessment.riskScore}/100.`,
      ipAddress: getClientIp(req)
    });

    const created = db.prepare('SELECT * FROM transactions WHERE id = ?').get(id);
    res.status(201).json({ transaction: created });
  });

  app.put('/api/transactions/:id', requireAuth, (req: Request, res: Response) => {
    const existing = db.prepare('SELECT * FROM transactions WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Transaction not found.' });
      return;
    }
    if (!isPrivileged(req.authUser!.role) && existing.user_id !== req.authUser!.id) {
      res.status(403).json({ error: 'Access denied.' });
      return;
    }

    const { merchant, counterparty, amount, status, notes } = req.body ?? {};
    const nextMerchant = merchant !== undefined ? String(merchant).trim() : String(existing.merchant);
    if (!nextMerchant) {
      res.status(400).json({ error: 'Merchant name cannot be empty.' });
      return;
    }
    let nextAmount = Number(existing.amount);
    if (amount !== undefined) {
      const parsed = Number(amount);
      if (!Number.isFinite(parsed) || parsed <= 0 || parsed > 1_000_000_000) {
        res.status(400).json({ error: 'Amount must be a positive finite number.' });
        return;
      }
      nextAmount = parsed;
    }
    const nextCounterparty = counterparty !== undefined ? String(counterparty).trim() : String(existing.counterparty);
    const validStatuses = ['CLEARED', 'FLAGGED', 'UNDER_REVIEW', 'BLOCKED', 'ARCHIVED'];
    if (status !== undefined && !validStatuses.includes(String(status))) {
      res.status(400).json({ error: 'Invalid transaction status.' });
      return;
    }
    const nextStatus = status !== undefined ? String(status) : String(existing.status);
    const nextNotes = notes !== undefined ? String(notes) : String(existing.notes);
    const now = new Date().toISOString();

    db.prepare(`
      UPDATE transactions SET merchant = ?, counterparty = ?, amount = ?, status = ?, notes = ?, updated_at = ?
      WHERE id = ?
    `).run(nextMerchant, nextCounterparty, nextAmount, nextStatus, nextNotes, now, req.params.id);

    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'TRANSACTION_UPDATED',
      targetType: 'TRANSACTION',
      targetId: req.params.id,
      details: `Updated status=${nextStatus}, amount=${nextAmount}.`,
      ipAddress: getClientIp(req)
    });

    const updated = db.prepare('SELECT * FROM transactions WHERE id = ?').get(req.params.id);
    res.json({ transaction: updated });
  });

  app.post('/api/transactions/:id/analyze', requireAuth, async (req: Request, res: Response) => {
    const existing = db.prepare('SELECT * FROM transactions WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Transaction not found.' });
      return;
    }
    if (!isPrivileged(req.authUser!.role) && existing.user_id !== req.authUser!.id) {
      res.status(403).json({ error: 'Access denied.' });
      return;
    }

    const useAi = Boolean(req.body?.useAi);
    const baseline = evaluateTransactionRules({
      userId: String(existing.user_id),
      amount: Number(existing.amount),
      currency: String(existing.currency),
      merchant: String(existing.merchant),
      counterparty: String(existing.counterparty),
      txType: String(existing.tx_type),
      channel: String(existing.channel),
      ipAddress: String(existing.ip_address),
      deviceId: existing.device_id ? String(existing.device_id) : null,
      locationCountry: String(existing.location_country),
      occurredAt: String(existing.occurred_at)
    });

    let finalAssessment = baseline;
    let fallbackUsed = false;
    let providerError: string | null = null;
    if (useAi) {
      if (!isGeminiConfigured()) {
        fallbackUsed = true;
        providerError = 'GEMINI_API_KEY is not configured in server environment secrets.';
        finalAssessment = {
          ...baseline,
          analysisEngine: `${baseline.analysisEngine} (Deterministic Fallback — Not AI Generated)`
        };
      } else {
        try {
          finalAssessment = await runGeminiRiskAssessment({
            scanType: 'TRANSACTION',
            payload: existing,
            baselineRuleResult: baseline
          });
        } catch (err) {
          fallbackUsed = true;
          providerError = formatGeminiError(err);
          finalAssessment = {
            ...baseline,
            analysisEngine: `${baseline.analysisEngine} (Deterministic Fallback — Not AI Generated)`
          };
        }
      }
    }

    const now = new Date().toISOString();
    db.prepare(`
      UPDATE transactions
      SET risk_score = ?, risk_level = ?, fraud_category = ?, factors_json = ?, explanation = ?, recommended_action = ?, analysis_engine = ?, updated_at = ?
      WHERE id = ?
    `).run(
      finalAssessment.riskScore,
      finalAssessment.riskLevel,
      finalAssessment.category,
      JSON.stringify(finalAssessment.factors),
      finalAssessment.explanation,
      finalAssessment.recommendedAction,
      finalAssessment.analysisEngine,
      now,
      req.params.id
    );

    const updated = db.prepare('SELECT * FROM transactions WHERE id = ?').get(req.params.id);
    res.json({ transaction: updated, assessment: finalAssessment, fallbackUsed, providerError });
  });

  // FRAUD & THREAT SCANNERS (Transaction, URL, SMS, Email) + HISTORY
  app.post('/api/scanners/fraud', requireAuth, async (req: Request, res: Response) => {
    const { merchant, counterparty = '', amount, currency = 'USD', txType = 'WIRE_INTERNATIONAL', channel = 'Web Portal', ipAddress = '127.0.0.1', locationCountry = 'United States', useAi = false } = req.body ?? {};
    const numAmount = Number(amount);
    if (!merchant || !String(merchant).trim() || !Number.isFinite(numAmount) || numAmount <= 0 || numAmount > 1_000_000_000) {
      res.status(400).json({ error: 'Merchant/recipient and a positive finite amount are required.' });
      return;
    }

    const baseline = evaluateTransactionRules({
      userId: req.authUser!.id,
      amount: numAmount,
      currency: String(currency),
      merchant: String(merchant).trim(),
      counterparty: String(counterparty),
      txType: String(txType),
      channel: String(channel),
      ipAddress: String(ipAddress),
      locationCountry: String(locationCountry),
      occurredAt: new Date().toISOString()
    });

    let assessment = baseline;
    let fallbackUsed = false;
    let providerError: string | null = null;
    if (useAi) {
      if (!isGeminiConfigured()) {
        fallbackUsed = true;
        providerError = 'GEMINI_API_KEY is not configured in server environment secrets.';
        assessment = { ...baseline, analysisEngine: `${baseline.analysisEngine} (Deterministic Fallback — Not AI Generated)` };
      } else {
        try {
          assessment = await runGeminiRiskAssessment({
            scanType: 'TRANSACTION',
            payload: { merchant, counterparty, amount: numAmount, currency, txType, channel, ipAddress, locationCountry },
            baselineRuleResult: baseline
          });
        } catch (err) {
          fallbackUsed = true;
          providerError = formatGeminiError(err);
          assessment = { ...baseline, analysisEngine: `${baseline.analysisEngine} (Deterministic Fallback — Not AI Generated)` };
        }
      }
    }

    const scanId = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare(`
      INSERT INTO scan_history (id, user_id, scan_type, target_summary, payload_json, risk_score, risk_level, category, factors_json, explanation, recommended_action, analysis_engine, created_at)
      VALUES (?, ?, 'TRANSACTION', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      scanId,
      req.authUser!.id,
      `${String(merchant).trim()} (${numAmount} ${currency})`,
      JSON.stringify({ merchant: String(merchant).trim(), counterparty, amount: numAmount, currency, txType, channel, ipAddress, locationCountry }),
      assessment.riskScore,
      assessment.riskLevel,
      assessment.category,
      JSON.stringify(assessment.factors),
      assessment.explanation,
      assessment.recommendedAction,
      assessment.analysisEngine,
      now
    );

    res.status(201).json({ id: scanId, assessment, createdAt: now, fallbackUsed, providerError });
  });

  app.post('/api/scanners/url', requireAuth, async (req: Request, res: Response) => {
    const { url, useAi = false } = req.body ?? {};
    if (!url || !String(url).trim()) {
      res.status(400).json({ error: 'URL is required.' });
      return;
    }
    const baseline = scanUrlStatic(String(url));
    let assessment = baseline;
    let fallbackUsed = false;
    let providerError: string | null = null;
    if (useAi) {
      if (!isGeminiConfigured()) {
        fallbackUsed = true;
        providerError = 'GEMINI_API_KEY is not configured in server environment secrets.';
        assessment = { ...baseline, analysisEngine: `${baseline.analysisEngine} (Deterministic Fallback — Not AI Generated)` };
      } else {
        try {
          assessment = await runGeminiRiskAssessment({
            scanType: 'URL',
            payload: { url },
            baselineRuleResult: baseline
          });
        } catch (err) {
          fallbackUsed = true;
          providerError = formatGeminiError(err);
          assessment = { ...baseline, analysisEngine: `${baseline.analysisEngine} (Deterministic Fallback — Not AI Generated)` };
        }
      }
    }

    const scanId = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare(`
      INSERT INTO scan_history (id, user_id, scan_type, target_summary, payload_json, risk_score, risk_level, category, factors_json, explanation, recommended_action, analysis_engine, created_at)
      VALUES (?, ?, 'URL', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      scanId,
      req.authUser!.id,
      String(url).trim().slice(0, 140),
      JSON.stringify({ url }),
      assessment.riskScore,
      assessment.riskLevel,
      assessment.category,
      JSON.stringify(assessment.factors),
      assessment.explanation,
      assessment.recommendedAction,
      assessment.analysisEngine,
      now
    );

    res.status(201).json({ id: scanId, assessment, createdAt: now, fallbackUsed, providerError });
  });

  app.post('/api/scanners/sms', requireAuth, async (req: Request, res: Response) => {
    const { sender = '', message, useAi = false } = req.body ?? {};
    if (!message || !String(message).trim()) {
      res.status(400).json({ error: 'SMS message content is required.' });
      return;
    }
    const baseline = scanSmsStatic(String(message), String(sender));
    let assessment = baseline;
    let fallbackUsed = false;
    let providerError: string | null = null;
    if (useAi) {
      if (!isGeminiConfigured()) {
        fallbackUsed = true;
        providerError = 'GEMINI_API_KEY is not configured in server environment secrets.';
        assessment = { ...baseline, analysisEngine: `${baseline.analysisEngine} (Deterministic Fallback — Not AI Generated)` };
      } else {
        try {
          assessment = await runGeminiRiskAssessment({
            scanType: 'SMS',
            payload: { sender, message },
            baselineRuleResult: baseline
          });
        } catch (err) {
          fallbackUsed = true;
          providerError = formatGeminiError(err);
          assessment = { ...baseline, analysisEngine: `${baseline.analysisEngine} (Deterministic Fallback — Not AI Generated)` };
        }
      }
    }

    const scanId = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare(`
      INSERT INTO scan_history (id, user_id, scan_type, target_summary, payload_json, risk_score, risk_level, category, factors_json, explanation, recommended_action, analysis_engine, created_at)
      VALUES (?, ?, 'SMS', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      scanId,
      req.authUser!.id,
      String(message).trim().slice(0, 120),
      JSON.stringify({ sender, message }),
      assessment.riskScore,
      assessment.riskLevel,
      assessment.category,
      JSON.stringify(assessment.factors),
      assessment.explanation,
      assessment.recommendedAction,
      assessment.analysisEngine,
      now
    );

    res.status(201).json({ id: scanId, assessment, createdAt: now, fallbackUsed, providerError });
  });

  app.post('/api/scanners/email', requireAuth, async (req: Request, res: Response) => {
    const { sender = '', subject = '', headers = '', body, useAi = false } = req.body ?? {};
    if (!body || !String(body).trim()) {
      res.status(400).json({ error: 'Email body is required.' });
      return;
    }
    const baseline = scanEmailStatic({ sender: String(sender), subject: String(subject), headers: String(headers), body: String(body) });
    let assessment = baseline;
    let fallbackUsed = false;
    let providerError: string | null = null;
    if (useAi) {
      if (!isGeminiConfigured()) {
        fallbackUsed = true;
        providerError = 'GEMINI_API_KEY is not configured in server environment secrets.';
        assessment = { ...baseline, analysisEngine: `${baseline.analysisEngine} (Deterministic Fallback — Not AI Generated)` };
      } else {
        try {
          assessment = await runGeminiRiskAssessment({
            scanType: 'EMAIL',
            payload: { sender, subject, headers, body },
            baselineRuleResult: baseline
          });
        } catch (err) {
          fallbackUsed = true;
          providerError = formatGeminiError(err);
          assessment = { ...baseline, analysisEngine: `${baseline.analysisEngine} (Deterministic Fallback — Not AI Generated)` };
        }
      }
    }

    const scanId = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare(`
      INSERT INTO scan_history (id, user_id, scan_type, target_summary, payload_json, risk_score, risk_level, category, factors_json, explanation, recommended_action, analysis_engine, created_at)
      VALUES (?, ?, 'EMAIL', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      scanId,
      req.authUser!.id,
      `${subject || '(No Subject)'} — ${sender || 'Unknown Sender'}`.slice(0, 140),
      JSON.stringify({ sender, subject, headers, body }),
      assessment.riskScore,
      assessment.riskLevel,
      assessment.category,
      JSON.stringify(assessment.factors),
      assessment.explanation,
      assessment.recommendedAction,
      assessment.analysisEngine,
      now
    );

    res.status(201).json({ id: scanId, assessment, createdAt: now, fallbackUsed, providerError });
  });

  app.get('/api/scanners/history', requireAuth, (req: Request, res: Response) => {
    const { scanType = '', search = '' } = req.query as Record<string, string>;
    const where: string[] = [];
    const params: string[] = [];
    if (!isPrivileged(req.authUser!.role)) {
      where.push('user_id = ?');
      params.push(req.authUser!.id);
    }
    if (scanType) {
      where.push('scan_type = ?');
      params.push(scanType);
    }
    if (search.trim()) {
      where.push('(target_summary LIKE ? OR category LIKE ?)');
      params.push(`%${search.trim()}%`, `%${search.trim()}%`);
    }
    const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const rows = db.prepare(`SELECT * FROM scan_history ${clause} ORDER BY created_at DESC LIMIT 100`).all(...params);
    res.json({ items: rows });
  });

  app.delete('/api/scanners/history/:id', requireAuth, (req: Request, res: Response) => {
    const existing = db.prepare('SELECT user_id FROM scan_history WHERE id = ?').get(req.params.id) as { user_id: string } | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Scan record not found.' });
      return;
    }
    if (!isPrivileged(req.authUser!.role) && existing.user_id !== req.authUser!.id) {
      res.status(403).json({ error: 'Access denied.' });
      return;
    }
    db.prepare('DELETE FROM scan_history WHERE id = ?').run(req.params.id);
    res.json({ ok: true });
  });

  // ALERTS
  app.get('/api/alerts', requireAuth, (req: Request, res: Response) => {
    const { severity = '', status = '', search = '' } = req.query as Record<string, string>;
    const where: string[] = [];
    const params: string[] = [];
    if (!isPrivileged(req.authUser!.role)) {
      where.push('user_id = ?');
      params.push(req.authUser!.id);
    }
    if (severity) {
      where.push('severity = ?');
      params.push(severity);
    }
    if (status) {
      where.push('status = ?');
      params.push(status);
    }
    if (search.trim()) {
      where.push('(title LIKE ? OR description LIKE ? OR category LIKE ?)');
      const pat = `%${search.trim()}%`;
      params.push(pat, pat, pat);
    }
    const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const rows = db.prepare(`SELECT * FROM alerts ${clause} ORDER BY created_at DESC`).all(...params);
    res.json({ items: rows });
  });

  app.patch('/api/alerts/:id', requireAuth, (req: Request, res: Response) => {
    const existing = db.prepare('SELECT * FROM alerts WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Alert not found.' });
      return;
    }
    if (!isPrivileged(req.authUser!.role) && existing.user_id !== req.authUser!.id) {
      res.status(403).json({ error: 'Access denied.' });
      return;
    }
    const { status } = req.body ?? {};
    const allowed = ['OPEN', 'ACKNOWLEDGED', 'ESCALATED', 'RESOLVED', 'DISMISSED'];
    if (!allowed.includes(String(status))) {
      res.status(400).json({ error: 'Invalid alert status.' });
      return;
    }
    const now = new Date().toISOString();
    db.prepare('UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?').run(String(status), now, req.params.id);

    if (status === 'ESCALATED') {
      const incCode = `INC-${new Date().getFullYear()}-${Math.floor(100 + Math.random() * 899)}`;
      db.prepare(`
        INSERT INTO incidents (id, incident_code, title, severity, status, source_ip, affected_user_id, summary, playbook_json, assigned_to, created_at, updated_at)
        VALUES (?, ?, ?, ?, 'OPEN', '', ?, ?, ?, ?, ?, ?)
      `).run(
        crypto.randomUUID(),
        incCode,
        `Escalated Alert: ${String(existing.title)}`,
        String(existing.severity),
        String(existing.user_id),
        String(existing.description),
        JSON.stringify([
          { step: 'Review linked transaction & device trust', done: false },
          { step: 'Preserve relevant artifacts in Evidence Vault', done: false },
          { step: 'Determine containment or clearance action', done: false }
        ]),
        req.authUser!.id,
        now,
        now
      );
    }

    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'ALERT_STATUS_UPDATED',
      targetType: 'ALERT',
      targetId: req.params.id,
      details: `Changed alert status to ${status}.`,
      ipAddress: getClientIp(req)
    });

    const updated = db.prepare('SELECT * FROM alerts WHERE id = ?').get(req.params.id);
    res.json({ alert: updated });
  });

  // EVIDENCE VAULT (Static analysis only — never executes uploaded files)
  app.get('/api/evidence', requireAuth, (req: Request, res: Response) => {
    const rows = isPrivileged(req.authUser!.role)
      ? db.prepare('SELECT * FROM evidence_items ORDER BY created_at DESC').all()
      : db.prepare('SELECT * FROM evidence_items WHERE user_id = ? ORDER BY created_at DESC').all(req.authUser!.id);
    res.json({ items: rows });
  });

  app.post('/api/evidence', requireAuth, (req: Request, res: Response) => {
    const { title, fileName, mimeType = 'application/octet-stream', contentBase64, linkedTxId = null, linkedComplaintId = null } = req.body ?? {};
    if (!title || !fileName || !contentBase64) {
      res.status(400).json({ error: 'Title, fileName, and file content are required.' });
      return;
    }

    if (linkedTxId) {
      const txRow = db.prepare('SELECT id, user_id FROM transactions WHERE id = ?').get(String(linkedTxId)) as
        | { id: string; user_id: string }
        | undefined;
      if (!txRow || (!isPrivileged(req.authUser!.role) && txRow.user_id !== req.authUser!.id)) {
        res.status(403).json({ error: 'Linked transaction does not exist or is not accessible.' });
        return;
      }
    }

    if (linkedComplaintId) {
      const compRow = db.prepare('SELECT id, user_id FROM complaints WHERE id = ?').get(String(linkedComplaintId)) as
        | { id: string; user_id: string }
        | undefined;
      if (!compRow || (!isPrivileged(req.authUser!.role) && compRow.user_id !== req.authUser!.id)) {
        res.status(403).json({ error: 'Linked complaint does not exist or is not accessible.' });
        return;
      }
    }

    const cleanB64 = String(contentBase64).replace(/^data:[^;]+;base64,/, '');
    const buffer = Buffer.from(cleanB64, 'base64');
    if (buffer.length === 0 || buffer.length > 5 * 1024 * 1024) {
      res.status(400).json({ error: 'File size must be between 1 byte and 5 MB.' });
      return;
    }

    const analysis = analyzeFileStatic({
      fileName: String(fileName),
      mimeType: String(mimeType),
      buffer
    });

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare(`
      INSERT INTO evidence_items (
        id, user_id, title, file_name, mime_type, file_size, sha256_hash, magic_bytes_hex, detected_format,
        entropy_score, extracted_strings_json, static_findings_json, linked_tx_id, linked_complaint_id, integrity_status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      id,
      req.authUser!.id,
      String(title).trim(),
      String(fileName).trim(),
      String(mimeType),
      buffer.length,
      analysis.sha256Hash,
      analysis.magicBytesHex,
      analysis.detectedFormat,
      analysis.entropyScore,
      JSON.stringify(analysis.extractedStrings),
      JSON.stringify(analysis.staticFindings),
      linkedTxId ? String(linkedTxId) : null,
      linkedComplaintId ? String(linkedComplaintId) : null,
      analysis.integrityStatus,
      now
    );

    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'EVIDENCE_UPLOADED_STATIC',
      targetType: 'EVIDENCE',
      targetId: id,
      details: `Static analysis completed on "${fileName}" (SHA-256: ${analysis.sha256Hash.slice(0, 16)}...).`,
      ipAddress: getClientIp(req)
    });

    const item = db.prepare('SELECT * FROM evidence_items WHERE id = ?').get(id);
    res.status(201).json({ item });
  });

  app.delete('/api/evidence/:id', requireAuth, (req: Request, res: Response) => {
    const existing = db.prepare('SELECT user_id, file_name FROM evidence_items WHERE id = ?').get(req.params.id) as
      | { user_id: string; file_name: string }
      | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Evidence item not found.' });
      return;
    }
    if (!isPrivileged(req.authUser!.role) && existing.user_id !== req.authUser!.id) {
      res.status(403).json({ error: 'Access denied.' });
      return;
    }
    db.prepare('DELETE FROM evidence_items WHERE id = ?').run(req.params.id);
    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'EVIDENCE_DELETED',
      targetType: 'EVIDENCE',
      targetId: req.params.id,
      details: `Deleted evidence record "${existing.file_name}".`,
      ipAddress: getClientIp(req)
    });
    res.json({ ok: true });
  });

  // LOCATION INTELLIGENCE
  app.get('/api/locations', requireAuth, (req: Request, res: Response) => {
    const rows = isPrivileged(req.authUser!.role)
      ? db.prepare('SELECT * FROM location_events ORDER BY recorded_at DESC LIMIT 50').all()
      : db.prepare('SELECT * FROM location_events WHERE user_id = ? ORDER BY recorded_at DESC LIMIT 50').all(req.authUser!.id);
    res.json({ items: rows });
  });

  app.post('/api/locations', requireAuth, (req: Request, res: Response) => {
    const { city, country, lat, lng, ipAddress = getClientIp(req), hoursSinceLast = 1 } = req.body ?? {};
    if (!city || !country || lat === undefined || lng === undefined) {
      res.status(400).json({ error: 'City, country, latitude, and longitude are required.' });
      return;
    }

    const numLat = Number(lat);
    const numLng = Number(lng);
    const numHours = Number(hoursSinceLast);
    if (!Number.isFinite(numLat) || numLat < -90 || numLat > 90 || !Number.isFinite(numLng) || numLng < -180 || numLng > 180) {
      res.status(400).json({ error: 'Latitude must be between -90 and 90, and longitude between -180 and 180.' });
      return;
    }
    if (!Number.isFinite(numHours) || numHours <= 0 || numHours > 10000) {
      res.status(400).json({ error: 'Hours since last login must be greater than 0 and at most 10,000.' });
      return;
    }

    const lastEvent = db.prepare('SELECT lat, lng FROM location_events WHERE user_id = ? ORDER BY recorded_at DESC LIMIT 1').get(req.authUser!.id) as
      | { lat: number; lng: number }
      | undefined;

    let velocityKmh = 0;
    let impossibleTravel = 0;
    if (lastEvent) {
      const dist = haversineKm(lastEvent.lat, lastEvent.lng, numLat, numLng);
      const hrs = Math.max(0.05, numHours);
      velocityKmh = Math.round(dist / hrs);
      if (velocityKmh > 900) {
        impossibleTravel = 1;
      }
    }

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare(`
      INSERT INTO location_events (id, user_id, city, country, lat, lng, ip_address, velocity_kmh, impossible_travel, recorded_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(id, req.authUser!.id, String(city).trim(), String(country).trim(), numLat, numLng, String(ipAddress), velocityKmh, impossibleTravel, now);

    if (impossibleTravel === 1) {
      db.prepare(`
        INSERT INTO alerts (id, user_id, title, severity, category, description, status, created_at, updated_at)
        VALUES (?, ?, ?, 'HIGH', 'Impossible Travel Anomaly', ?, 'OPEN', ?, ?)
      `).run(
        crypto.randomUUID(),
        req.authUser!.id,
        `Impossible Travel Detected: ${city}, ${country}`,
        `Computed travel velocity of ${velocityKmh.toLocaleString()} km/h exceeds commercial aviation threshold (900 km/h).`,
        now,
        now
      );
    }

    const item = db.prepare('SELECT * FROM location_events WHERE id = ?').get(id);
    res.status(201).json({ item });
  });

  // DEVICE MONITORING
  app.get('/api/devices', requireAuth, (req: Request, res: Response) => {
    const rows = isPrivileged(req.authUser!.role)
      ? db.prepare('SELECT * FROM devices ORDER BY last_seen_at DESC').all()
      : db.prepare('SELECT * FROM devices WHERE user_id = ? ORDER BY last_seen_at DESC').all(req.authUser!.id);
    res.json({ items: rows });
  });

  app.post('/api/devices', requireAuth, (req: Request, res: Response) => {
    const { deviceName, deviceType = 'Desktop', os = 'Unknown OS', browser = 'Unknown Browser', ipAddress = getClientIp(req), location = 'Seattle, US' } = req.body ?? {};
    if (!deviceName) {
      res.status(400).json({ error: 'Device name is required.' });
      return;
    }
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const fp = `fp-${crypto.randomBytes(5).toString('hex')}`;
    const isSuspicious = /headless|tor|unknown|vm/i.test(`${deviceName} ${browser}`);
    const trustStatus = isSuspicious ? 'UNVERIFIED' : 'TRUSTED';
    const riskScore = isSuspicious ? 64 : 10;

    db.prepare(`
      INSERT INTO devices (id, user_id, device_name, device_type, os, browser, fingerprint, ip_address, location, trust_status, risk_score, last_seen_at, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(id, req.authUser!.id, String(deviceName).trim(), String(deviceType), String(os), String(browser), fp, String(ipAddress), String(location), trustStatus, riskScore, now, now);

    const item = db.prepare('SELECT * FROM devices WHERE id = ?').get(id);
    res.status(201).json({ item });
  });

  app.patch('/api/devices/:id', requireAuth, (req: Request, res: Response) => {
    const existing = db.prepare('SELECT * FROM devices WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Device not found.' });
      return;
    }
    if (!isPrivileged(req.authUser!.role) && existing.user_id !== req.authUser!.id) {
      res.status(403).json({ error: 'Access denied.' });
      return;
    }
    const { trustStatus } = req.body ?? {};
    const valid = ['TRUSTED', 'UNVERIFIED', 'QUARANTINED', 'REVOKED'];
    if (!valid.includes(String(trustStatus))) {
      res.status(400).json({ error: 'Invalid trust status.' });
      return;
    }
    const nextScore = trustStatus === 'TRUSTED' ? 8 : trustStatus === 'UNVERIFIED' ? 45 : 90;
    db.prepare('UPDATE devices SET trust_status = ?, risk_score = ? WHERE id = ?').run(String(trustStatus), nextScore, req.params.id);

    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: `DEVICE_${trustStatus}`,
      targetType: 'DEVICE',
      targetId: req.params.id,
      details: `Device "${existing.device_name}" set to ${trustStatus}.`,
      ipAddress: getClientIp(req)
    });

    const item = db.prepare('SELECT * FROM devices WHERE id = ?').get(req.params.id);
    res.json({ item });
  });

  // BEHAVIORAL ANALYSIS (derived from SQLite transactions + devices + locations)
  app.get('/api/behavioral', requireAuth, (req: Request, res: Response) => {
    const scopeSql = isPrivileged(req.authUser!.role) ? '1=1' : 'user_id = ?';
    const scopeParams = isPrivileged(req.authUser!.role) ? [] : [req.authUser!.id];

    const txs = db.prepare(`
      SELECT amount, channel, tx_type, occurred_at, risk_score, merchant
      FROM transactions WHERE ${scopeSql} AND status != 'ARCHIVED'
      ORDER BY occurred_at DESC
    `).all(...scopeParams) as Array<{
      amount: number;
      channel: string;
      tx_type: string;
      occurred_at: string;
      risk_score: number;
      merchant: string;
    }>;

    const amounts = txs.map((t) => t.amount);
    const avgAmount = amounts.length ? amounts.reduce((a, b) => a + b, 0) / amounts.length : 0;
    const variance = amounts.length ? amounts.reduce((sum, a) => sum + (a - avgAmount) ** 2, 0) / amounts.length : 0;
    const stdDev = Math.sqrt(variance);

    const channelMap = new Map<string, number>();
    const hourBuckets = new Array<number>(24).fill(0);
    const outliers: Array<{ merchant: string; amount: number; zScore: number; occurredAt: string }> = [];

    for (const tx of txs) {
      channelMap.set(tx.channel, (channelMap.get(tx.channel) || 0) + 1);
      const hr = new Date(tx.occurred_at).getUTCHours();
      if (!Number.isNaN(hr)) hourBuckets[hr] += 1;
      if (stdDev > 0) {
        const z = (tx.amount - avgAmount) / stdDev;
        if (z >= 1.2) {
          outliers.push({
            merchant: tx.merchant,
            amount: tx.amount,
            zScore: Number(z.toFixed(2)),
            occurredAt: tx.occurred_at
          });
        }
      }
    }

    res.json({
      baseline: {
        transactionCount: txs.length,
        avgAmount: Math.round(avgAmount * 100) / 100,
        stdDev: Math.round(stdDev * 100) / 100,
        outlierThreshold: Math.round((avgAmount + 1.5 * stdDev) * 100) / 100
      },
      channels: Array.from(channelMap.entries()).map(([channel, count]) => ({ channel, count })),
      hourlyDistribution: hourBuckets.map((count, hour) => ({ hour, count })),
      outliers
    });
  });

  // FRAUD-INTELLIGENCE RELATIONSHIP GRAPH (derived from SQLite entities)
  app.get('/api/graph', requireAuth, (req: Request, res: Response) => {
    const scopeSql = isPrivileged(req.authUser!.role) ? '1=1' : 'user_id = ?';
    const scopeParams = isPrivileged(req.authUser!.role) ? [] : [req.authUser!.id];

    const txs = db.prepare(`SELECT id, user_id, reference_code, merchant, counterparty, amount, ip_address, device_id, risk_score, risk_level FROM transactions WHERE ${scopeSql} AND status != 'ARCHIVED' LIMIT 30`).all(...scopeParams) as Array<{
      id: string;
      user_id: string;
      reference_code: string;
      merchant: string;
      counterparty: string;
      amount: number;
      ip_address: string;
      device_id: string | null;
      risk_score: number;
      risk_level: string;
    }>;

    const devices = db.prepare(`SELECT id, device_name, trust_status, risk_score, ip_address FROM devices WHERE ${scopeSql}`).all(...scopeParams) as Array<{
      id: string;
      device_name: string;
      trust_status: string;
      risk_score: number;
      ip_address: string;
    }>;

    const nodesMap = new Map<string, { id: string; label: string; type: 'ACCOUNT' | 'TRANSACTION' | 'MERCHANT' | 'DEVICE' | 'IP'; riskScore: number; meta: string }>();
    const edges: Array<{ id: string; source: string; target: string; label: string }> = [];

    const addNode = (node: { id: string; label: string; type: 'ACCOUNT' | 'TRANSACTION' | 'MERCHANT' | 'DEVICE' | 'IP'; riskScore: number; meta: string }) => {
      if (!nodesMap.has(node.id)) nodesMap.set(node.id, node);
    };

    for (const d of devices) {
      addNode({
        id: `dev:${d.id}`,
        label: d.device_name,
        type: 'DEVICE',
        riskScore: d.risk_score,
        meta: `${d.trust_status} · ${d.ip_address}`
      });
    }

    for (const t of txs) {
      const acctNodeId = `usr:${t.user_id}`;
      addNode({ id: acctNodeId, label: 'Account Holder', type: 'ACCOUNT', riskScore: 20, meta: t.user_id });

      const txNodeId = `tx:${t.id}`;
      addNode({ id: txNodeId, label: t.reference_code, type: 'TRANSACTION', riskScore: t.risk_score, meta: `$${t.amount.toLocaleString()} · ${t.risk_level}` });
      edges.push({ id: `e-${acctNodeId}-${txNodeId}`, source: acctNodeId, target: txNodeId, label: 'initiated' });

      const merchNodeId = `merch:${t.merchant.slice(0, 32)}`;
      addNode({ id: merchNodeId, label: t.merchant, type: 'MERCHANT', riskScore: t.risk_score, meta: t.counterparty || 'Counterparty' });
      edges.push({ id: `e-${txNodeId}-${merchNodeId}`, source: txNodeId, target: merchNodeId, label: `$${t.amount.toLocaleString()}` });

      const ipNodeId = `ip:${t.ip_address}`;
      addNode({ id: ipNodeId, label: t.ip_address, type: 'IP', riskScore: t.risk_score >= 70 ? 85 : 15, meta: 'Network Endpoint' });
      edges.push({ id: `e-${txNodeId}-${ipNodeId}`, source: txNodeId, target: ipNodeId, label: 'origin IP' });

      if (t.device_id && nodesMap.has(`dev:${t.device_id}`)) {
        edges.push({ id: `e-dev-${t.device_id}-${txNodeId}`, source: `dev:${t.device_id}`, target: txNodeId, label: 'signed by' });
      }
    }

    res.json({
      nodes: Array.from(nodesMap.values()),
      edges
    });
  });

  // CYBERCRIME COMPLAINTS & DOSSIER DOCUMENT GENERATION
  app.get('/api/complaints', requireAuth, (req: Request, res: Response) => {
    const rows = isPrivileged(req.authUser!.role)
      ? db.prepare('SELECT * FROM complaints ORDER BY created_at DESC').all()
      : db.prepare('SELECT * FROM complaints WHERE user_id = ? ORDER BY created_at DESC').all(req.authUser!.id);
    res.json({ items: rows });
  });

  app.post('/api/complaints', requireAuth, (req: Request, res: Response) => {
    const { title, incidentType, amountLost = 0, currency = 'USD', suspectInfo = '', narrative, linkedTxIds = [], linkedEvidenceIds = [] } = req.body ?? {};
    if (!title || !incidentType || !narrative) {
      res.status(400).json({ error: 'Title, incident type, and narrative are required.' });
      return;
    }

    const numLost = Number(amountLost);
    if (!Number.isFinite(numLost) || numLost < 0 || numLost > 1_000_000_000) {
      res.status(400).json({ error: 'Estimated amount lost must be a non-negative finite number.' });
      return;
    }

    const cleanTxIds = Array.isArray(linkedTxIds) ? Array.from(new Set(linkedTxIds.map((v) => String(v).trim()).filter(Boolean))) : [];
    const cleanEvIds = Array.isArray(linkedEvidenceIds) ? Array.from(new Set(linkedEvidenceIds.map((v) => String(v).trim()).filter(Boolean))) : [];

    for (const txId of cleanTxIds) {
      const txRow = db.prepare('SELECT id, user_id FROM transactions WHERE id = ?').get(txId) as { id: string; user_id: string } | undefined;
      if (!txRow || (!isPrivileged(req.authUser!.role) && txRow.user_id !== req.authUser!.id)) {
        res.status(403).json({ error: `Linked transaction "${txId}" is invalid or not accessible.` });
        return;
      }
    }

    for (const evId of cleanEvIds) {
      const evRow = db.prepare('SELECT id, user_id FROM evidence_items WHERE id = ?').get(evId) as { id: string; user_id: string } | undefined;
      if (!evRow || (!isPrivileged(req.authUser!.role) && evRow.user_id !== req.authUser!.id)) {
        res.status(403).json({ error: `Linked evidence "${evId}" is invalid or not accessible.` });
        return;
      }
    }

    const id = crypto.randomUUID();
    const caseNumber = `CASE-${new Date().getFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`;
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO complaints (
        id, user_id, case_number, title, incident_type, amount_lost, currency, suspect_info, narrative,
        linked_tx_ids_json, linked_evidence_ids_json, status, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'READY_FOR_FILING', ?, ?)
    `).run(
      id,
      req.authUser!.id,
      caseNumber,
      String(title).trim(),
      String(incidentType).trim(),
      numLost,
      String(currency),
      String(suspectInfo).trim(),
      String(narrative).trim(),
      JSON.stringify(cleanTxIds),
      JSON.stringify(cleanEvIds),
      now,
      now
    );

    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'COMPLAINT_CREATED',
      targetType: 'COMPLAINT',
      targetId: id,
      details: `Created complaint dossier ${caseNumber}.`,
      ipAddress: getClientIp(req)
    });

    const item = db.prepare('SELECT * FROM complaints WHERE id = ?').get(id);
    res.status(201).json({ item });
  });

  app.put('/api/complaints/:id', requireAuth, (req: Request, res: Response) => {
    const existing = db.prepare('SELECT * FROM complaints WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Complaint not found.' });
      return;
    }
    if (!isPrivileged(req.authUser!.role) && existing.user_id !== req.authUser!.id) {
      res.status(403).json({ error: 'Access denied.' });
      return;
    }

    const { title, status, suspectInfo, narrative, investigatorNotes } = req.body ?? {};
    const validStatuses = ['DRAFT', 'READY_FOR_FILING', 'UNDER_INVESTIGATION', 'CLOSED'];
    if (status !== undefined && !validStatuses.includes(String(status))) {
      res.status(400).json({ error: 'Invalid complaint status.' });
      return;
    }
    const nextStatus = status !== undefined ? String(status) : String(existing.status);
    const now = new Date().toISOString();

    db.prepare(`
      UPDATE complaints
      SET title = ?, status = ?, suspect_info = ?, narrative = ?, investigator_notes = ?, updated_at = ?
      WHERE id = ?
    `).run(
      title ? String(title).trim() : String(existing.title),
      nextStatus,
      suspectInfo !== undefined ? String(suspectInfo) : String(existing.suspect_info),
      narrative !== undefined ? String(narrative) : String(existing.narrative),
      investigatorNotes !== undefined && isPrivileged(req.authUser!.role)
        ? String(investigatorNotes)
        : String(existing.investigator_notes),
      now,
      req.params.id
    );

    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'COMPLAINT_UPDATED',
      targetType: 'COMPLAINT',
      targetId: req.params.id,
      details: `Updated complaint ${existing.case_number} (status=${nextStatus}).`,
      ipAddress: getClientIp(req)
    });

    const item = db.prepare('SELECT * FROM complaints WHERE id = ?').get(req.params.id);
    res.json({ item });
  });

  app.get('/api/complaints/:id/dossier', requireAuth, (req: Request, res: Response) => {
    const complaint = db.prepare('SELECT * FROM complaints WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!complaint) {
      res.status(404).json({ error: 'Complaint not found.' });
      return;
    }
    if (!isPrivileged(req.authUser!.role) && complaint.user_id !== req.authUser!.id) {
      res.status(403).json({ error: 'Access denied.' });
      return;
    }

    const txIds = parseJsonStringArray(complaint.linked_tx_ids_json);
    const evIds = parseJsonStringArray(complaint.linked_evidence_ids_json);

    const linkedTransactions = txIds.length
      ? isPrivileged(req.authUser!.role)
        ? db.prepare(`SELECT reference_code, merchant, amount, currency, tx_type, ip_address, risk_score, occurred_at FROM transactions WHERE id IN (${txIds.map(() => '?').join(',')})`).all(...txIds)
        : db.prepare(`SELECT reference_code, merchant, amount, currency, tx_type, ip_address, risk_score, occurred_at FROM transactions WHERE user_id = ? AND id IN (${txIds.map(() => '?').join(',')})`).all(req.authUser!.id, ...txIds)
      : [];
    const linkedEvidence = evIds.length
      ? isPrivileged(req.authUser!.role)
        ? db.prepare(`SELECT title, file_name, sha256_hash, file_size, detected_format, created_at FROM evidence_items WHERE id IN (${evIds.map(() => '?').join(',')})`).all(...evIds)
        : db.prepare(`SELECT title, file_name, sha256_hash, file_size, detected_format, created_at FROM evidence_items WHERE user_id = ? AND id IN (${evIds.map(() => '?').join(',')})`).all(req.authUser!.id, ...evIds)
      : [];

    const reporter = db.prepare('SELECT name, email, department FROM users WHERE id = ?').get(String(complaint.user_id)) as {
      name: string;
      email: string;
      department: string;
    };

    const documentText = [
      '====================================================================',
      'FRAUDSHIELD AI — CYBERCRIME INCIDENT DOSSIER (DRAFT FOR FILING)',
      '====================================================================',
      'NOTICE: This document is a structured evidence summary prepared for',
      'submission by the reporter to relevant cybercrime authorities or',
      'financial institutions. FraudShield AI does not auto-file externally.',
      '--------------------------------------------------------------------',
      `Case Reference   : ${complaint.case_number}`,
      `Generated At     : ${new Date().toISOString()}`,
      `Status           : ${complaint.status}`,
      `Reporter         : ${reporter?.name} (${reporter?.email})`,
      `Incident Type    : ${complaint.incident_type}`,
      `Estimated Loss   : ${complaint.amount_lost} ${complaint.currency}`,
      '',
      '1. INCIDENT SUMMARY & NARRATIVE',
      String(complaint.narrative),
      '',
      '2. SUSPECT / INDICATOR DETAILS',
      String(complaint.suspect_info || 'None recorded'),
      '',
      '3. LINKED FINANCIAL TRANSACTIONS',
      linkedTransactions.length
        ? JSON.stringify(linkedTransactions, null, 2)
        : 'No linked transactions attached.',
      '',
      '4. PRESERVED DIGITAL EVIDENCE (SHA-256 INTEGRITY HASHES)',
      linkedEvidence.length
        ? JSON.stringify(linkedEvidence, null, 2)
        : 'No evidence artifacts attached.',
      '',
      '5. INVESTIGATOR NOTES',
      String(complaint.investigator_notes || 'Pending investigator review.'),
      '===================================================================='
    ].join('\n');

    res.json({
      caseNumber: complaint.case_number,
      documentText,
      linkedTransactions,
      linkedEvidence
    });
  });

  // AI ASSISTANT
  app.get('/api/assistant', requireAuth, (req: Request, res: Response) => {
    const messages = db.prepare('SELECT * FROM assistant_messages WHERE user_id = ? ORDER BY created_at ASC LIMIT 60').all(req.authUser!.id);
    res.json({ items: messages, geminiConfigured: isGeminiConfigured() });
  });

  app.post('/api/assistant', requireAuth, async (req: Request, res: Response) => {
    const { message, includeWorkspaceContext = true } = req.body ?? {};
    const trimmedMessage = typeof message === 'string' ? message.trim() : '';
    if (!trimmedMessage) {
      res.status(400).json({ error: 'Message is required.' });
      return;
    }

    const user = req.authUser!;
    const userId = user.id;
    const scopeSql = isPrivileged(user.role) ? '1=1' : 'user_id = ?';
    const scopeParams = isPrivileged(user.role) ? [] : [userId];

    const history = (
      db
        .prepare('SELECT role, content FROM assistant_messages WHERE user_id = ? ORDER BY created_at DESC LIMIT 12')
        .all(userId) as Array<{
        role: 'user' | 'assistant';
        content: string;
      }>
    ).reverse();

    // Fetch caller's authorized persisted records (synthetic DEMO DATA or user-created)
    const openAlerts = db
      .prepare(`SELECT title, severity, category, status, created_at FROM alerts WHERE ${scopeSql} AND status != 'RESOLVED' ORDER BY created_at DESC LIMIT 6`)
      .all(...scopeParams) as Array<{ title: string; severity: string; category: string; status: string; created_at: string }>;

    const recentTx = db
      .prepare(`SELECT reference_code, merchant, amount, currency, risk_score, risk_level, status FROM transactions WHERE ${scopeSql} AND status != 'ARCHIVED' ORDER BY risk_score DESC, occurred_at DESC LIMIT 6`)
      .all(...scopeParams) as Array<{
        reference_code: string;
        merchant: string;
        amount: number;
        currency: string;
        risk_score: number;
        risk_level: string;
        status: string;
      }>;

    const activeComplaints = db
      .prepare(`SELECT case_number, title, status, amount_lost, currency FROM complaints WHERE ${scopeSql} ORDER BY updated_at DESC LIMIT 5`)
      .all(...scopeParams) as Array<{ case_number: string; title: string; status: string; amount_lost: number; currency: string }>;

    const evidenceItems = db
      .prepare(`SELECT title, file_name, sha256_hash, integrity_status FROM evidence_items WHERE ${scopeSql} ORDER BY created_at DESC LIMIT 5`)
      .all(...scopeParams) as Array<{ title: string; file_name: string; sha256_hash: string; integrity_status: string }>;

    const quarantinedDevices = db
      .prepare(`SELECT device_name, ip_address, trust_status, risk_score FROM devices WHERE ${scopeSql} AND trust_status != 'TRUSTED' LIMIT 5`)
      .all(...scopeParams) as Array<{ device_name: string; ip_address: string; trust_status: string; risk_score: number }>;

    const impossibleTravel = db
      .prepare(`SELECT city, country, ip_address, velocity_kmh, recorded_at FROM location_events WHERE ${scopeSql} AND impossible_travel = 1 ORDER BY recorded_at DESC LIMIT 5`)
      .all(...scopeParams) as Array<{ city: string; country: string; ip_address: string; velocity_kmh: number; recorded_at: string }>;

    const workspaceContext = includeWorkspaceContext
      ? JSON.stringify({ openAlerts, recentTx, activeComplaints, evidenceItems, quarantinedDevices, impossibleTravel })
      : '';

    let reply = '';
    let modelUsed = '';
    let fallbackUsed = false;
    let providerError: string | null = null;

    const formatReadableError = (err: unknown): string => {
      const raw = err instanceof Error ? err.message : String(err || 'Gemini service error');
      try {
        const parsed = JSON.parse(raw) as { error?: { code?: number; status?: string; message?: string } };
        if (parsed?.error?.message) {
          const codePart = [parsed.error.code, parsed.error.status].filter(Boolean).join(' ');
          return codePart ? `${codePart}: ${parsed.error.message}` : parsed.error.message;
        }
      } catch {
        // plain string
      }
      return raw;
    };

    const buildDeterministicFallback = (reason: string): string => {
      const q = trimmedMessage.toLowerCase();
      const lines: string[] = [
        'Deterministic Workspace Summary Fallback (Rule-Based — Not AI/Gemini Generated)',
        `Provider status: ${reason}`,
        ''
      ];

      if (!includeWorkspaceContext) {
        lines.push('Workspace context snapshot is currently toggled off. Enable "Include my recent alerts & transactions snapshot as context" to summarize your authorized records.');
      } else {
        lines.push(`Authorized Scope (${user.role}): ${openAlerts.length} open/escalated alert(s), ${recentTx.length} top transaction(s) reviewed, ${activeComplaints.length} complaint case(s), ${evidenceItems.length} evidence artifact(s).`);

        if (q.includes('alert') || q.includes('risk') || q.includes('summar') || q.includes('triage') || q.includes('transaction')) {
          lines.push('');
          lines.push('1. Open & Escalated Alerts:');
          if (openAlerts.length === 0) {
            lines.push('- No open alerts found in your authorized scope.');
          } else {
            for (const a of openAlerts) {
              lines.push(`- [${a.severity} · ${a.status}] ${a.title} (${a.category})`);
            }
          }

          lines.push('');
          lines.push('2. Highest-Risk Transactions:');
          if (recentTx.length === 0) {
            lines.push('- No active transactions recorded.');
          } else {
            for (const t of recentTx.slice(0, 4)) {
              lines.push(`- ${t.reference_code}: ${t.merchant} — ${t.amount} ${t.currency} (Assessment: ${t.risk_score}/100 ${t.risk_level}, Status: ${t.status})`);
            }
          }
        }

        if (q.includes('evidence') || q.includes('dossier') || q.includes('complaint') || q.includes('report') || q.includes('custody')) {
          lines.push('');
          lines.push('Evidence & Cybercrime Dossier Guidance:');
          if (evidenceItems.length > 0) {
            for (const ev of evidenceItems.slice(0, 3)) {
              lines.push(`- Preserved artifact: "${ev.title}" (${ev.file_name}) · SHA-256 ${ev.sha256_hash.slice(0, 16)}... [${ev.integrity_status}]`);
            }
          } else {
            lines.push('- Upload raw email headers (.eml), transaction receipts, or logs to the Evidence Vault first so SHA-256 hashes are generated statically.');
          }
          if (activeComplaints.length > 0) {
            for (const c of activeComplaints.slice(0, 3)) {
              lines.push(`- Case ${c.case_number}: ${c.title} (${c.status}, Loss: ${c.amount_lost} ${c.currency})`);
            }
          }
          lines.push('- Use Cybercrime Reports -> Generate Dossier to export a draft report for manual submission to authorities or your bank.');
        }

        if (q.includes('device') || q.includes('location') || q.includes('travel') || q.includes('ip') || q.includes('firewall')) {
          lines.push('');
          lines.push('Device & Location Signals:');
          if (quarantinedDevices.length > 0) {
            for (const d of quarantinedDevices) {
              lines.push(`- Device "${d.device_name}" (${d.ip_address}) is ${d.trust_status} (Risk ${d.risk_score}/100).`);
            }
          } else {
            lines.push('- All monitored devices are currently marked TRUSTED.');
          }
          if (impossibleTravel.length > 0) {
            for (const l of impossibleTravel) {
              lines.push(`- Impossible travel flagged at ${l.city}, ${l.country} (${l.ip_address}) at ${l.velocity_kmh} km/h.`);
            }
          }
        }

        if (lines.length <= 4) {
          lines.push('');
          if (openAlerts.length > 0) {
            lines.push(`Top Alert: [${openAlerts[0].severity}] ${openAlerts[0].title} (${openAlerts[0].status})`);
          }
          if (recentTx.length > 0) {
            lines.push(`Top Transaction: ${recentTx[0].reference_code} — ${recentTx[0].merchant} (${recentTx[0].risk_score}/100 ${recentTx[0].risk_level})`);
          }
          if (quarantinedDevices.length > 0) {
            lines.push(`Quarantined/Unverified Device: ${quarantinedDevices[0].device_name} (${quarantinedDevices[0].trust_status})`);
          }
        }
      }

      lines.push('');
      lines.push('Note: Risk scores are rule-based assessments to guide review, not proof of crime. Any blocking, suspension, or escalation requires explicit user confirmation.');
      return lines.join('\n');
    };

    if (!isGeminiConfigured()) {
      fallbackUsed = true;
      providerError = 'GEMINI_API_KEY is not configured in server environment secrets.';
      reply = buildDeterministicFallback(providerError);
      modelUsed = 'Deterministic Fallback (Rule Engine)';
    } else {
      try {
        const aiResult = await runGeminiAssistantChat({
          history,
          userMessage: trimmedMessage,
          workspaceContext
        });
        reply = aiResult.reply;
        modelUsed = aiResult.modelUsed;
      } catch (err) {
        fallbackUsed = true;
        providerError = formatReadableError(err);
        reply = buildDeterministicFallback(providerError);
        modelUsed = 'Deterministic Fallback (Rule Engine)';
      }
    }

    const nowUser = new Date().toISOString();
    const userMsgId = crypto.randomUUID();
    db.prepare('INSERT INTO assistant_messages (id, user_id, role, content, model_used, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(
      userMsgId,
      userId,
      'user',
      trimmedMessage,
      '',
      nowUser
    );

    const nowAssistant = new Date(Date.now() + 1).toISOString();
    const astMsgId = crypto.randomUUID();
    db.prepare('INSERT INTO assistant_messages (id, user_id, role, content, model_used, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(
      astMsgId,
      userId,
      'assistant',
      reply,
      modelUsed,
      nowAssistant
    );

    res.status(201).json({
      reply,
      modelUsed,
      fallbackUsed,
      providerError,
      userMessage: { id: userMsgId, role: 'user', content: trimmedMessage, model_used: '', created_at: nowUser },
      assistantMessage: { id: astMsgId, role: 'assistant', content: reply, model_used: modelUsed, created_at: nowAssistant }
    });
  });

  app.delete('/api/assistant', requireAuth, (req: Request, res: Response) => {
    db.prepare('DELETE FROM assistant_messages WHERE user_id = ?').run(req.authUser!.id);
    res.json({ ok: true });
  });

  // NOTIFICATIONS
  app.get('/api/notifications', requireAuth, (req: Request, res: Response) => {
    const items = db.prepare('SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 50').all(req.authUser!.id);
    res.json({ items });
  });

  app.patch('/api/notifications/:id/read', requireAuth, (req: Request, res: Response) => {
    const result = db.prepare('UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?').run(req.params.id, req.authUser!.id);
    if (result.changes === 0) {
      res.status(404).json({ error: 'Notification not found.' });
      return;
    }
    res.json({ ok: true });
  });

  app.post('/api/notifications/mark-all-read', requireAuth, (req: Request, res: Response) => {
    db.prepare('UPDATE notifications SET is_read = 1 WHERE user_id = ?').run(req.authUser!.id);
    res.json({ ok: true });
  });

  app.delete('/api/notifications/:id', requireAuth, (req: Request, res: Response) => {
    const result = db.prepare('DELETE FROM notifications WHERE id = ? AND user_id = ?').run(req.params.id, req.authUser!.id);
    if (result.changes === 0) {
      res.status(404).json({ error: 'Notification not found.' });
      return;
    }
    res.json({ ok: true });
  });

  // INVESTIGATOR WORKBENCH
  app.get('/api/investigator/overview', requireAuth, requireRole('INVESTIGATOR', 'ADMIN', 'SUPER_ADMIN'), (_req: Request, res: Response) => {
    const flaggedTransactions = db.prepare("SELECT * FROM transactions WHERE (risk_level IN ('HIGH','CRITICAL') OR status IN ('FLAGGED','UNDER_REVIEW')) AND status != 'ARCHIVED' ORDER BY risk_score DESC").all();
    const complaints = db.prepare('SELECT c.*, u.email as reporter_email, u.name as reporter_name FROM complaints c JOIN users u ON u.id = c.user_id ORDER BY c.created_at DESC').all();
    const openAlerts = db.prepare("SELECT * FROM alerts WHERE status IN ('OPEN','ACKNOWLEDGED','ESCALATED') ORDER BY created_at DESC").all();
    const flaggedEvidence = db.prepare('SELECT * FROM evidence_items ORDER BY created_at DESC LIMIT 20').all();
    res.json({ flaggedTransactions, complaints, openAlerts, flaggedEvidence });
  });

  // ADMIN CONSOLE
  app.get('/api/admin/overview', requireAuth, requireRole('ADMIN', 'SUPER_ADMIN'), (_req: Request, res: Response) => {
    const users = db.prepare('SELECT id, email, name, role, department, status, mfa_enabled, created_at, last_login_at FROM users ORDER BY created_at DESC').all();
    const auditLogs = db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 120').all();
    const contactSubmissions = db.prepare('SELECT * FROM contact_submissions ORDER BY created_at DESC').all();
    res.json({ users, auditLogs, contactSubmissions });
  });

  app.patch('/api/admin/users/:id', requireAuth, requireRole('ADMIN', 'SUPER_ADMIN'), (req: Request, res: Response) => {
    const target = db.prepare('SELECT * FROM users WHERE id = ?').get(req.params.id) as { id: string; email: string; role: string; status: string } | undefined;
    if (!target) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    if (target.id === req.authUser!.id) {
      res.status(400).json({ error: 'You cannot modify or suspend your own active account from User Management.' });
      return;
    }
    const { role, status } = req.body ?? {};
    if (req.authUser!.role !== 'SUPER_ADMIN' && (role === 'SUPER_ADMIN' || target.role === 'SUPER_ADMIN')) {
      res.status(403).json({ error: 'Only Super-Admin can modify Super-Admin accounts.' });
      return;
    }
    if (role !== undefined && !['USER', 'INVESTIGATOR', 'ADMIN', 'SUPER_ADMIN'].includes(String(role))) {
      res.status(400).json({ error: 'Invalid role value.' });
      return;
    }
    if (status !== undefined && !['ACTIVE', 'SUSPENDED'].includes(String(status))) {
      res.status(400).json({ error: 'Invalid status value.' });
      return;
    }
    const nextRole = role !== undefined ? String(role) : target.role;
    const nextStatus = status !== undefined ? String(status) : target.status;

    db.prepare('UPDATE users SET role = ?, status = ? WHERE id = ?').run(nextRole, nextStatus, req.params.id);
    if (nextStatus === 'SUSPENDED') {
      db.prepare('UPDATE sessions SET revoked = 1 WHERE user_id = ?').run(req.params.id);
    }

    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'ADMIN_USER_UPDATED',
      targetType: 'USER',
      targetId: req.params.id,
      details: `Updated ${target.email} -> role=${nextRole}, status=${nextStatus}.`,
      ipAddress: getClientIp(req)
    });

    res.json({ ok: true });
  });

  app.patch('/api/admin/contacts/:id', requireAuth, requireRole('ADMIN', 'SUPER_ADMIN'), (req: Request, res: Response) => {
    const { status } = req.body ?? {};
    if (!['NEW', 'REVIEWED', 'REPLIED'].includes(String(status))) {
      res.status(400).json({ error: 'Invalid status.' });
      return;
    }
    const result = db.prepare('UPDATE contact_submissions SET status = ? WHERE id = ?').run(String(status), req.params.id);
    if (result.changes === 0) {
      res.status(404).json({ error: 'Contact submission not found.' });
      return;
    }
    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'CONTACT_STATUS_UPDATED',
      targetType: 'CONTACT',
      targetId: req.params.id,
      details: `Marked contact submission status=${status}.`,
      ipAddress: getClientIp(req)
    });
    res.json({ ok: true });
  });

  app.get('/api/admin/audit-logs/export', requireAuth, requireRole('ADMIN', 'SUPER_ADMIN'), (_req: Request, res: Response) => {
    const rows = db.prepare('SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 500').all() as Array<Record<string, unknown>>;
    const headers = ['created_at', 'actor_email', 'actor_role', 'action', 'target_type', 'target_id', 'details', 'ip_address'];
    const csv = [
      headers.join(','),
      ...rows.map((r) => headers.map((h) => `"${String(r[h] ?? '').replace(/"/g, '""')}"`).join(','))
    ].join('\n');
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="fraudshield-audit-logs.csv"');
    res.send(csv);
  });

  // SUPER-ADMIN GOVERNANCE
  app.get('/api/super-admin/settings', requireAuth, requireRole('SUPER_ADMIN'), (_req: Request, res: Response) => {
    const settingsRows = db.prepare('SELECT * FROM system_settings').all() as Array<{ key: string; value: string; updated_at: string; updated_by: string }>;
    const tableCounts = {
      users: (db.prepare('SELECT COUNT(*) as c FROM users').get() as { c: number }).c,
      transactions: (db.prepare('SELECT COUNT(*) as c FROM transactions').get() as { c: number }).c,
      alerts: (db.prepare('SELECT COUNT(*) as c FROM alerts').get() as { c: number }).c,
      scan_history: (db.prepare('SELECT COUNT(*) as c FROM scan_history').get() as { c: number }).c,
      evidence_items: (db.prepare('SELECT COUNT(*) as c FROM evidence_items').get() as { c: number }).c,
      complaints: (db.prepare('SELECT COUNT(*) as c FROM complaints').get() as { c: number }).c,
      firewall_rules: (db.prepare('SELECT COUNT(*) as c FROM firewall_rules').get() as { c: number }).c,
      incidents: (db.prepare('SELECT COUNT(*) as c FROM incidents').get() as { c: number }).c,
      audit_logs: (db.prepare('SELECT COUNT(*) as c FROM audit_logs').get() as { c: number }).c
    };
    res.json({ settings: settingsRows, tableCounts });
  });

  app.put('/api/super-admin/settings', requireAuth, requireRole('SUPER_ADMIN'), (req: Request, res: Response) => {
    const updates = req.body?.settings as Record<string, string | number> | undefined;
    if (!updates || typeof updates !== 'object') {
      res.status(400).json({ error: 'Settings payload is required.' });
      return;
    }

    const bounds: Record<string, { min: number; max: number; label: string }> = {
      mediumRiskThreshold: { min: 5, max: 85, label: 'Medium Risk Threshold' },
      highRiskThreshold: { min: 20, max: 99, label: 'High Risk Threshold' },
      largeAmountThreshold: { min: 10, max: 10_000_000, label: 'Large Amount Threshold' },
      velocityAlertCount: { min: 1, max: 1000, label: 'Velocity Alert Count' },
      rateLimitPerMin: { min: 5, max: 10_000, label: 'Rate Limit Per Minute' }
    };

    const validated: Record<string, number> = {};
    for (const [k, rawVal] of Object.entries(updates)) {
      const spec = bounds[k];
      if (!spec) continue;
      const num = Number(rawVal);
      if (!Number.isFinite(num) || !Number.isInteger(num) || num < spec.min || num > spec.max) {
        res.status(400).json({ error: `${spec.label} must be a whole number between ${spec.min} and ${spec.max}.` });
        return;
      }
      validated[k] = num;
    }

    const nextMedium = validated.mediumRiskThreshold ?? getSettingNumber('mediumRiskThreshold', 40);
    const nextHigh = validated.highRiskThreshold ?? getSettingNumber('highRiskThreshold', 70);
    if (nextMedium >= nextHigh) {
      res.status(400).json({ error: 'Medium Risk Threshold must be strictly less than High Risk Threshold.' });
      return;
    }

    const now = new Date().toISOString();
    const stmt = db.prepare('INSERT OR REPLACE INTO system_settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)');
    for (const [k, num] of Object.entries(validated)) {
      stmt.run(k, String(num), now, req.authUser!.email);
    }

    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'SYSTEM_SETTINGS_UPDATED',
      targetType: 'SYSTEM',
      targetId: 'system_settings',
      details: `Updated rule calibration: ${JSON.stringify(validated)}`,
      ipAddress: getClientIp(req)
    });
    res.json({ ok: true, updated: validated });
  });

  app.post('/api/super-admin/reset-demo', requireAuth, requireRole('SUPER_ADMIN'), (req: Request, res: Response) => {
    seedDemoDataIfEmpty(true);
    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'DEMO_DATA_RESET',
      targetType: 'SYSTEM',
      targetId: 'fraudshield.db',
      details: 'Super-Admin reset database to synthetic DEMO DATA baseline.',
      ipAddress: getClientIp(req)
    });
    res.json({ ok: true, message: 'Synthetic DEMO DATA restored. Sign in again if needed.' });
  });

  // FIREWALL MANAGEMENT (Express Application-Layer Middleware Rules)
  app.get('/api/firewall/rules', requireAuth, requireRole('ADMIN', 'SUPER_ADMIN'), (_req: Request, res: Response) => {
    const rules = db.prepare('SELECT * FROM firewall_rules ORDER BY created_at DESC').all();
    res.json({
      items: rules,
      enforcementLayer: 'Express Application-Layer Middleware (Persisted in SQLite — No external Nginx/ModSecurity WAF)'
    });
  });

  app.post('/api/firewall/rules', requireAuth, requireRole('ADMIN', 'SUPER_ADMIN'), (req: Request, res: Response) => {
    const check = validateFirewallRuleInput({
      name: req.body?.name,
      ruleType: req.body?.ruleType,
      pattern: req.body?.pattern,
      action: req.body?.action ?? 'BLOCK'
    });
    if (!check.ok) {
      res.status(400).json({ error: check.error });
      return;
    }

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare(`
      INSERT INTO firewall_rules (id, name, rule_type, pattern, action, enabled, hit_count, created_by, created_at)
      VALUES (?, ?, ?, ?, ?, 1, 0, ?, ?)
    `).run(id, check.name, check.ruleType, check.pattern, check.action, req.authUser!.id, now);

    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'FIREWALL_RULE_CREATED',
      targetType: 'FIREWALL_RULE',
      targetId: id,
      details: `Added ${check.ruleType} (${check.action}) rule "${check.name}" (${check.pattern}).`,
      ipAddress: getClientIp(req)
    });

    const item = db.prepare('SELECT * FROM firewall_rules WHERE id = ?').get(id);
    res.status(201).json({ item });
  });

  app.patch('/api/firewall/rules/:id', requireAuth, requireRole('ADMIN', 'SUPER_ADMIN'), (req: Request, res: Response) => {
    const existing = db.prepare('SELECT * FROM firewall_rules WHERE id = ?').get(req.params.id) as
      | { id: string; name: string; rule_type: string; pattern: string; action: string; enabled: number }
      | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Firewall rule not found.' });
      return;
    }

    const nextEnabled = req.body?.enabled !== undefined ? (req.body.enabled ? 1 : 0) : existing.enabled;
    const hasFieldUpdates =
      req.body?.name !== undefined ||
      req.body?.ruleType !== undefined ||
      req.body?.pattern !== undefined ||
      req.body?.action !== undefined;

    if (hasFieldUpdates) {
      const check = validateFirewallRuleInput({
        name: req.body?.name ?? existing.name,
        ruleType: req.body?.ruleType ?? existing.rule_type,
        pattern: req.body?.pattern ?? existing.pattern,
        action: req.body?.action ?? existing.action
      });
      if (!check.ok) {
        res.status(400).json({ error: check.error });
        return;
      }
      db.prepare('UPDATE firewall_rules SET name = ?, rule_type = ?, pattern = ?, action = ?, enabled = ? WHERE id = ?').run(
        check.name,
        check.ruleType,
        check.pattern,
        check.action,
        nextEnabled,
        req.params.id
      );
    } else {
      const toggled = req.body?.enabled !== undefined ? nextEnabled : existing.enabled === 1 ? 0 : 1;
      db.prepare('UPDATE firewall_rules SET enabled = ? WHERE id = ?').run(toggled, req.params.id);
    }

    const updated = db.prepare('SELECT * FROM firewall_rules WHERE id = ?').get(req.params.id) as {
      name: string;
      rule_type: string;
      pattern: string;
      action: string;
      enabled: number;
    };

    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: updated.enabled === 1 ? 'FIREWALL_RULE_UPDATED' : 'FIREWALL_RULE_DISABLED',
      targetType: 'FIREWALL_RULE',
      targetId: req.params.id,
      details: `Updated rule "${updated.name}" (${updated.rule_type}/${updated.action}, enabled=${updated.enabled === 1}).`,
      ipAddress: getClientIp(req)
    });

    res.json({ item: updated });
  });

  app.delete('/api/firewall/rules/:id', requireAuth, requireRole('ADMIN', 'SUPER_ADMIN'), (req: Request, res: Response) => {
    const existing = db.prepare('SELECT id, name, rule_type, pattern FROM firewall_rules WHERE id = ?').get(req.params.id) as
      | { id: string; name: string; rule_type: string; pattern: string }
      | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Firewall rule not found.' });
      return;
    }
    db.prepare('DELETE FROM firewall_rules WHERE id = ?').run(req.params.id);
    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'FIREWALL_RULE_DELETED',
      targetType: 'FIREWALL_RULE',
      targetId: req.params.id,
      details: `Deleted firewall rule "${existing.name}" (${existing.rule_type}: ${existing.pattern}).`,
      ipAddress: getClientIp(req)
    });
    res.json({ ok: true });
  });

  app.post('/api/firewall/test', requireAuth, requireRole('ADMIN', 'SUPER_ADMIN'), (req: Request, res: Response) => {
    const testIp = String(req.body?.testIp ?? '203.0.113.50').trim();
    const testPath = String(req.body?.testPath ?? '/api/transactions').trim();
    const testPayload = String(req.body?.testPayload ?? '').slice(0, 4000);
    const simulatedRequestCount = Number(req.body?.simulatedRequestCount ?? 1);

    if (testIp && net.isIP(testIp) === 0) {
      res.status(400).json({ error: 'Dry-run test IP must be a valid IPv4 or IPv6 address.' });
      return;
    }
    if (!testPath.startsWith('/')) {
      res.status(400).json({ error: 'Dry-run test path must begin with "/".' });
      return;
    }
    if (!Number.isFinite(simulatedRequestCount) || simulatedRequestCount < 1 || simulatedRequestCount > 50_000) {
      res.status(400).json({ error: 'Simulated request count/min must be between 1 and 50,000.' });
      return;
    }

    const result = evaluateFirewallDryRun({
      testIp,
      testPath,
      testPayload,
      simulatedRequestCount: Math.floor(simulatedRequestCount)
    });
    res.json(result);
  });

  // SECURITY MONITORING
  app.get('/api/security-monitoring', requireAuth, requireRole('INVESTIGATOR', 'ADMIN', 'SUPER_ADMIN'), (req: Request, res: Response) => {
    const { severity = '', eventType = '' } = req.query as Record<string, string>;
    const where: string[] = [];
    const params: string[] = [];
    if (severity) {
      where.push('severity = ?');
      params.push(severity);
    }
    if (eventType) {
      where.push('event_type = ?');
      params.push(eventType);
    }
    const clause = where.length ? `WHERE ${where.join(' AND ')}` : '';
    const events = db.prepare(`SELECT * FROM security_events ${clause} ORDER BY created_at DESC LIMIT 100`).all(...params);
    const countsByType = db.prepare('SELECT event_type as type, COUNT(*) as count FROM security_events GROUP BY event_type').all();
    res.json({ events, countsByType });
  });

  // INCIDENT RESPONSE
  app.get('/api/incidents', requireAuth, requireRole('INVESTIGATOR', 'ADMIN', 'SUPER_ADMIN'), (_req: Request, res: Response) => {
    const items = db.prepare('SELECT * FROM incidents ORDER BY created_at DESC').all();
    res.json({ items });
  });

  app.post('/api/incidents', requireAuth, requireRole('INVESTIGATOR', 'ADMIN', 'SUPER_ADMIN'), (req: Request, res: Response) => {
    const { title, severity = 'HIGH', sourceIp = '', summary } = req.body ?? {};
    if (!title || !String(title).trim() || !summary || !String(summary).trim()) {
      res.status(400).json({ error: 'Incident title and summary are required.' });
      return;
    }
    const cleanSeverity = String(severity).trim();
    if (!['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(cleanSeverity)) {
      res.status(400).json({ error: 'Invalid incident severity.' });
      return;
    }
    const cleanIp = String(sourceIp || '').trim();
    if (cleanIp && net.isIP(cleanIp) === 0) {
      res.status(400).json({ error: 'Source IP must be a valid IPv4 or IPv6 address when provided.' });
      return;
    }

    const id = crypto.randomUUID();
    const code = `INC-${new Date().getFullYear()}-${Math.floor(100 + Math.random() * 899)}`;
    const now = new Date().toISOString();
    const playbook = [
      { step: 'Triage affected account and transactions', done: false },
      { step: 'Enforce IP/Device containment if confirmed', done: false },
      { step: 'Preserve forensic artifacts in Evidence Vault', done: false },
      { step: 'Document post-incident closure notes', done: false }
    ];
    db.prepare(`
      INSERT INTO incidents (id, incident_code, title, severity, status, source_ip, summary, playbook_json, assigned_to, created_at, updated_at)
      VALUES (?, ?, ?, ?, 'OPEN', ?, ?, ?, ?, ?, ?)
    `).run(id, code, String(title).trim(), cleanSeverity, cleanIp, String(summary).trim(), JSON.stringify(playbook), req.authUser!.id, now, now);

    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'INCIDENT_CREATED',
      targetType: 'INCIDENT',
      targetId: id,
      details: `Created incident ${code} (${cleanSeverity}).`,
      ipAddress: getClientIp(req)
    });

    const item = db.prepare('SELECT * FROM incidents WHERE id = ?').get(id);
    res.status(201).json({ item });
  });

  app.patch('/api/incidents/:id', requireAuth, requireRole('INVESTIGATOR', 'ADMIN', 'SUPER_ADMIN'), (req: Request, res: Response) => {
    const existing = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id) as Record<string, unknown> | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Incident not found.' });
      return;
    }
    const { status, playbook, summary } = req.body ?? {};
    const valid = ['OPEN', 'CONTAINED', 'ERADICATING', 'RESOLVED'];
    if (status !== undefined && !valid.includes(String(status))) {
      res.status(400).json({ error: 'Invalid incident status.' });
      return;
    }
    const nextStatus = status !== undefined ? String(status) : String(existing.status);
    const nextPlaybook = Array.isArray(playbook) ? JSON.stringify(playbook) : String(existing.playbook_json);
    const nextSummary = summary !== undefined ? String(summary) : String(existing.summary);
    const now = new Date().toISOString();

    db.prepare('UPDATE incidents SET status = ?, playbook_json = ?, summary = ?, updated_at = ? WHERE id = ?').run(
      nextStatus,
      nextPlaybook,
      nextSummary,
      now,
      req.params.id
    );

    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'INCIDENT_UPDATED',
      targetType: 'INCIDENT',
      targetId: req.params.id,
      details: `Updated incident ${existing.incident_code} status=${nextStatus}.`,
      ipAddress: getClientIp(req)
    });

    const item = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id);
    res.json({ item });
  });

  app.post('/api/incidents/:id/contain-ip', requireAuth, requireRole('INVESTIGATOR', 'ADMIN', 'SUPER_ADMIN'), (req: Request, res: Response) => {
    const existing = db.prepare('SELECT * FROM incidents WHERE id = ?').get(req.params.id) as { id: string; incident_code: string; source_ip: string } | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Incident not found.' });
      return;
    }
    const ipToBlock = String(req.body?.ipAddress || existing.source_ip || '').trim();
    if (!ipToBlock || net.isIP(ipToBlock) === 0) {
      res.status(400).json({ error: 'A valid IPv4 or IPv6 source IP address is required.' });
      return;
    }
    if (isLoopbackIp(ipToBlock)) {
      res.status(400).json({ error: 'Loopback addresses (127.0.0.1 / ::1) cannot be blocked.' });
      return;
    }

    const now = new Date().toISOString();
    const ruleId = crypto.randomUUID();
    db.prepare(`
      INSERT INTO firewall_rules (id, name, rule_type, pattern, action, enabled, hit_count, created_by, created_at)
      VALUES (?, ?, 'IP_BLOCK', ?, 'BLOCK', 1, 0, ?, ?)
    `).run(ruleId, `Incident Block (${existing.incident_code})`, ipToBlock, req.authUser!.id, now);

    db.prepare("UPDATE incidents SET status = 'CONTAINED', updated_at = ? WHERE id = ?").run(now, existing.id);

    recordSecurityEvent({
      eventType: 'INCIDENT_CONTAINMENT_IP_BLOCK',
      severity: 'HIGH',
      sourceIp: ipToBlock,
      path: `/api/incidents/${existing.id}/contain-ip`,
      userId: req.authUser!.id,
      ruleId,
      details: `Containment action blocked IP ${ipToBlock} for incident ${existing.incident_code}.`
    });

    writeAuditLog({
      actorId: req.authUser!.id,
      actorEmail: req.authUser!.email,
      actorRole: req.authUser!.role,
      action: 'INCIDENT_IP_CONTAINED',
      targetType: 'INCIDENT',
      targetId: existing.id,
      details: `Added Express firewall IP_BLOCK rule for ${ipToBlock}.`,
      ipAddress: getClientIp(req)
    });

    res.json({ ok: true, blockedIp: ipToBlock, ruleId });
  });
}
