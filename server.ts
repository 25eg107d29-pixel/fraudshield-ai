import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import {
  DbConfigError,
  DbConnectionError,
  ensureDatabaseReady,
  getDatabaseHealth,
  isDatabaseConfigured,
  isDbConnectivityError,
  sanitizeDbErrorMessage
} from './server/db.ts';
import { registerAuthRoutes } from './server/routes-auth.ts';
import { registerOpsRoutes } from './server/routes-ops.ts';
import { firewallMiddleware } from './server/security.ts';
import './server/seed.ts';

async function startServer() {
  if (!isDatabaseConfigured()) {
    console.warn(
      '[FraudShield AI] SUPABASE_DB_URL is not configured. Database-backed API endpoints will return HTTP 503 until configured in AI Studio Settings > Secrets.'
    );
  } else {
    try {
      await ensureDatabaseReady();
      console.log('[FraudShield AI] Connected to Supabase PostgreSQL (schema: fraudshield).');
    } catch (err) {
      console.error('[FraudShield AI] PostgreSQL initialization failed at startup:', sanitizeDbErrorMessage(err));
    }
  }

  const app = express();
  app.set('trust proxy', true);
  app.use(express.json({ limit: '8mb' }));

  app.get('/api/health', async (_req, res) => {
    const dbHealth = await getDatabaseHealth();
    res.json({
      status: 'ok',
      service: 'FraudShield AI',
      database: dbHealth,
      timestamp: new Date().toISOString()
    });
  });

  // Live application-layer firewall enforcement on /api/*
  app.use(firewallMiddleware);

  registerAuthRoutes(app);
  registerOpsRoutes(app);

  // Return JSON 404 for unmatched /api/* routes
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  // Centralized JSON error handling for /api/* (keeps missing SUPABASE_DB_URL clear without leaking secrets)
  app.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
    if (!req.path.startsWith('/api')) {
      next(err);
      return;
    }
    if (err instanceof DbConfigError) {
      res.status(503).json({
        error: err.message,
        code: err.code
      });
      return;
    }
    if (err instanceof DbConnectionError || isDbConnectivityError(err)) {
      res.status(503).json({
        error: 'Database service unavailable. Verify SUPABASE_DB_URL in AI Studio Settings > Secrets and network connectivity.',
        code: 'DB_UNAVAILABLE',
        detail: sanitizeDbErrorMessage(err)
      });
      return;
    }
    console.error('[FraudShield API Error]', sanitizeDbErrorMessage(err));
    res.status(500).json({ error: 'Internal server error.' });
  });

  const isProd = process.env.NODE_ENV === 'production' && fs.existsSync(path.resolve(process.cwd(), 'dist', 'index.html'));
  if (isProd) {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa'
    });
    app.use(vite.middlewares);
  }

  const PORT = Number(process.env.PORT) || 3000;
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`FraudShield AI server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start FraudShield AI server:', sanitizeDbErrorMessage(err));
  process.exit(1);
});
