import fs from 'node:fs';
import path from 'node:path';
import pg from 'pg';

// Parse PostgreSQL TIMESTAMPTZ / TIMESTAMP values into ISO-8601 strings to preserve JSON & CSV compatibility.
pg.types.setTypeParser(1184, (val: string) => {
  const normalized = val.includes('T') ? val : val.replace(' ', 'T');
  const parsed = new Date(normalized);
  return Number.isNaN(parsed.getTime()) ? val : parsed.toISOString();
});
pg.types.setTypeParser(1114, (val: string) => {
  const normalized = val.includes('T') ? val : `${val.replace(' ', 'T')}Z`;
  const parsed = new Date(normalized);
  return Number.isNaN(parsed.getTime()) ? val : parsed.toISOString();
});

export interface QueryExecutor {
  query: <T extends pg.QueryResultRow = pg.QueryResultRow>(
    text: string,
    params?: unknown[]
  ) => Promise<pg.QueryResult<T>>;
}

export class DbConfigError extends Error {
  readonly statusCode = 503;
  readonly code = 'DB_NOT_CONFIGURED';

  constructor(
    message = 'Supabase PostgreSQL is not configured. Add SUPABASE_DB_URL in AI Studio Settings > Secrets.'
  ) {
    super(message);
    this.name = 'DbConfigError';
  }
}

export class DbConnectionError extends Error {
  readonly statusCode = 503;
  readonly code = 'DB_UNAVAILABLE';

  constructor(message = 'Unable to connect to Supabase PostgreSQL. Verify SUPABASE_DB_URL and network access.') {
    super(message);
    this.name = 'DbConnectionError';
  }
}

const CONNECTION_ERROR_CODES = new Set([
  'ECONNREFUSED',
  'ENOTFOUND',
  'ETIMEDOUT',
  'EHOSTUNREACH',
  'ECONNRESET',
  '28P01', // invalid_password
  '28000', // invalid_authorization_specification
  '3D000', // invalid_catalog_name
  '57P01', // admin_shutdown
  '57P03', // cannot_connect_now
  '08001',
  '08006'
]);

export function sanitizeDbErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err || 'Database error');
  // Never echo connection strings or credentials if present in any error text
  return raw
    .replace(/postgres(?:ql)?:\/\/[^\s'"]+/gi, '[REDACTED_DB_URL]')
    .replace(/password=[^\s&;]+/gi, 'password=[REDACTED]');
}

export function isDbConnectivityError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const code = (err as { code?: string }).code;
  if (code && CONNECTION_ERROR_CODES.has(code)) return true;
  const msg = err instanceof Error ? err.message.toLowerCase() : '';
  return (
    msg.includes('connection terminated') ||
    msg.includes('timeout expired') ||
    msg.includes('connect etimedout') ||
    msg.includes('getaddrinfo enotfound') ||
    msg.includes('password authentication failed') ||
    msg.includes('no pg_hba.conf entry') ||
    msg.includes('self-signed certificate')
  );
}

export function getSupabaseDbUrl(): string | null {
  const raw = process.env.SUPABASE_DB_URL?.trim();
  if (!raw) return null;
  if (
    raw === 'MY_SUPABASE_DB_URL' ||
    raw.includes('[YOUR-PASSWORD]') ||
    raw.includes('[PROJECT_REF]')
  ) {
    return null;
  }
  if (!raw.startsWith('postgres://') && !raw.startsWith('postgresql://')) {
    return null;
  }
  try {
    const parsed = new URL(raw);
    if (!parsed.hostname) return null;
  } catch {
    return null;
  }
  return raw;
}

export function isDatabaseConfigured(): boolean {
  return getSupabaseDbUrl() !== null;
}

let pool: pg.Pool | null = null;
let poolConnectionString: string | null = null;
let readyPromise: Promise<void> | null = null;
let isSchemaAndSeedReady = false;
let seedHook: (() => Promise<void>) | null = null;

export function setDatabaseSeedHook(fn: () => Promise<void>): void {
  seedHook = fn;
}

export function getPool(): pg.Pool {
  const url = getSupabaseDbUrl();
  if (!url) {
    throw new DbConfigError();
  }
  if (pool && poolConnectionString === url) {
    return pool;
  }
  if (pool && poolConnectionString !== url) {
    void pool.end().catch(() => {});
    pool = null;
    readyPromise = null;
    isSchemaAndSeedReady = false;
  }

  const isLocal = /@(localhost|127\.0\.0\.1)(:|\/)/i.test(url);
  pool = new pg.Pool({
    connectionString: url,
    ssl: isLocal ? undefined : { rejectUnauthorized: false },
    max: 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 10_000
  });
  poolConnectionString = url;

  pool.on('error', (err) => {
    console.error('[FraudShield DB] Idle pool client error:', sanitizeDbErrorMessage(err));
  });

  return pool;
}

export async function rawQuery<T extends pg.QueryResultRow = pg.QueryResultRow>(
  text: string,
  params: unknown[] = [],
  executor?: QueryExecutor
): Promise<pg.QueryResult<T>> {
  const runner = executor ?? getPool();
  try {
    return await runner.query<T>(text, params);
  } catch (err) {
    if (err instanceof DbConfigError) throw err;
    if (isDbConnectivityError(err)) {
      throw new DbConnectionError(`Database connection failed: ${sanitizeDbErrorMessage(err)}`);
    }
    throw err;
  }
}

export async function rawQueryOne<T extends pg.QueryResultRow = pg.QueryResultRow>(
  text: string,
  params: unknown[] = [],
  executor?: QueryExecutor
): Promise<T | undefined> {
  const result = await rawQuery<T>(text, params, executor);
  return result.rows[0];
}

export async function rawWithTransaction<T>(fn: (client: pg.PoolClient) => Promise<T>): Promise<T> {
  let client: pg.PoolClient;
  try {
    client = await getPool().connect();
  } catch (err) {
    if (err instanceof DbConfigError) throw err;
    if (isDbConnectivityError(err)) {
      throw new DbConnectionError(`Database connection failed: ${sanitizeDbErrorMessage(err)}`);
    }
    throw err;
  }

  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Ignore rollback error after primary failure
    }
    if (err instanceof DbConfigError) throw err;
    if (isDbConnectivityError(err)) {
      throw new DbConnectionError(`Database connection failed: ${sanitizeDbErrorMessage(err)}`);
    }
    throw err;
  } finally {
    client.release();
  }
}

const MIGRATION_PATH = path.resolve(process.cwd(), 'supabase', 'migrations', '202612140001_fraudshield_schema.sql');

export async function initDatabase(): Promise<void> {
  if (!fs.existsSync(MIGRATION_PATH)) {
    throw new Error(`PostgreSQL migration file missing at ${MIGRATION_PATH}`);
  }
  const migrationSql = fs.readFileSync(MIGRATION_PATH, 'utf8');
  await rawWithTransaction(async (client) => {
    await client.query(migrationSql);
  });
}

export async function ensureDatabaseReady(): Promise<void> {
  if (!isDatabaseConfigured()) {
    throw new DbConfigError();
  }
  if (isSchemaAndSeedReady) return;
  if (!readyPromise) {
    readyPromise = (async () => {
      try {
        await initDatabase();
        if (seedHook) {
          await seedHook();
        }
        isSchemaAndSeedReady = true;
      } catch (err) {
        readyPromise = null;
        throw err;
      }
    })();
  }
  await readyPromise;
}

export async function query<T extends pg.QueryResultRow = pg.QueryResultRow>(
  text: string,
  params: unknown[] = []
): Promise<pg.QueryResult<T>> {
  await ensureDatabaseReady();
  return rawQuery<T>(text, params);
}

export async function queryOne<T extends pg.QueryResultRow = pg.QueryResultRow>(
  text: string,
  params: unknown[] = []
): Promise<T | undefined> {
  const result = await query<T>(text, params);
  return result.rows[0];
}

export async function withTransaction<T>(fn: (client: pg.PoolClient) => Promise<T>): Promise<T> {
  await ensureDatabaseReady();
  return rawWithTransaction(fn);
}

export async function getDatabaseHealth(): Promise<{
  configured: boolean;
  connected: boolean;
  schema: string;
  error?: string;
}> {
  if (!isDatabaseConfigured()) {
    return {
      configured: false,
      connected: false,
      schema: 'fraudshield',
      error: 'SUPABASE_DB_URL is not configured in server secrets.'
    };
  }
  try {
    await rawQuery('SELECT 1 AS ok');
    return {
      configured: true,
      connected: true,
      schema: 'fraudshield'
    };
  } catch (err) {
    return {
      configured: true,
      connected: false,
      schema: 'fraudshield',
      error: sanitizeDbErrorMessage(err)
    };
  }
}
