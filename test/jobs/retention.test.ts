import { randomBytes, randomUUID } from 'node:crypto';
import type { RowDataPacket } from 'mysql2';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { parseEnv } from '../../src/config/env.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { forgetOldAccess } from '../../src/jobs/retention.js';
import { runMigrations } from '../helpers/migrate.js';

const NOW = new Date('2026-12-24T12:00:00.000Z');
const LIMIT = new Date('2026-11-24T12:00:00.000Z');
const JUST_OVER = new Date('2026-11-24T11:59:59.999Z');
const LATER = new Date('2027-01-01T00:00:00.000Z');
const NOTHING = { sessions: 0, magicLinks: 0, attempts: 0 };
const TABLES = ['refresh_tokens', 'sessions', 'magic_link_codes', 'magic_links', 'auth_attempts'];

let pool: DbPool;
const userId = randomUUID();

const clear = async (): Promise<void> => {
  for (const table of TABLES) await pool.query(`DELETE FROM ${table}`);
};

beforeAll(async () => {
  pool = createPool(parseEnv(process.env));
  await runMigrations(pool);
  await pool.query("INSERT INTO users (id, email, display_name) VALUES (?, ?, 'Ana')", [
    userId,
    `retention-${userId}@example.com`,
  ]);
});
beforeEach(clear);
afterEach(() => {
  vi.restoreAllMocks();
});
afterAll(async () => {
  await clear();
  await pool.query('DELETE FROM users WHERE id = ?', [userId]);
  await pool.end();
});

async function session(expiresAt: Date, revokedAt: Date | null = null): Promise<string> {
  const id = randomUUID();
  await pool.query(
    "INSERT INTO sessions (id, user_id, surface, auth_method, expires_at, revoked_at) VALUES (?, ?, 'web', 'password', ?, ?)",
    [id, userId, expiresAt, revokedAt],
  );
  await pool.query(
    'INSERT INTO refresh_tokens (id, session_id, family_id, token_hash, expires_at) VALUES (UUID(), ?, UUID(), ?, ?)',
    [id, randomBytes(32), expiresAt],
  );
  return id;
}

async function magicLink(expiresAt: Date): Promise<string> {
  const id = randomUUID();
  await pool.query(
    'INSERT INTO magic_links (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)',
    [id, userId, randomBytes(32), expiresAt],
  );
  await pool.query('INSERT INTO magic_link_codes (magic_link_id, code_hash) VALUES (?, ?)', [
    id,
    randomBytes(32),
  ]);
  return id;
}

async function attempt(createdAt: string): Promise<string> {
  const id = randomUUID();
  await pool.query(
    "INSERT INTO auth_attempts (id, kind, outcome, created_at) VALUES (?, 'password', 'ok', ?)",
    [id, new Date(createdAt)],
  );
  return id;
}

async function column(name: string, table: string): Promise<string[]> {
  const [rows] = await pool.query<RowDataPacket[]>(`SELECT ${name} AS value FROM ${table}`);
  return rows.map((row) => String(row['value'])).sort();
}

describe('forgetOldAccess', () => {
  it('deletes a session with its tokens just after 30 days from its end, not at the limit', async () => {
    await session(JUST_OVER);
    await session(LATER, JUST_OVER);
    await session(JUST_OVER, LIMIT);
    const kept = [await session(LIMIT), await session(LATER, LIMIT), await session(LATER)].sort();
    expect(await forgetOldAccess(pool, NOW)).toEqual({ ...NOTHING, sessions: 3 });
    expect(await column('id', 'sessions')).toEqual(kept);
    expect(await column('session_id', 'refresh_tokens')).toEqual(kept);
  });

  it('deletes a sign-in link with its code just after 30 days from its expiry, not at the limit', async () => {
    await magicLink(JUST_OVER);
    const kept = [await magicLink(LIMIT)];
    expect(await forgetOldAccess(pool, NOW)).toEqual({ ...NOTHING, magicLinks: 1 });
    expect(await column('id', 'magic_links')).toEqual(kept);
    expect(await column('magic_link_id', 'magic_link_codes')).toEqual(kept);
  });

  it('deletes a sign-in attempt just after 12 months, not at the limit', async () => {
    await attempt('2025-12-24T11:59:59.999Z');
    const kept = [await attempt('2025-12-24T12:00:00.000Z')];
    expect(await forgetOldAccess(pool, NOW)).toEqual({ ...NOTHING, attempts: 1 });
    expect(await column('id', 'auth_attempts')).toEqual(kept);
  });

  it('counts 12 months back from a 29 February', async () => {
    await attempt('2027-02-27T12:00:00.000Z');
    const kept = [await attempt('2027-02-28T12:00:00.000Z')];
    await forgetOldAccess(pool, new Date('2028-02-29T12:00:00.000Z'));
    expect(await column('id', 'auth_attempts')).toEqual(kept);
  });

  it('keeps the account, and changes nothing the second time', async () => {
    await session(JUST_OVER);
    await forgetOldAccess(pool, NOW);
    expect(await forgetOldAccess(pool, NOW)).toEqual(NOTHING);
    expect(await column('id', 'users')).toContain(userId);
  });

  it('keeps the tokens of a session it could not delete, and finishes in the next run', async () => {
    const id = await session(JUST_OVER);
    const connection = await pool.getConnection();
    const query = connection.query.bind(connection) as (
      sql: string,
      values?: unknown,
    ) => Promise<unknown>;
    vi.spyOn(connection, 'query').mockImplementation(((sql: string, values?: unknown) =>
      sql.startsWith('DELETE FROM sessions')
        ? Promise.reject(new Error('connection lost'))
        : query(sql, values)) as never);
    vi.spyOn(pool, 'getConnection').mockResolvedValue(connection);
    await expect(forgetOldAccess(pool, NOW)).rejects.toThrow('connection lost');
    vi.restoreAllMocks();
    expect(await column('session_id', 'refresh_tokens')).toEqual([id]);
    expect(await forgetOldAccess(pool, NOW)).toEqual({ ...NOTHING, sessions: 1 });
    expect(await column('session_id', 'refresh_tokens')).toEqual([]);
  });

  it('deletes more sessions than one batch holds', async () => {
    await pool.query(
      `INSERT INTO sessions (id, user_id, surface, auth_method, expires_at)
       WITH RECURSIVE numbers AS (SELECT 1 AS n UNION ALL SELECT n + 1 FROM numbers WHERE n < 501)
       SELECT UUID(), ?, 'web', 'password', ? FROM numbers`,
      [userId, JUST_OVER],
    );
    expect(await forgetOldAccess(pool, NOW)).toEqual({ ...NOTHING, sessions: 501 });
  });

  it('uses the time of the call by default', async () => {
    const kept = [await session(new Date())];
    await forgetOldAccess(pool);
    expect(await column('id', 'sessions')).toEqual(kept);
  });
});
