import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import argon2 from 'argon2';
import { createHash, randomUUID } from 'node:crypto';
import { Writable } from 'node:stream';
import type { RowDataPacket } from 'mysql2';
import { createApp } from '../../src/app.js';
import { parseEnv } from '../../src/config/env.js';
import { createLogger } from '../../src/logger.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import type { Mailer } from '../../src/mail/mailer.js';
import { runMigrations } from '../helpers/migrate.js';
import {
  seedLoginFixtures,
  clearLoginFixtures,
  VENUE_ID,
  ROLE_ID,
} from '../helpers/login-fixtures.js';

const env = parseEnv(process.env);
const logger = createLogger(
  'silent',
  new Writable({
    write: (_c, _e, cb) => {
      cb();
    },
  }),
);
const mailer: Mailer = { send: () => Promise.resolve() };
const ORIGIN = 'http://127.0.0.1:5283';
const EMAIL = 'reset-devices@example.com';
const TOKEN = 'a'.repeat(43);

let pool: DbPool;
const userId = randomUUID();
const staffId = randomUUID();
const deviceId = randomUUID();

const makeApp = (): ReturnType<typeof createApp> =>
  createApp({ env: { ...env, CORS_ORIGINS: [ORIGIN] }, logger, pool, mailer });

async function reset(): Promise<request.Response> {
  const csrf = await request(makeApp()).get('/api/v1/staff/auth/csrf').set('Origin', ORIGIN);
  const raw: unknown = csrf.headers['set-cookie'];
  const lines = Array.isArray(raw) ? raw.filter((v): v is string => typeof v === 'string') : [];
  const line = lines.find((v) => v.startsWith('bp_csrf=')) ?? '';
  const token = line.slice('bp_csrf='.length).split(';')[0] ?? '';
  return request(makeApp())
    .post('/api/v1/staff/auth/password/reset')
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', token)
    .set('Cookie', `bp_csrf=${token}`)
    .send({ token: TOKEN, new_password: 'Brand-New-Pass#2' });
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await seedLoginFixtures(pool);
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, 'Reset', 'staff')`,
    [userId, EMAIL, await argon2.hash('Old-Passw0rd!#1')],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Reset', 1)`,
    [staffId, VENUE_ID, userId, ROLE_ID],
  );
  await pool.query(
    `INSERT INTO devices (id, venue_id, name, kind, remembered_staff_id, pin_failed_count)
     VALUES (?, ?, 'Tablet', 'staff_phone', ?, 3)`,
    [deviceId, VENUE_ID, staffId],
  );
  await pool.query(
    `INSERT INTO password_resets (id, user_id, token_hash, expires_at, created_at)
     VALUES (?, ?, ?, DATE_ADD(NOW(3), INTERVAL 30 MINUTE), NOW(3))`,
    [randomUUID(), userId, createHash('sha256').update(TOKEN, 'utf8').digest()],
  );
});

afterAll(async () => {
  await pool.query('DELETE FROM devices WHERE id = ?', [deviceId]);
  await pool.query('DELETE FROM password_resets WHERE user_id = ?', [userId]);
  await pool.query('DELETE FROM staff_members WHERE id = ?', [staffId]);
  await pool.query('DELETE FROM users WHERE id = ?', [userId]);
  await clearLoginFixtures(pool);
  await pool.end();
});

describe('staff password reset and remembered devices', () => {
  it('forgets the person on every remembered device and clears the PIN lock', async () => {
    const res = await reset();
    expect(res.status).toBe(204);
    const [rows] = await pool.query<RowDataPacket[]>(
      'SELECT remembered_staff_id, pin_failed_count FROM devices WHERE id = ?',
      [deviceId],
    );
    expect(rows[0]?.remembered_staff_id).toBeNull();
    expect(Number(rows[0]?.pin_failed_count)).toBe(0);
  });
});
