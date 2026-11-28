import { randomBytes, randomUUID } from 'node:crypto';
import type { RowDataPacket } from 'mysql2';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseEnv } from '../../src/config/env.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import { migrateDown, runMigrations } from '../helpers/migrate.js';
import { columnsOf, tableExists, viewExists } from '../helpers/schema.js';

const env = parseEnv(process.env);
const MIGRATION = '0009_align_identity_schema.sql';

const UPDATED_AT = new Date('2026-03-01T10:00:00.000Z');
const ISSUED_AT = new Date('2026-03-02T09:00:00.000Z');
const LOGGED_AT = new Date('2026-03-02T09:05:00.000Z');
const EXPIRES_AT = new Date('2026-04-02T09:00:00.000Z');
const REMEMBER_EXPIRES_AT = new Date('2026-06-02T09:00:00.000Z');
const LOCKED_UNTIL = new Date('2026-03-03T12:00:00.000Z');
const PREV_VALID_UNTIL = new Date('2026-03-02T09:30:00.000Z');
const PERMISSION = 'audit.view';

let pool: DbPool;
let fx: Record<string, string>;
let tokenHash: Buffer;
let prevTokenHash: Buffer;
let pinHash: Buffer;
let subjectSuccess: string;
let subjectFail: string;

interface NameRow extends RowDataPacket {
  name: string;
}

async function insertFixture(): Promise<void> {
  fx = {
    venueId: randomUUID(),
    roleId: randomUUID(),
    userId: randomUUID(),
    staffId: randomUUID(),
    deviceId: randomUUID(),
    sessionId: randomUUID(),
    refreshTokenId: randomUUID(),
    familyId: randomUUID(),
    successAttemptId: randomUUID(),
    failAttemptId: randomUUID(),
  };
  tokenHash = randomBytes(32);
  prevTokenHash = randomBytes(32);
  pinHash = randomBytes(64);
  subjectSuccess = `subject-${randomUUID()}`;
  subjectFail = `subject-${randomUUID()}`;

  await pool.query('INSERT INTO venues (id, name) VALUES (?, ?)', [
    fx['venueId'],
    'Migration Venue',
  ]);
  await pool.query("INSERT INTO roles (id, venue_id, `key`, name) VALUES (?, ?, 'owner', ?)", [
    fx['roleId'],
    fx['venueId'],
    `mig-${randomUUID().slice(0, 8)}`,
  ]);
  await pool.query(
    "INSERT INTO users (id, email, display_name, kind) VALUES (?, ?, 'Migration Staff', 'staff')",
    [fx['userId'], `${String(fx['userId'])}@example.test`],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name)
     VALUES (?, ?, ?, ?, 'Migration Staff')`,
    [fx['staffId'], fx['venueId'], fx['userId'], fx['roleId']],
  );
  await pool.query(
    `INSERT INTO staff_pins (staff_id, pin_hash, failed_attempts, locked_until, updated_at)
     VALUES (?, ?, 2, NULL, ?)`,
    [fx['staffId'], pinHash, UPDATED_AT],
  );
  await pool.query("INSERT INTO devices (id, venue_id, kind) VALUES (?, ?, 'bar_tablet')", [
    fx['deviceId'],
    fx['venueId'],
  ]);
  await pool.query(
    `INSERT INTO device_tokens
       (device_id, token_hash, prev_token_hash, prev_valid_until, expires_at,
        remember_expires_at, remembered_staff_id, pin_failed_count, pin_locked_until)
     VALUES (?, ?, ?, ?, ?, ?, ?, 3, ?)`,
    [
      fx['deviceId'],
      tokenHash,
      prevTokenHash,
      PREV_VALID_UNTIL,
      EXPIRES_AT,
      REMEMBER_EXPIRES_AT,
      fx['staffId'],
      LOCKED_UNTIL,
    ],
  );
  await pool.query(
    `INSERT INTO sessions (id, user_id, staff_id, device_id, surface, auth_method, expires_at)
     VALUES (?, ?, ?, ?, 'panel', 'pin', ?)`,
    [fx['sessionId'], fx['userId'], fx['staffId'], fx['deviceId'], EXPIRES_AT],
  );
  await pool.query(
    `INSERT INTO refresh_tokens (id, session_id, family_id, token_hash, issued_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
    [fx['refreshTokenId'], fx['sessionId'], fx['familyId'], randomBytes(32), ISSUED_AT, EXPIRES_AT],
  );
  await pool.query(
    "INSERT IGNORE INTO permissions (`key`, label, grp) VALUES (?, 'View audit log', 'admin')",
    [PERMISSION],
  );
  await pool.query('INSERT INTO role_permissions (role_id, permission) VALUES (?, ?)', [
    fx['roleId'],
    PERMISSION,
  ]);
  await pool.query(
    `INSERT INTO auth_attempts (id, kind, subject_key, outcome, created_at)
     VALUES (?, 'login', ?, 'success', ?), (?, 'login', ?, 'fail_password', ?)`,
    [
      fx['successAttemptId'],
      subjectSuccess,
      LOGGED_AT,
      fx['failAttemptId'],
      subjectFail,
      LOGGED_AT,
    ],
  );
}

async function removeFixture(): Promise<void> {
  await pool.query('DELETE FROM auth_attempts WHERE id IN (?, ?)', [
    fx['successAttemptId'],
    fx['failAttemptId'],
  ]);
  await pool.query('DELETE FROM refresh_tokens WHERE id = ?', [fx['refreshTokenId']]);
  await pool.query('DELETE FROM sessions WHERE id = ?', [fx['sessionId']]);
  await pool.query('DELETE FROM role_permissions WHERE role_id = ?', [fx['roleId']]);
  await pool.query('DELETE FROM staff_pins WHERE staff_id = ?', [fx['staffId']]);
  if (await tableExists(pool, 'device_tokens')) {
    await pool.query('DELETE FROM device_tokens WHERE device_id = ?', [fx['deviceId']]);
  }
  await pool.query('DELETE FROM devices WHERE id = ?', [fx['deviceId']]);
  await pool.query('DELETE FROM staff_members WHERE id = ?', [fx['staffId']]);
  await pool.query('DELETE FROM users WHERE id = ?', [fx['userId']]);
  await pool.query('DELETE FROM roles WHERE id = ?', [fx['roleId']]);
  await pool.query('DELETE FROM venues WHERE id = ?', [fx['venueId']]);
}

/** The fixture rows as the aligned schema should hold them. */
async function expectAligned(): Promise<void> {
  const [pins] = await pool.query<RowDataPacket[]>(
    'SELECT failed_count, set_at FROM staff_pins WHERE staff_id = ?',
    [fx['staffId']],
  );
  expect(pins[0]).toEqual({ failed_count: 2, set_at: UPDATED_AT });

  const [tokens] = await pool.query<RowDataPacket[]>(
    'SELECT device_id, created_at FROM refresh_tokens WHERE id = ?',
    [fx['refreshTokenId']],
  );
  expect(tokens[0]).toEqual({ device_id: fx['deviceId'], created_at: ISSUED_AT });

  const [attempts] = await pool.query<RowDataPacket[]>(
    'SELECT id, subject_hash, success FROM auth_attempts WHERE id IN (?, ?)',
    [fx['successAttemptId'], fx['failAttemptId']],
  );
  const byId = new Map(attempts.map((row) => [row['id'], row]));
  expect(byId.get(fx['successAttemptId'])).toEqual(
    expect.objectContaining({ subject_hash: subjectSuccess, success: 1 }),
  );
  expect(byId.get(fx['failAttemptId'])).toEqual(
    expect.objectContaining({ subject_hash: subjectFail, success: 0 }),
  );

  const [grants] = await pool.query<RowDataPacket[]>(
    'SELECT permission_key FROM role_permissions WHERE role_id = ?',
    [fx['roleId']],
  );
  expect(grants).toEqual([{ permission_key: PERMISSION }]);

  const [devices] = await pool.query<RowDataPacket[]>(
    `SELECT token_hash, expires_at, remember_expires_at, remembered_staff_id,
            pin_failed_count, pin_locked_until, prev_token_hash, prev_valid_until
       FROM devices WHERE id = ?`,
    [fx['deviceId']],
  );
  expect(devices[0]).toEqual({
    token_hash: tokenHash,
    expires_at: EXPIRES_AT,
    remember_expires_at: REMEMBER_EXPIRES_AT,
    remembered_staff_id: fx['staffId'],
    pin_failed_count: 3,
    pin_locked_until: LOCKED_UNTIL,
    prev_token_hash: prevTokenHash,
    prev_valid_until: PREV_VALID_UNTIL,
  });
  expect(await tableExists(pool, 'device_tokens')).toBe(false);
}

/** The same fixture rows back in the 0008 shape, after the down script. */
async function expectRestored(): Promise<void> {
  const [pins] = await pool.query<RowDataPacket[]>(
    'SELECT failed_attempts, updated_at FROM staff_pins WHERE staff_id = ?',
    [fx['staffId']],
  );
  expect(pins[0]).toEqual({ failed_attempts: 2, updated_at: UPDATED_AT });
  expect(await columnsOf(pool, 'staff_pins')).not.toContain('failed_count');

  const [tokens] = await pool.query<RowDataPacket[]>(
    'SELECT issued_at FROM refresh_tokens WHERE id = ?',
    [fx['refreshTokenId']],
  );
  expect(tokens[0]).toEqual({ issued_at: ISSUED_AT });
  expect(await columnsOf(pool, 'refresh_tokens')).not.toContain('device_id');

  const [attempts] = await pool.query<RowDataPacket[]>(
    'SELECT id, subject_key FROM auth_attempts WHERE id IN (?, ?)',
    [fx['successAttemptId'], fx['failAttemptId']],
  );
  const byId = new Map(attempts.map((row) => [row['id'], row['subject_key']]));
  expect(byId.get(fx['successAttemptId'])).toBe(subjectSuccess);
  expect(byId.get(fx['failAttemptId'])).toBe(subjectFail);
  expect(await columnsOf(pool, 'auth_attempts')).not.toContain('success');

  const [grants] = await pool.query<RowDataPacket[]>(
    'SELECT `permission` FROM role_permissions WHERE role_id = ?',
    [fx['roleId']],
  );
  expect(grants).toEqual([{ permission: PERMISSION }]);

  const [tokenRows] = await pool.query<RowDataPacket[]>(
    `SELECT token_hash, expires_at, remember_expires_at, remembered_staff_id,
            pin_failed_count, pin_locked_until, prev_token_hash, prev_valid_until
       FROM device_tokens WHERE device_id = ?`,
    [fx['deviceId']],
  );
  expect(tokenRows[0]).toEqual({
    token_hash: tokenHash,
    expires_at: EXPIRES_AT,
    remember_expires_at: REMEMBER_EXPIRES_AT,
    remembered_staff_id: fx['staffId'],
    pin_failed_count: 3,
    pin_locked_until: LOCKED_UNTIL,
    prev_token_hash: prevTokenHash,
    prev_valid_until: PREV_VALID_UNTIL,
  });
  const [deviceRows] = await pool.query<RowDataPacket[]>(
    'SELECT token_hash FROM devices WHERE id = ?',
    [fx['deviceId']],
  );
  expect(deviceRows[0]).toEqual({ token_hash: null });
  expect(await columnsOf(pool, 'devices')).not.toContain('pin_failed_count');
  expect(await viewExists(pool, 'magic_links_with_codes')).toBe(false);
}

/** How many applied migrations sit at or after 0009, so the test stays right when later ones are added. */
async function stepsBackToMigration(): Promise<number> {
  const [rows] = await pool.query<NameRow[]>('SELECT name FROM schema_migrations WHERE name >= ?', [
    MIGRATION,
  ]);
  return rows.length;
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  const [applied] = await pool.query<NameRow[]>(
    'SELECT name FROM schema_migrations WHERE name = ?',
    [MIGRATION],
  );
  if (applied.length > 0) {
    await migrateDown(pool, await stepsBackToMigration());
  }
  await insertFixture();
});

afterAll(async () => {
  await runMigrations(pool);
  await removeFixture();
  await pool.end();
});

describe('migration 0009 keeps existing identity rows', () => {
  it('up: backfills the aligned columns from the 0008 rows', async () => {
    await runMigrations(pool);
    await expectAligned();
  });

  it('down: restores the 0008 columns and device_tokens with the same data', async () => {
    expect(await columnsOf(pool, 'staff_pins')).toContain('failed_count');
    await migrateDown(pool, await stepsBackToMigration());
    await expectRestored();
  });

  it('up again after down: the same rows come back aligned', async () => {
    await runMigrations(pool);
    await expectAligned();
  });
});
