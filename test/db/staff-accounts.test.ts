import argon2 from 'argon2';
import type { RowDataPacket } from 'mysql2';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { parseEnv } from '../../src/config/env.js';
import { runMigrations } from '../../src/db/migrate.js';
import { createPool, type DbPool } from '../../src/db/pool.js';
import {
  ensureDefaultVenue,
  FIRST_VENUE_ID,
  ROLE_IDS,
  seedFirstVenue,
  type RoleKey,
} from '../../src/db/seed/reference-data.js';
import {
  DEV_PASSWORD,
  DEV_STAFF_ACCOUNTS,
  seedStaffAccounts,
  type StaffAccountSeed,
} from '../../src/db/seed/staff-accounts.js';

// The development seed creates one active staff member per role, each with a password and a
// PIN. It runs against a real MySQL here, with its own email addresses so it never touches the
// accounts the other suites use. Running it twice changes nothing.

const env = parseEnv(process.env);
const ROLES: RoleKey[] = ['owner', 'floor', 'kitchen'];

const TEST_ACCOUNTS: StaffAccountSeed[] = [
  { email: 'seed-owner@example.com', displayName: 'Seed Owner', role: 'owner', pin: '1357' },
  { email: 'seed-floor@example.com', displayName: 'Seed Floor', role: 'floor', pin: '2468' },
  { email: 'seed-kitchen@example.com', displayName: 'Seed Kitchen', role: 'kitchen', pin: '1122' },
];
const TEST_EMAILS = TEST_ACCOUNTS.map((account) => account.email);

let pool: DbPool;
let venueId: string;

interface StaffRow extends RowDataPacket {
  staff_id: string;
  role_id: string;
  venue_id: string;
  is_active: number;
  kind: string;
  password_hash: string;
  pin_hash: Buffer | null;
  email: string;
}

async function staffRowsFor(emails: string[]): Promise<StaffRow[]> {
  const placeholders = emails.map(() => '?').join(', ');
  const [rows] = await pool.query<StaffRow[]>(
    `SELECT sm.id AS staff_id, sm.role_id, sm.venue_id, sm.is_active, u.kind,
            u.password_hash, p.pin_hash, u.email
       FROM identity_users u
       JOIN identity_staff_members sm ON sm.user_id = u.id
  LEFT JOIN identity_staff_pins p ON p.staff_id = sm.id
      WHERE u.email IN (${placeholders})
      ORDER BY u.email`,
    emails,
  );
  return rows;
}

async function countRows(sql: string, params: string[]): Promise<number> {
  const [rows] = await pool.query<RowDataPacket[]>(sql, params);
  return Number(rows[0]?.['n'] ?? 0);
}

beforeAll(async () => {
  pool = createPool(env);
  await runMigrations(pool);
  await ensureDefaultVenue(pool);
  venueId = await seedFirstVenue(pool);
});

afterAll(async () => {
  await pool.query(
    `DELETE p FROM identity_staff_pins p
       JOIN identity_staff_members sm ON sm.id = p.staff_id
       JOIN identity_users u ON u.id = sm.user_id
      WHERE u.email IN (?, ?, ?)`,
    TEST_EMAILS,
  );
  await pool.query(
    `DELETE sm FROM identity_staff_members sm
       JOIN identity_users u ON u.id = sm.user_id
      WHERE u.email IN (?, ?, ?)`,
    TEST_EMAILS,
  );
  await pool.query('DELETE FROM identity_users WHERE email IN (?, ?, ?)', TEST_EMAILS);
  await pool.end();
});

describe('DEV_STAFF_ACCOUNTS', () => {
  it('has exactly one account for each role', () => {
    expect(DEV_STAFF_ACCOUNTS.map((account) => account.role).sort()).toEqual([...ROLES].sort());
  });

  it('uses four-digit PINs and an email address for every account', () => {
    for (const account of DEV_STAFF_ACCOUNTS) {
      expect(account.pin).toMatch(/^\d{4}$/);
      expect(account.email).toMatch(/^[^@\s]+@[^@\s]+$/);
    }
  });
});

describe('ensureDefaultVenue', () => {
  it('creates the default venue once and returns its id both times', async () => {
    expect(await ensureDefaultVenue(pool)).toBe(FIRST_VENUE_ID);
    expect(await ensureDefaultVenue(pool)).toBe(FIRST_VENUE_ID);
    const count = await countRows('SELECT COUNT(*) AS n FROM venue_venues WHERE id = ?', [
      FIRST_VENUE_ID,
    ]);
    expect(count).toBe(1);
  });
});

describe('seedStaffAccounts', () => {
  it('creates one active staff member per account, with its role, password and PIN', async () => {
    await seedStaffAccounts(pool, venueId, TEST_ACCOUNTS);

    const rows = await staffRowsFor(TEST_EMAILS);
    expect(rows).toHaveLength(TEST_ACCOUNTS.length);
    for (const account of TEST_ACCOUNTS) {
      const row = rows.find((candidate) => candidate.email === account.email);
      expect(row, `no staff row for ${account.email}`).toBeDefined();
      expect(row).toMatchObject({
        role_id: ROLE_IDS[account.role],
        venue_id: venueId,
        is_active: 1,
        kind: 'staff',
      });
      expect(await argon2.verify(row?.password_hash ?? '', DEV_PASSWORD)).toBe(true);
      expect(await argon2.verify(row?.pin_hash?.toString('utf8') ?? '', account.pin)).toBe(true);
    }
  });

  it('running it again creates nothing and keeps the existing password and PIN', async () => {
    const before = await staffRowsFor(TEST_EMAILS);
    await seedStaffAccounts(pool, venueId, TEST_ACCOUNTS);
    const after = await staffRowsFor(TEST_EMAILS);

    expect(after).toHaveLength(before.length);
    expect(after.map((row) => [row.email, row.staff_id, row.password_hash, row.pin_hash])).toEqual(
      before.map((row) => [row.email, row.staff_id, row.password_hash, row.pin_hash]),
    );
  });

  it('refuses an account with a PIN that is not four digits, before writing anything', async () => {
    const bad: StaffAccountSeed[] = [
      { email: 'seed-bad@example.com', displayName: 'Bad', role: 'floor', pin: '12ab' },
    ];
    await expect(seedStaffAccounts(pool, venueId, bad)).rejects.toThrow();
    expect(await staffRowsFor(['seed-bad@example.com'])).toEqual([]);
  });
});
