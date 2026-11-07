import { randomUUID } from 'node:crypto';
import argon2 from 'argon2';
import type { RowDataPacket } from 'mysql2';
import type { DbPool } from '../../src/db/pool.js';

export const VENUE_ID = '11111111-1111-1111-1111-111111111111';
export const ROLE_ID = '22222222-2222-2222-2222-222222222222';
const PASSWORD = 'Str0ng!Pass#1';

export async function seedLoginFixtures(pool: DbPool): Promise<void> {
  const hash = await argon2.hash(PASSWORD);

  // seed venue and role (FK deps) ------------------------------------------
  await pool.query(`INSERT IGNORE INTO venue_venues (id, name) VALUES (?, ?)`, [
    VENUE_ID,
    'Test Venue',
  ]);
  await pool.query(`INSERT IGNORE INTO identity_roles (id, name) VALUES (?, ?)`, [
    ROLE_ID,
    'encargado',
  ]);

  // users -------------------------------------------------------------------
  const users: Array<{ id: string; email: string; locked?: boolean; badHash?: boolean }> = [
    { id: randomUUID(), email: 'encargado@example.com' },
    { id: randomUUID(), email: 'customer@example.com' },
    { id: randomUUID(), email: 'locked@example.com', locked: true },
    { id: randomUUID(), email: 'inactive_staff@example.com' },
    { id: randomUUID(), email: 'badhash@example.com', badHash: true },
  ];

  for (const u of users) {
    await pool.query(
      `INSERT IGNORE INTO identity_users
         (id, email, password_hash, display_name, kind, is_locked)
       VALUES (?, ?, ?, ?, 'staff', ?)`,
      [u.id, u.email, u.badHash ? 'not-a-valid-argon2-hash' : hash, u.email, u.locked ? 1 : 0],
    );
  }

  // active staff for encargado@example.com ----------------------------------
  const encargadoId = await userId(pool, 'encargado@example.com');
  await pool.query(
    `INSERT IGNORE INTO identity_staff_members
       (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Encargado Test', 1)`,
    [randomUUID(), VENUE_ID, encargadoId, ROLE_ID],
  );

  // inactive staff for inactive_staff@example.com ---------------------------
  const inactiveId = await userId(pool, 'inactive_staff@example.com');
  await pool.query(
    `INSERT IGNORE INTO identity_staff_members
       (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Inactive Test', 0)`,
    [randomUUID(), VENUE_ID, inactiveId, ROLE_ID],
  );
  // customer@example.com gets no staff_member row intentionally
}

export async function clearLoginFixtures(pool: DbPool): Promise<void> {
  await pool.query(`DELETE FROM identity_refresh_tokens WHERE session_id IN
    (SELECT id FROM identity_sessions WHERE user_id IN
      (SELECT id FROM identity_users WHERE email LIKE '%@example.com'))`);
  await pool.query(`DELETE FROM identity_sessions WHERE user_id IN
    (SELECT id FROM identity_users WHERE email LIKE '%@example.com')`);
  await pool.query(
    `DELETE FROM identity_staff_members WHERE user_id IN
    (SELECT id FROM identity_users WHERE email LIKE '%@example.com')`,
  );
  await pool.query(`DELETE FROM identity_users WHERE email LIKE '%@example.com'`);
}

interface IdRow extends RowDataPacket {
  id: string;
}

async function userId(pool: DbPool, email: string): Promise<string> {
  const [rows] = await pool.query<IdRow[]>('SELECT id FROM identity_users WHERE email = ?', [
    email,
  ]);
  const row = rows[0];
  if (!row) throw new Error(`fixture user not found: ${email}`);
  return row.id;
}
