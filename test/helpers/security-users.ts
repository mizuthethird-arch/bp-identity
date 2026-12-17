import { randomUUID } from 'node:crypto';
import argon2 from 'argon2';
import type { DbPool } from '../../src/db/pool.js';
import { ROLE_IDS } from '../../src/db/seed/reference-data.js';
import { VENUE_ID } from './login-fixtures.js';

export const SECURITY_PASSWORD = 'Str0ng!Pass#1';
const DOMAIN = 'security.test';

/** A fresh address on the security test domain, removed by removeSecurityUsers. */
export function securityEmail(label: string): string {
  return `${label}-${randomUUID()}@${DOMAIN}`;
}

/** Creates an active staff person with the owner role and the shared test password. */
export async function createSecurityStaff(pool: DbPool, email: string): Promise<void> {
  const userId = randomUUID();
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, 'Equipo', 'staff')`,
    [userId, email, await argon2.hash(SECURITY_PASSWORD)],
  );
  await pool.query(
    `INSERT INTO staff_members (id, venue_id, user_id, role_id, display_name, is_active)
     VALUES (?, ?, ?, ?, 'Equipo', 1)`,
    [randomUUID(), VENUE_ID, userId, ROLE_IDS.owner],
  );
}

/** Creates a customer account with the shared test password. */
export async function createSecurityCustomer(pool: DbPool, email: string): Promise<void> {
  await pool.query(
    `INSERT INTO users (id, email, password_hash, display_name, kind) VALUES (?, ?, ?, 'Cliente', 'customer')`,
    [randomUUID(), email, await argon2.hash(SECURITY_PASSWORD)],
  );
}

/** Deletes every user on the security test domain and the rows that point to them. */
export async function removeSecurityUsers(pool: DbPool): Promise<void> {
  const users = `SELECT id FROM users WHERE email LIKE '%@${DOMAIN}'`;
  const staff = `SELECT id FROM staff_members WHERE user_id IN (${users})`;
  const sessions = `SELECT id FROM sessions WHERE user_id IN (${users})`;
  await pool.query(`DELETE FROM refresh_tokens WHERE session_id IN (${sessions})`);
  await pool.query(`DELETE FROM sessions WHERE user_id IN (${users})`);
  await pool.query(
    `UPDATE devices SET remembered_staff_id = NULL WHERE remembered_staff_id IN (${staff})`,
  );
  await pool.query(`DELETE FROM staff_pins WHERE staff_id IN (${staff})`);
  await pool.query(
    `DELETE FROM magic_link_codes WHERE magic_link_id IN (SELECT id FROM magic_links WHERE user_id IN (${users}))`,
  );
  await pool.query(`DELETE FROM magic_links WHERE user_id IN (${users})`);
  await pool.query(`DELETE FROM password_resets WHERE user_id IN (${users})`);
  await pool.query(`DELETE FROM staff_members WHERE user_id IN (${users})`);
  await pool.query(`DELETE FROM outbox WHERE CAST(payload AS CHAR) LIKE '%@${DOMAIN}%'`);
  await pool.query(`DELETE FROM users WHERE email LIKE '%@${DOMAIN}'`);
}
