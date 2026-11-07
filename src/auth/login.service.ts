import argon2 from 'argon2';
import { randomUUID } from 'node:crypto';
import type { RowDataPacket } from 'mysql2';
import type { DbPool } from '../db/pool.js';
import { SESSION_TTL_SECONDS, signSessionToken } from './session-token.js';

export type LoginError = { kind: 'invalid_credentials' } | { kind: 'no_staff_access' };

export type LoginResult =
  | { ok: true; user: LoginUser; staff: LoginStaff; sessionToken: string }
  | { ok: false; error: LoginError };

export interface LoginUser {
  id: string;
  email: string;
  displayName: string;
}

export interface LoginStaff {
  id: string;
  venueId: string;
  role: string;
}

interface UserRow extends RowDataPacket {
  id: string;
  email: string;
  password_hash: string | null;
  display_name: string;
  is_locked: number;
}

interface StaffRow extends RowDataPacket {
  id: string;
  venue_id: string;
  role_name: string;
}

// Unknown emails are verified against a real argon2 hash of a random secret so
// their response time matches a wrong password. Prevents user enumeration by timing.
const DUMMY_HASH_PROMISE = argon2.hash(randomUUID());

async function verifyHash(hash: string | null, password: string): Promise<boolean> {
  try {
    return await argon2.verify(hash ?? (await DUMMY_HASH_PROMISE), password);
  } catch {
    return false;
  }
}

export async function loginStaff(
  pool: DbPool,
  email: string,
  password: string,
  jwtSecret: string,
): Promise<LoginResult> {
  // Normalise email: DB stores citext-equivalent (utf8mb4_unicode_ci)
  const normalised = email.trim().toLowerCase();

  const [userRows] = await pool.query<UserRow[]>(
    `SELECT id, email, password_hash, display_name, is_locked
       FROM identity_users
      WHERE email = ? AND deleted_at IS NULL
      LIMIT 1`,
    [normalised],
  );

  const user = userRows[0];

  // Always run the verify even for unknown emails (timing-safe).
  const passwordOk = await verifyHash(user?.password_hash ?? null, password);

  if (!user || !passwordOk || user.is_locked === 1) {
    return { ok: false, error: { kind: 'invalid_credentials' } };
  }

  // Only accounts linked to an active staff member get through.
  const [staffRows] = await pool.query<StaffRow[]>(
    `SELECT sm.id, sm.venue_id, r.name AS role_name
       FROM identity_staff_members sm
       JOIN identity_roles r ON r.id = sm.role_id
      WHERE sm.user_id = ? AND sm.is_active = 1
      LIMIT 1`,
    [user.id],
  );

  const staff = staffRows[0];
  if (!staff) {
    return { ok: false, error: { kind: 'no_staff_access' } };
  }

  // Create the session row (audit + future revocation) and the signed JWT.
  const sessionId = randomUUID();
  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_TTL_SECONDS * 1000);

  await pool.execute(
    `INSERT INTO identity_sessions
       (id, user_id, staff_id, surface, auth_method, expires_at, last_seen_at)
     VALUES (?, ?, ?, 'panel', 'password', ?, ?)`,
    [sessionId, user.id, staff.id, expiresAt, now],
  );

  await pool.execute(
    `UPDATE identity_users
        SET last_login_at = ?
      WHERE id = ?`,
    [now, user.id],
  );

  await pool.execute(
    `UPDATE identity_staff_members
        SET last_access_at = ?, last_access_surface = 'panel'
      WHERE id = ?`,
    [now, staff.id],
  );

  const sessionToken = await signSessionToken(
    {
      sub: user.id,
      sid: sessionId,
      staffId: staff.id,
      venueId: staff.venue_id,
      role: staff.role_name,
      surface: 'panel',
    },
    jwtSecret,
  );

  return {
    ok: true,
    sessionToken,
    user: { id: user.id, email: user.email, displayName: user.display_name },
    staff: { id: staff.id, venueId: staff.venue_id, role: staff.role_name },
  };
}
