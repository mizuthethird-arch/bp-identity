import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { Db } from '../../db/transaction.js';
import type { DbPool } from '../../db/pool.js';

export type SessionSurface = 'panel' | 'customer';
export type SessionAuthMethod = 'password' | 'pin' | 'google' | 'magic_link';

export interface NewSession {
  id: string;
  userId: string;
  /** Null for a customer session, which has no staff membership. */
  staffId: string | null;
  surface: SessionSurface;
  authMethod: SessionAuthMethod;
  expiresAt: Date;
  lastSeenAt: Date;
  ipHash: Buffer | null; // 32-byte SHA-256 or null
  userAgent: string | null; // already trimmed/limited by caller
}

export interface SessionRecord {
  id: string;
  userId: string;
  staffId: string | null;
  surface: SessionSurface;
  authMethod: SessionAuthMethod;
  expiresAt: Date;
  lastSeenAt: Date;
  revokedAt: Date | null;
  /** Set when the session was opened from a remembered device. Its expiry is then fixed. */
  deviceId: string | null;
}

interface SessionRow extends RowDataPacket {
  id: string;
  user_id: string;
  staff_id: string | null;
  surface: SessionSurface;
  auth_method: SessionAuthMethod;
  expires_at: Date;
  last_seen_at: Date;
  revoked_at: Date | null;
  device_id: string | null;
}

export async function insertSession(db: Db, session: NewSession): Promise<void> {
  await db.execute(
    `INSERT INTO sessions
       (id, user_id, staff_id, surface, auth_method, ip_hash, user_agent,
        expires_at, last_seen_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      session.id,
      session.userId,
      session.staffId,
      session.surface,
      session.authMethod,
      session.ipHash,
      session.userAgent,
      session.expiresAt,
      session.lastSeenAt,
    ],
  );
}

/**
 * Ties a session to the remembered device it was created from and fixes its expiry.
 * Both change in one statement, so a linked session never keeps an ordinary lifetime.
 */
export async function setSessionDevice(
  pool: DbPool,
  sessionId: string,
  deviceId: string,
  expiresAt: Date,
): Promise<void> {
  await pool.execute(`UPDATE sessions SET device_id = ?, expires_at = ? WHERE id = ?`, [
    deviceId,
    expiresAt,
    sessionId,
  ]);
}

export async function findSessionById(pool: DbPool, id: string): Promise<SessionRecord | null> {
  const [rows] = await pool.execute<SessionRow[]>(
    `SELECT id, user_id, staff_id, surface, auth_method, expires_at, last_seen_at, revoked_at,
            device_id
       FROM sessions
      WHERE id = ?
      LIMIT 1`,
    [id],
  );

  const row = rows[0];
  if (!row) {
    return null;
  }

  return {
    id: row.id,
    userId: row.user_id,
    staffId: row.staff_id,
    surface: row.surface,
    authMethod: row.auth_method,
    expiresAt: row.expires_at,
    lastSeenAt: row.last_seen_at,
    revokedAt: row.revoked_at ?? null,
    deviceId: row.device_id ?? null,
  };
}

export async function touchSession(
  pool: DbPool,
  id: string,
  lastSeenAt: Date,
  expiresAt: Date,
): Promise<void> {
  await pool.execute(
    `UPDATE sessions
        SET last_seen_at = ?, expires_at = ?
      WHERE id = ? AND revoked_at IS NULL`,
    [lastSeenAt, expiresAt, id],
  );
}

export async function revokeSession(pool: DbPool, id: string, at: Date): Promise<boolean> {
  const [result] = await pool.execute<ResultSetHeader>(
    `UPDATE sessions
        SET revoked_at = ?
      WHERE id = ? AND revoked_at IS NULL`,
    [at, id],
  );

  return result.affectedRows === 1;
}

/** Revokes every live refresh token of the sessions opened on the given device. */
export async function revokeRefreshTokensOfDevice(
  db: Db,
  deviceId: string,
  at: Date,
): Promise<void> {
  await db.execute(
    `UPDATE refresh_tokens rt
       JOIN sessions s ON s.id = rt.session_id
        SET rt.revoked_at = ?
      WHERE s.device_id = ? AND rt.revoked_at IS NULL`,
    [at, deviceId],
  );
}

/** Ends every live session that was opened on the given device. Returns how many ended. */
export async function revokeSessionsByDevice(db: Db, deviceId: string, at: Date): Promise<number> {
  const [result] = await db.execute<ResultSetHeader>(
    `UPDATE sessions
        SET revoked_at = ?
      WHERE device_id = ? AND revoked_at IS NULL`,
    [at, deviceId],
  );

  return result.affectedRows;
}

/** Ends every live session of one person, on any device. Returns how many ended. */
export async function revokeSessionsByUser(
  pool: DbPool,
  userId: string,
  at: Date,
): Promise<number> {
  const [result] = await pool.execute<ResultSetHeader>(
    `UPDATE sessions
        SET revoked_at = ?
      WHERE user_id = ? AND revoked_at IS NULL`,
    [at, userId],
  );

  return result.affectedRows;
}

export interface CustomerSessionRecord {
  id: string;
  createdAt: Date;
  lastSeenAt: Date;
}

interface CustomerSessionRow extends RowDataPacket {
  id: string;
  created_at: Date;
  last_seen_at: Date;
}

/** The customer's sessions that are neither revoked nor expired, most recently used first. */
export async function listLiveCustomerSessions(
  pool: DbPool,
  userId: string,
  at: Date,
): Promise<CustomerSessionRecord[]> {
  const [rows] = await pool.execute<CustomerSessionRow[]>(
    `SELECT id, created_at, last_seen_at
       FROM sessions
      WHERE user_id = ? AND surface = 'customer' AND revoked_at IS NULL AND expires_at > ?
      ORDER BY last_seen_at DESC`,
    [userId, at],
  );

  return rows.map((row) => ({
    id: row.id,
    createdAt: row.created_at,
    lastSeenAt: row.last_seen_at,
  }));
}

export interface SessionStaffRecord {
  userId: string;
  staffId: string;
  venueId: string;
  role: string;
  amr: SessionAuthMethod;
}

interface SessionStaffRow extends RowDataPacket {
  user_id: string;
  staff_id: string;
  venue_id: string;
  role_key: string;
  auth_method: SessionAuthMethod;
}

/**
 * Loads a session together with its staff membership and role. Returns null
 * when the session is missing or its staff membership is not active.
 */
export async function findSessionStaffById(
  pool: DbPool,
  sessionId: string,
): Promise<SessionStaffRecord | null> {
  const [rows] = await pool.execute<SessionStaffRow[]>(
    `SELECT s.user_id, s.staff_id, sm.venue_id, r.name AS role_key, s.auth_method
       FROM sessions s
       JOIN staff_members sm ON sm.id = s.staff_id
       JOIN roles r ON r.id = sm.role_id
      WHERE s.id = ? AND sm.is_active = 1
      LIMIT 1`,
    [sessionId],
  );

  const row = rows[0];
  if (!row) {
    return null;
  }

  return {
    userId: row.user_id,
    staffId: row.staff_id,
    venueId: row.venue_id,
    role: row.role_key,
    amr: row.auth_method,
  };
}
