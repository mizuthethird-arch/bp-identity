import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import type { DbPool } from '../../db/pool.js';

export interface NewMagicLink {
  id: string;
  userId: string;
  tokenHash: Buffer;
  rememberDevice: boolean;
  expiresAt: Date;
  ipHash: Buffer | null;
  at: Date;
}

export interface MagicLinkRecord {
  id: string;
  userId: string;
  rememberDevice: boolean;
  expiresAt: Date;
  usedAt: Date | null;
}

interface MagicLinkRow extends RowDataPacket {
  id: string;
  user_id: string;
  remember_device: number;
  expires_at: Date;
  used_at: Date | null;
}

export async function insertMagicLink(pool: DbPool, link: NewMagicLink): Promise<void> {
  await pool.execute(
    `INSERT INTO identity_magic_links
       (id, user_id, token_hash, remember_device, expires_at, ip_hash, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [
      link.id,
      link.userId,
      link.tokenHash,
      link.rememberDevice ? 1 : 0,
      link.expiresAt,
      link.ipHash,
      link.at,
    ],
  );
}

/** A new request makes every earlier unused link for the same person unusable. */
export async function invalidateOpenLinks(pool: DbPool, userId: string, at: Date): Promise<void> {
  await pool.execute(
    `UPDATE identity_magic_links SET used_at = ?
      WHERE user_id = ? AND used_at IS NULL`,
    [at, userId],
  );
}

/** Looks a link up by the SHA-256 of the token presented. Only the hash is ever compared. */
export async function findMagicLinkByHash(
  pool: DbPool,
  tokenHash: Buffer,
): Promise<MagicLinkRecord | null> {
  const [rows] = await pool.execute<MagicLinkRow[]>(
    `SELECT id, user_id, remember_device, expires_at, used_at
       FROM identity_magic_links
      WHERE token_hash = ?
      LIMIT 1`,
    [tokenHash],
  );

  const row = rows[0];
  if (!row) {
    return null;
  }
  return {
    id: row.id,
    userId: row.user_id,
    rememberDevice: row.remember_device === 1,
    expiresAt: row.expires_at,
    usedAt: row.used_at ?? null,
  };
}

export interface NewMagicLinkCode {
  magicLinkId: string;
  codeHash: Buffer;
  at: Date;
}

export interface LatestLinkRecord extends MagicLinkRecord {
  codeHash: Buffer;
  codeAttempts: number;
}

interface LatestLinkRow extends MagicLinkRow {
  code_hash: Buffer;
  code_attempts: number;
}

interface CodeHashRow extends RowDataPacket {
  code_hash: Buffer;
}

interface CodeAttemptsRow extends RowDataPacket {
  code_attempts: number;
}

export async function insertMagicLinkCode(pool: DbPool, code: NewMagicLinkCode): Promise<void> {
  await pool.execute(
    `INSERT INTO identity_magic_link_codes (magic_link_id, code_hash, created_at)
     VALUES (?, ?, ?)`,
    [code.magicLinkId, code.codeHash, code.at],
  );
}

/** The newest link for a person, used or not. Its code is what a typed code is checked against. */
export async function findLatestLinkForUser(
  pool: DbPool,
  userId: string,
): Promise<LatestLinkRecord | null> {
  // Every link is created with its code, so the inner join never hides a link.
  const [rows] = await pool.execute<LatestLinkRow[]>(
    `SELECT l.id, l.user_id, l.remember_device, l.expires_at, l.used_at,
            c.code_hash, c.code_attempts
       FROM identity_magic_links l
       JOIN identity_magic_link_codes c ON c.magic_link_id = l.id
      WHERE l.user_id = ?
      ORDER BY l.created_at DESC
      LIMIT 1`,
    [userId],
  );

  const row = rows[0];
  if (!row) {
    return null;
  }
  return {
    id: row.id,
    userId: row.user_id,
    rememberDevice: row.remember_device === 1,
    expiresAt: row.expires_at,
    usedAt: row.used_at ?? null,
    codeHash: row.code_hash,
    codeAttempts: row.code_attempts,
  };
}

/** Hashes of the codes of this person's most recent links, newest first. */
export async function findRecentLinkCodes(pool: DbPool, userId: string): Promise<Buffer[]> {
  const [rows] = await pool.execute<CodeHashRow[]>(
    `SELECT c.code_hash
       FROM identity_magic_links l
       JOIN identity_magic_link_codes c ON c.magic_link_id = l.id
      WHERE l.user_id = ?
      ORDER BY l.created_at DESC
      LIMIT 10`,
    [userId],
  );
  return rows.map((row) => row.code_hash);
}

/** Undoes a spend: used when sign-in fails after the link was marked used. */
export async function releaseMagicLink(pool: DbPool, id: string): Promise<void> {
  await pool.execute('UPDATE identity_magic_links SET used_at = NULL WHERE id = ?', [id]);
}

/** Counts one wrong code on a link and returns the new total. */
export async function incrementCodeAttempts(pool: DbPool, magicLinkId: string): Promise<number> {
  await pool.execute(
    `UPDATE identity_magic_link_codes SET code_attempts = code_attempts + 1
      WHERE magic_link_id = ?`,
    [magicLinkId],
  );
  const [rows] = await pool.execute<CodeAttemptsRow[]>(
    'SELECT code_attempts FROM identity_magic_link_codes WHERE magic_link_id = ?',
    [magicLinkId],
  );
  // The code row was just updated, so it exists.
  const row = rows[0] as CodeAttemptsRow;
  return row.code_attempts;
}

/**
 * Marks a link used only if it is still unused and unexpired. The single UPDATE
 * decides the race between two concurrent verifies: exactly one wins.
 */
export async function consumeMagicLink(pool: DbPool, id: string, at: Date): Promise<boolean> {
  const [result] = await pool.execute<ResultSetHeader>(
    `UPDATE identity_magic_links SET used_at = ?
      WHERE id = ? AND used_at IS NULL AND expires_at > ?`,
    [at, id, at],
  );
  return result.affectedRows === 1;
}
