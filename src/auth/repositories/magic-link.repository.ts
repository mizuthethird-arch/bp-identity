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
