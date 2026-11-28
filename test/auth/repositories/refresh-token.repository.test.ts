import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import { describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../../src/db/pool.js';
import {
  findRefreshTokenByHash,
  insertRefreshToken,
  markRefreshTokenUsed,
  revokeRefreshFamily,
  revokeRefreshTokensByUser,
  type NewRefreshToken,
} from '../../../src/auth/repositories/refresh-token.repository.js';

function makeFakePool(execute: ReturnType<typeof vi.fn>, query: ReturnType<typeof vi.fn>): DbPool {
  return { execute, query } as unknown as DbPool;
}

const baseToken: NewRefreshToken = {
  id: '11111111-1111-4111-8111-111111111111',
  sessionId: '22222222-2222-4222-8222-222222222222',
  familyId: '33333333-3333-4333-8333-333333333333',
  tokenHash: Buffer.alloc(32, 7),
  issuedAt: new Date('2026-01-01T00:00:00.000Z'),
  expiresAt: new Date('2026-01-02T00:00:00.000Z'),
};

describe('insertRefreshToken', () => {
  it('inserts with placeholders and parameters in column order', async () => {
    const execute = vi.fn().mockResolvedValue([{}, []]);
    const query = vi.fn();

    await insertRefreshToken(makeFakePool(execute, query), baseToken);

    expect(execute).toHaveBeenCalledTimes(1);
    expect(query).not.toHaveBeenCalled();
    const [sql, params] = execute.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('INSERT INTO refresh_tokens');
    expect(sql).toContain(
      'VALUES (?, ?, ?, ?, ?, ?, (SELECT device_id FROM sessions WHERE id = ?), ?)',
    );
    expect(sql).not.toContain(baseToken.tokenHash.toString('hex'));
    expect(params).toEqual([
      baseToken.id,
      baseToken.sessionId,
      baseToken.familyId,
      baseToken.tokenHash,
      baseToken.issuedAt,
      baseToken.expiresAt,
      baseToken.sessionId,
      baseToken.issuedAt,
    ]);
  });

  it('copies the device of the session and sets created_at to issued_at', async () => {
    const execute = vi.fn().mockResolvedValue([{}, []]);

    await insertRefreshToken(makeFakePool(execute, vi.fn()), baseToken);

    const [sql, params] = execute.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('device_id');
    expect(sql).toContain('created_at');
    expect(sql).toContain('sessions');
    expect(params).toContain(baseToken.issuedAt);
  });
});

describe('findRefreshTokenByHash', () => {
  it('reads with pool.query by hash and maps snake_case to camelCase', async () => {
    const issuedAt = new Date('2026-01-01T00:00:00.000Z');
    const expiresAt = new Date('2026-01-02T00:00:00.000Z');
    const usedAt = new Date('2026-01-01T06:00:00.000Z');
    const revokedAt = new Date('2026-01-01T07:00:00.000Z');
    const row = {
      id: baseToken.id,
      session_id: baseToken.sessionId,
      family_id: baseToken.familyId,
      token_hash: baseToken.tokenHash,
      issued_at: issuedAt,
      expires_at: expiresAt,
      used_at: usedAt,
      revoked_at: revokedAt,
      replaced_by: '44444444-4444-4444-8444-444444444444',
    } as unknown as RowDataPacket;
    const execute = vi.fn();
    const query = vi.fn().mockResolvedValue([[row], []]);

    const result = await findRefreshTokenByHash(makeFakePool(execute, query), baseToken.tokenHash);

    expect(execute).not.toHaveBeenCalled();
    const [sql, params] = query.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('FROM refresh_tokens');
    expect(sql).toContain('WHERE token_hash = ?');
    expect(sql).toContain('LIMIT 1');
    expect(params).toEqual([baseToken.tokenHash]);
    expect(result).toEqual({
      id: baseToken.id,
      sessionId: baseToken.sessionId,
      familyId: baseToken.familyId,
      tokenHash: baseToken.tokenHash,
      issuedAt,
      expiresAt,
      usedAt,
      revokedAt,
      replacedBy: '44444444-4444-4444-8444-444444444444',
    });
  });

  it('maps NULL columns to null', async () => {
    const row = {
      id: baseToken.id,
      session_id: baseToken.sessionId,
      family_id: baseToken.familyId,
      token_hash: baseToken.tokenHash,
      issued_at: baseToken.issuedAt,
      expires_at: baseToken.expiresAt,
      used_at: null,
      revoked_at: null,
      replaced_by: null,
    } as unknown as RowDataPacket;
    const query = vi.fn().mockResolvedValue([[row], []]);

    const result = await findRefreshTokenByHash(makeFakePool(vi.fn(), query), baseToken.tokenHash);

    expect(result?.usedAt).toBeNull();
    expect(result?.revokedAt).toBeNull();
    expect(result?.replacedBy).toBeNull();
  });

  it('maps missing nullable columns to null', async () => {
    const row = {
      id: baseToken.id,
      session_id: baseToken.sessionId,
      family_id: baseToken.familyId,
      token_hash: baseToken.tokenHash,
      issued_at: baseToken.issuedAt,
      expires_at: baseToken.expiresAt,
    } as unknown as RowDataPacket;
    const query = vi.fn().mockResolvedValue([[row], []]);

    const result = await findRefreshTokenByHash(makeFakePool(vi.fn(), query), baseToken.tokenHash);

    expect(result?.usedAt).toBeNull();
    expect(result?.revokedAt).toBeNull();
    expect(result?.replacedBy).toBeNull();
  });

  it('returns null when no row matches', async () => {
    const query = vi.fn().mockResolvedValue([[], []]);

    await expect(
      findRefreshTokenByHash(makeFakePool(vi.fn(), query), baseToken.tokenHash),
    ).resolves.toBeNull();
  });
});

describe('markRefreshTokenUsed', () => {
  const at = new Date('2026-01-01T03:00:00.000Z');
  const replacedBy = '55555555-5555-4555-8555-555555555555';

  it('guards on used_at and revoked_at and returns true for one affected row', async () => {
    const header = { affectedRows: 1 } as unknown as ResultSetHeader;
    const execute = vi.fn().mockResolvedValue([header, []]);

    await expect(
      markRefreshTokenUsed(makeFakePool(execute, vi.fn()), baseToken.id, at, replacedBy),
    ).resolves.toBe(true);

    const [sql, params] = execute.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('UPDATE refresh_tokens');
    expect(sql).toContain('SET used_at = ?, replaced_by = ?');
    expect(sql).toContain('WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL');
    expect(params).toEqual([at, replacedBy, baseToken.id]);
  });

  it('returns false when no row is affected', async () => {
    const header = { affectedRows: 0 } as unknown as ResultSetHeader;
    const execute = vi.fn().mockResolvedValue([header, []]);

    await expect(
      markRefreshTokenUsed(makeFakePool(execute, vi.fn()), baseToken.id, at, replacedBy),
    ).resolves.toBe(false);
  });

  it('returns false when more than one row is affected', async () => {
    const header = { affectedRows: 2 } as unknown as ResultSetHeader;
    const execute = vi.fn().mockResolvedValue([header, []]);

    await expect(
      markRefreshTokenUsed(makeFakePool(execute, vi.fn()), baseToken.id, at, replacedBy),
    ).resolves.toBe(false);
  });
});

describe('revokeRefreshFamily', () => {
  const at = new Date('2026-01-01T04:00:00.000Z');

  it('revokes only non-revoked rows in the family and returns the count', async () => {
    const header = { affectedRows: 3 } as unknown as ResultSetHeader;
    const execute = vi.fn().mockResolvedValue([header, []]);

    await expect(
      revokeRefreshFamily(makeFakePool(execute, vi.fn()), baseToken.familyId, at),
    ).resolves.toBe(3);

    const [sql, params] = execute.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('SET revoked_at = ?');
    expect(sql).toContain('WHERE family_id = ? AND revoked_at IS NULL');
    expect(params).toEqual([at, baseToken.familyId]);
  });

  it('returns 0 when nothing matched', async () => {
    const header = { affectedRows: 0 } as unknown as ResultSetHeader;
    const execute = vi.fn().mockResolvedValue([header, []]);

    await expect(
      revokeRefreshFamily(makeFakePool(execute, vi.fn()), baseToken.familyId, at),
    ).resolves.toBe(0);
  });
});

describe('revokeRefreshTokensByUser', () => {
  const at = new Date('2026-01-01T04:00:00.000Z');
  const userId = '66666666-6666-4666-8666-666666666666';

  it('revokes the live tokens of every session of the person and returns the count', async () => {
    const execute = vi.fn().mockResolvedValue([{ affectedRows: 5 } as ResultSetHeader, []]);

    await expect(
      revokeRefreshTokensByUser(makeFakePool(execute, vi.fn()), userId, at),
    ).resolves.toBe(5);

    const [sql, params] = execute.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('JOIN sessions s ON s.id = rt.session_id');
    expect(sql).toContain('s.user_id = ? AND rt.revoked_at IS NULL');
    expect(params).toEqual([at, userId]);
  });
});
