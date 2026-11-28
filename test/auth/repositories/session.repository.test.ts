import type { ResultSetHeader, RowDataPacket } from 'mysql2';
import { describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../../src/db/pool.js';
import {
  findSessionById,
  findSessionStaffById,
  insertSession,
  revokeSession,
  revokeSessionsByUser,
  touchSession,
  type NewSession,
} from '../../../src/auth/repositories/session.repository.js';

function makeFakePool(execute: ReturnType<typeof vi.fn>): DbPool {
  return { execute } as unknown as DbPool;
}

const baseSession: NewSession = {
  id: '11111111-1111-4111-8111-111111111111',
  userId: '22222222-2222-4222-8222-222222222222',
  staffId: '33333333-3333-4333-8333-333333333333',
  surface: 'panel',
  authMethod: 'password',
  expiresAt: new Date('2026-01-02T00:00:00.000Z'),
  lastSeenAt: new Date('2026-01-01T00:00:00.000Z'),
  ipHash: Buffer.alloc(32, 7),
  userAgent: 'Mozilla/5.0',
};

describe('insertSession', () => {
  it('passes parameters in column order', async () => {
    const execute = vi.fn().mockResolvedValue([{}, []]);
    await insertSession(makeFakePool(execute), baseSession);

    expect(execute).toHaveBeenCalledTimes(1);
    const [sql, params] = execute.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('INSERT INTO sessions');
    expect(params).toEqual([
      baseSession.id,
      baseSession.userId,
      baseSession.staffId,
      'panel',
      'password',
      baseSession.ipHash,
      baseSession.userAgent,
      baseSession.expiresAt,
      baseSession.lastSeenAt,
    ]);
  });

  it('passes null ipHash and userAgent through as null', async () => {
    const execute = vi.fn().mockResolvedValue([{}, []]);
    await insertSession(makeFakePool(execute), {
      ...baseSession,
      ipHash: null,
      userAgent: null,
    });

    const [, params] = execute.mock.calls[0] as [string, unknown[]];
    expect(params[5]).toBeNull();
    expect(params[6]).toBeNull();
  });
});

describe('findSessionById', () => {
  it('queries by id with LIMIT 1 and maps the row to a record', async () => {
    const expiresAt = new Date('2026-01-02T00:00:00.000Z');
    const lastSeenAt = new Date('2026-01-01T12:00:00.000Z');
    const revokedAt = new Date('2026-01-01T13:00:00.000Z');
    const row = {
      id: baseSession.id,
      user_id: baseSession.userId,
      staff_id: baseSession.staffId,
      surface: 'panel',
      auth_method: 'password',
      expires_at: expiresAt,
      last_seen_at: lastSeenAt,
      revoked_at: revokedAt,
      device_id: null,
    } as unknown as RowDataPacket;
    const execute = vi.fn().mockResolvedValue([[row], []]);

    const result = await findSessionById(makeFakePool(execute), baseSession.id);

    const [sql, params] = execute.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('WHERE id = ?');
    expect(sql).toContain('LIMIT 1');
    expect(params).toEqual([baseSession.id]);
    expect(result).toEqual({
      id: baseSession.id,
      userId: baseSession.userId,
      staffId: baseSession.staffId,
      surface: 'panel',
      authMethod: 'password',
      expiresAt,
      lastSeenAt,
      revokedAt,
      deviceId: null,
    });
  });

  it('maps device_id to deviceId for a session opened from a remembered device', async () => {
    const row = {
      id: baseSession.id,
      user_id: baseSession.userId,
      staff_id: baseSession.staffId,
      surface: 'panel',
      auth_method: 'pin',
      expires_at: new Date('2026-01-02T00:00:00.000Z'),
      last_seen_at: new Date('2026-01-01T12:00:00.000Z'),
      revoked_at: null,
      device_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    } as unknown as RowDataPacket;
    const execute = vi.fn().mockResolvedValue([[row], []]);

    const result = await findSessionById(makeFakePool(execute), baseSession.id);

    expect(result?.deviceId).toBe('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa');
  });

  it('maps a missing revoked_at to null', async () => {
    const rowWithNull = {
      id: baseSession.id,
      user_id: baseSession.userId,
      staff_id: baseSession.staffId,
      surface: 'panel',
      auth_method: 'password',
      expires_at: baseSession.expiresAt,
      last_seen_at: baseSession.lastSeenAt,
      revoked_at: null,
    } as unknown as RowDataPacket;
    const execute = vi.fn().mockResolvedValue([[rowWithNull], []]);

    const result = await findSessionById(makeFakePool(execute), baseSession.id);
    expect(result?.revokedAt).toBeNull();

    const rowWithoutColumn = {
      id: baseSession.id,
      user_id: baseSession.userId,
      staff_id: baseSession.staffId,
      surface: 'panel',
      auth_method: 'password',
      expires_at: baseSession.expiresAt,
      last_seen_at: baseSession.lastSeenAt,
    } as unknown as RowDataPacket;
    const executeMissing = vi.fn().mockResolvedValue([[rowWithoutColumn], []]);
    const resultMissing = await findSessionById(makeFakePool(executeMissing), baseSession.id);
    expect(resultMissing?.revokedAt).toBeNull();
  });

  it('returns null when no row matches', async () => {
    const execute = vi.fn().mockResolvedValue([[], []]);
    await expect(findSessionById(makeFakePool(execute), 'missing')).resolves.toBeNull();
  });
});

describe('touchSession', () => {
  it('updates last_seen_at and expires_at only for non-revoked sessions', async () => {
    const execute = vi.fn().mockResolvedValue([{}, []]);
    const lastSeenAt = new Date('2026-01-01T01:00:00.000Z');
    const expiresAt = new Date('2026-01-02T01:00:00.000Z');

    await touchSession(makeFakePool(execute), baseSession.id, lastSeenAt, expiresAt);

    const [sql, params] = execute.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('UPDATE sessions');
    expect(sql).toContain('SET last_seen_at = ?, expires_at = ?');
    expect(sql).toContain('revoked_at IS NULL');
    expect(params).toEqual([lastSeenAt, expiresAt, baseSession.id]);
  });
});

describe('revokeSession', () => {
  it('returns true when exactly one row is affected', async () => {
    const header = { affectedRows: 1 } as unknown as ResultSetHeader;
    const execute = vi.fn().mockResolvedValue([header, []]);
    const at = new Date('2026-01-01T02:00:00.000Z');

    await expect(revokeSession(makeFakePool(execute), baseSession.id, at)).resolves.toBe(true);

    const [sql, params] = execute.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('SET revoked_at = ?');
    expect(sql).toContain('revoked_at IS NULL');
    expect(params).toEqual([at, baseSession.id]);
  });

  it('returns false when no row is affected', async () => {
    const header = { affectedRows: 0 } as unknown as ResultSetHeader;
    const execute = vi.fn().mockResolvedValue([header, []]);

    await expect(revokeSession(makeFakePool(execute), baseSession.id, new Date())).resolves.toBe(
      false,
    );
  });
});

describe('findSessionStaffById', () => {
  const sessionId = '11111111-1111-4111-8111-111111111111';

  it('joins the session to its active staff member, venue and role', async () => {
    const execute = vi.fn().mockResolvedValue([
      [
        {
          user_id: '22222222-2222-4222-8222-222222222222',
          staff_id: '33333333-3333-4333-8333-333333333333',
          venue_id: '44444444-4444-4444-8444-444444444444',
          role_key: 'owner',
          auth_method: 'pin',
        },
      ],
      [],
    ]);

    const found = await findSessionStaffById(makeFakePool(execute), sessionId);

    expect(found).toEqual({
      userId: '22222222-2222-4222-8222-222222222222',
      staffId: '33333333-3333-4333-8333-333333333333',
      venueId: '44444444-4444-4444-8444-444444444444',
      role: 'owner',
      amr: 'pin',
    });
    const [sql, params] = execute.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('sm.is_active = 1');
    expect(params).toEqual([sessionId]);
  });

  it('returns null when the session has no active staff membership', async () => {
    const execute = vi.fn().mockResolvedValue([[], []]);
    expect(await findSessionStaffById(makeFakePool(execute), sessionId)).toBeNull();
  });
});

describe('revokeSessionsByUser', () => {
  const at = new Date('2026-01-01T04:00:00.000Z');

  it('revokes only live sessions of the person and returns how many ended', async () => {
    const execute = vi.fn().mockResolvedValue([{ affectedRows: 3 } as ResultSetHeader, []]);

    await expect(revokeSessionsByUser(makeFakePool(execute), baseSession.userId, at)).resolves.toBe(
      3,
    );

    const [sql, params] = execute.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('WHERE user_id = ? AND revoked_at IS NULL');
    expect(params).toEqual([at, baseSession.userId]);
  });

  it('returns 0 when the person has no live session', async () => {
    const execute = vi.fn().mockResolvedValue([{ affectedRows: 0 } as ResultSetHeader, []]);

    await expect(revokeSessionsByUser(makeFakePool(execute), baseSession.userId, at)).resolves.toBe(
      0,
    );
  });
});
