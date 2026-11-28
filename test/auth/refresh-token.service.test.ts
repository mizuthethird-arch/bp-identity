import { createHash } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../src/db/pool.js';
import {
  findRefreshTokenByHash,
  insertRefreshToken,
  markRefreshTokenUsed,
  revokeRefreshFamily,
  revokeRefreshTokensByUser,
  type RefreshTokenRecord,
} from '../../src/auth/repositories/refresh-token.repository.js';
import { createRefreshTokenService } from '../../src/auth/refresh-token.service.js';

vi.mock('../../src/auth/repositories/refresh-token.repository.js', () => ({
  insertRefreshToken: vi.fn(),
  findRefreshTokenByHash: vi.fn(),
  markRefreshTokenUsed: vi.fn(),
  revokeRefreshFamily: vi.fn(),
  revokeRefreshTokensByUser: vi.fn(),
}));

const POOL = {} as DbPool;
const NOW = new Date('2026-01-01T00:00:00.000Z');
const TTL_SECONDS = 3600;
const TTL_MS = TTL_SECONDS * 1000;
const SESSION_ID = '22222222-2222-4222-8222-222222222222';
const FAMILY_ID = '33333333-3333-4333-8333-333333333333';
const OLD_ROW_ID = '44444444-4444-4444-8444-444444444444';
const NEW_ID = '55555555-5555-4555-8555-555555555555';
const RAW_TOKEN = 'raw-token-presented';
const NEW_TOKEN = 'raw-token-issued';

const insertMock = vi.mocked(insertRefreshToken);
const findMock = vi.mocked(findRefreshTokenByHash);
const markMock = vi.mocked(markRefreshTokenUsed);
const revokeMock = vi.mocked(revokeRefreshFamily);

function sha256(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

function record(overrides: Partial<RefreshTokenRecord> = {}): RefreshTokenRecord {
  return {
    id: OLD_ROW_ID,
    sessionId: SESSION_ID,
    familyId: FAMILY_ID,
    tokenHash: sha256(RAW_TOKEN),
    issuedAt: NOW,
    expiresAt: new Date(NOW.getTime() + TTL_MS),
    usedAt: null,
    revokedAt: null,
    replacedBy: null,
    ...overrides,
  };
}

function makeService(
  overrides: { randomToken?: () => string; newId?: () => string } = {},
): ReturnType<typeof createRefreshTokenService> {
  return createRefreshTokenService({
    pool: POOL,
    now: () => NOW,
    newId: overrides.newId ?? (() => NEW_ID),
    randomToken: overrides.randomToken ?? (() => NEW_TOKEN),
  });
}

beforeEach(() => {
  vi.clearAllMocks();
  insertMock.mockResolvedValue(undefined);
  findMock.mockResolvedValue(null);
  markMock.mockResolvedValue(true);
  revokeMock.mockResolvedValue(2);
});

describe('refresh-token service: issue', () => {
  it('stores only the SHA-256 hash of the token, never the raw token', async () => {
    const service = makeService();
    const issued = await service.issue({ sessionId: SESSION_ID, ttlSeconds: TTL_SECONDS });

    expect(insertMock).toHaveBeenCalledTimes(1);
    const [pool, row] = insertMock.mock.calls[0] ?? [];
    expect(pool).toBe(POOL);
    expect(row?.tokenHash).toEqual(sha256(NEW_TOKEN));
    expect(row?.tokenHash).toHaveLength(32);
    expect(JSON.stringify(row)).not.toContain(NEW_TOKEN);
    expect(issued.token).toBe(NEW_TOKEN);
  });

  it('uses newId for both the row id and a fresh family id when no familyId is given', async () => {
    const ids = ['family-generated', 'row-generated'];
    const service = makeService({ newId: () => ids.shift() ?? 'exhausted' });

    const issued = await service.issue({ sessionId: SESSION_ID, ttlSeconds: TTL_SECONDS });

    expect(insertMock.mock.calls[0]?.[1]).toMatchObject({
      id: 'row-generated',
      sessionId: SESSION_ID,
      familyId: 'family-generated',
      issuedAt: NOW,
      expiresAt: new Date(NOW.getTime() + TTL_MS),
    });
    expect(issued).toEqual({
      token: NEW_TOKEN,
      refreshTokenId: 'row-generated',
      familyId: 'family-generated',
      expiresAt: new Date(NOW.getTime() + TTL_MS),
    });
  });

  it('reuses the provided familyId and only calls newId for the row id', async () => {
    const newId = vi.fn(() => NEW_ID);
    const service = makeService({ newId });

    const issued = await service.issue({
      sessionId: SESSION_ID,
      ttlSeconds: TTL_SECONDS,
      familyId: FAMILY_ID,
    });

    expect(newId).toHaveBeenCalledTimes(1);
    expect(insertMock.mock.calls[0]?.[1].familyId).toBe(FAMILY_ID);
    expect(issued.familyId).toBe(FAMILY_ID);
    expect(issued.refreshTokenId).toBe(NEW_ID);
  });

  it('uses default crypto-backed token, id, and clock when deps are omitted', async () => {
    const before = Date.now();
    const service = createRefreshTokenService({ pool: POOL });

    const issued = await service.issue({ sessionId: SESSION_ID, ttlSeconds: TTL_SECONDS });

    expect(issued.token).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(issued.refreshTokenId).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(issued.familyId).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(issued.expiresAt.getTime()).toBeGreaterThanOrEqual(before + TTL_MS);
    expect(issued.expiresAt.getTime()).toBeLessThanOrEqual(Date.now() + TTL_MS);
    expect(insertMock.mock.calls[0]?.[1].tokenHash).toEqual(sha256(issued.token));
  });
});

describe('refresh-token service: rotate', () => {
  it('happy path: marks the old row used with replacedBy and issues a new token in the same family', async () => {
    findMock.mockResolvedValue(record());
    const service = makeService();

    const result = await service.rotate(RAW_TOKEN, TTL_SECONDS);

    expect(findMock).toHaveBeenCalledWith(POOL, sha256(RAW_TOKEN));
    expect(markMock).toHaveBeenCalledWith(POOL, OLD_ROW_ID, NOW, NEW_ID);
    expect(insertMock).toHaveBeenCalledWith(POOL, {
      id: NEW_ID,
      sessionId: SESSION_ID,
      familyId: FAMILY_ID,
      tokenHash: sha256(NEW_TOKEN),
      issuedAt: NOW,
      expiresAt: new Date(NOW.getTime() + TTL_MS),
    });
    expect(result).toEqual({
      ok: true,
      sessionId: SESSION_ID,
      issued: {
        token: NEW_TOKEN,
        refreshTokenId: NEW_ID,
        familyId: FAMILY_ID,
        expiresAt: new Date(NOW.getTime() + TTL_MS),
      },
    });
  });

  it('marks the old token used before issuing the new one', async () => {
    findMock.mockResolvedValue(record());

    await makeService().rotate(RAW_TOKEN, TTL_SECONDS);

    const markOrder = markMock.mock.invocationCallOrder[0] ?? Number.NaN;
    const insertOrder = insertMock.mock.invocationCallOrder[0] ?? Number.NaN;
    expect(markOrder).toBeLessThan(insertOrder);
  });

  it('reuse of an already-used token revokes the family and returns reuse_detected', async () => {
    findMock.mockResolvedValue(record({ usedAt: NOW, replacedBy: NEW_ID }));
    const service = makeService();

    const result = await service.rotate(RAW_TOKEN, TTL_SECONDS);

    expect(revokeMock).toHaveBeenCalledWith(POOL, FAMILY_ID, NOW);
    expect(markMock).not.toHaveBeenCalled();
    expect(insertMock).not.toHaveBeenCalled();
    expect(result).toEqual({ ok: false, reason: 'reuse_detected', sessionId: SESSION_ID });
  });

  it('revoked token returns invalid without revoking anything', async () => {
    findMock.mockResolvedValue(record({ revokedAt: NOW }));

    const result = await makeService().rotate(RAW_TOKEN, TTL_SECONDS);

    expect(result).toEqual({ ok: false, reason: 'invalid' });
    expect(revokeMock).not.toHaveBeenCalled();
    expect(markMock).not.toHaveBeenCalled();
    expect(insertMock).not.toHaveBeenCalled();
  });

  it('expired token returns expired with the session id', async () => {
    findMock.mockResolvedValue(record({ expiresAt: new Date(NOW.getTime() - 1) }));

    const result = await makeService().rotate(RAW_TOKEN, TTL_SECONDS);

    expect(result).toEqual({ ok: false, reason: 'expired', sessionId: SESSION_ID });
    expect(markMock).not.toHaveBeenCalled();
    expect(insertMock).not.toHaveBeenCalled();
  });

  it('token expiring exactly now is expired', async () => {
    findMock.mockResolvedValue(record({ expiresAt: new Date(NOW.getTime()) }));

    const result = await makeService().rotate(RAW_TOKEN, TTL_SECONDS);

    expect(result).toEqual({ ok: false, reason: 'expired', sessionId: SESSION_ID });
  });

  it('unknown token returns invalid', async () => {
    findMock.mockResolvedValue(null);

    const result = await makeService().rotate('unknown-token', TTL_SECONDS);

    expect(findMock).toHaveBeenCalledWith(POOL, sha256('unknown-token'));
    expect(result).toEqual({ ok: false, reason: 'invalid' });
    expect(revokeMock).not.toHaveBeenCalled();
  });

  it('concurrent rotation that loses the mark-used race revokes the family and returns reuse_detected', async () => {
    findMock.mockResolvedValue(record());
    markMock.mockResolvedValue(false);

    const result = await makeService().rotate(RAW_TOKEN, TTL_SECONDS);

    expect(markMock).toHaveBeenCalledWith(POOL, OLD_ROW_ID, NOW, NEW_ID);
    expect(revokeMock).toHaveBeenCalledWith(POOL, FAMILY_ID, NOW);
    expect(insertMock).not.toHaveBeenCalled();
    expect(result).toEqual({ ok: false, reason: 'reuse_detected', sessionId: SESSION_ID });
  });
});

describe('refresh-token service: revokeFamily', () => {
  it('returns the affected row count from the repository', async () => {
    revokeMock.mockResolvedValue(4);

    await expect(makeService().revokeFamily(FAMILY_ID)).resolves.toBe(4);
    expect(revokeMock).toHaveBeenCalledWith(POOL, FAMILY_ID, NOW);
  });

  it('uses the real clock by default', async () => {
    const before = Date.now();
    const service = createRefreshTokenService({ pool: POOL });

    await service.revokeFamily(FAMILY_ID);

    const at = revokeMock.mock.calls[0]?.[2];
    expect(at).toBeInstanceOf(Date);
    expect(at?.getTime()).toBeGreaterThanOrEqual(before);
    expect(at?.getTime()).toBeLessThanOrEqual(Date.now());
  });
});

describe('refresh-token service: revokeAllForUser', () => {
  it('revokes every token of the person at the current time and returns the count', async () => {
    vi.mocked(revokeRefreshTokensByUser).mockResolvedValue(6);

    await expect(makeService().revokeAllForUser('user-1')).resolves.toBe(6);
    expect(revokeRefreshTokensByUser).toHaveBeenCalledWith(POOL, 'user-1', NOW);
  });
});
