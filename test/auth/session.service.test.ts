import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../src/db/pool.js';
import {
  findSessionById,
  insertSession,
  revokeSession,
  touchSession,
  type SessionRecord,
} from '../../src/auth/repositories/session.repository.js';
import { createSessionService } from '../../src/auth/session.service.js';
import {
  SESSION_TTL_SECONDS,
  signSessionToken,
  verifySessionToken,
} from '../../src/auth/session-token.js';

vi.mock('../../src/auth/repositories/session.repository.js', () => ({
  insertSession: vi.fn(),
  findSessionById: vi.fn(),
  touchSession: vi.fn(),
  revokeSession: vi.fn(),
}));

const SECRET = 'a'.repeat(48);
const OTHER_SECRET = 'b'.repeat(48);
const TTL_MS = SESSION_TTL_SECONDS * 1000;
const NOW = new Date();
const POOL = {} as DbPool;
const SESSION_ID = '5c1f0a7e-1b2c-4d3e-8f90-123456789abc';
const USER_ID = '29573047-daaf-11f1-a915-f2a356fa560e';
const STAFF_ID = '295b8be9-daaf-11f1-a915-f2a356fa560e';
const VENUE_ID = '11111111-1111-1111-1111-111111111111';

const insertMock = vi.mocked(insertSession);
const findMock = vi.mocked(findSessionById);
const touchMock = vi.mocked(touchSession);
const revokeMock = vi.mocked(revokeSession);

function record(overrides: Partial<SessionRecord> = {}): SessionRecord {
  return {
    id: SESSION_ID,
    userId: USER_ID,
    staffId: STAFF_ID,
    surface: 'panel',
    authMethod: 'password',
    expiresAt: new Date(NOW.getTime() + TTL_MS),
    lastSeenAt: NOW,
    revokedAt: null,
    ...overrides,
  };
}

function makeService(now: () => Date = () => NOW): ReturnType<typeof createSessionService> {
  return createSessionService({
    pool: POOL,
    jwtSecret: SECRET,
    now,
    newId: () => SESSION_ID,
  });
}

const createInput = {
  userId: USER_ID,
  staffId: STAFF_ID,
  venueId: VENUE_ID,
  role: 'encargado',
  ipHash: null,
  userAgent: 'vitest',
};

beforeEach(() => {
  vi.clearAllMocks();
  insertMock.mockResolvedValue(undefined);
  touchMock.mockResolvedValue(undefined);
  revokeMock.mockResolvedValue(true);
  findMock.mockResolvedValue(null);
});

describe('createSessionService.create', () => {
  it('inserts a panel/password session row with sliding expiry from now', async () => {
    const service = makeService();
    await service.create({ ...createInput, ipHash: Buffer.from('abc'), userAgent: 'ua' });

    expect(insertMock).toHaveBeenCalledTimes(1);
    expect(insertMock).toHaveBeenCalledWith(POOL, {
      id: SESSION_ID,
      userId: USER_ID,
      staffId: STAFF_ID,
      surface: 'panel',
      authMethod: 'password',
      expiresAt: new Date(NOW.getTime() + TTL_MS),
      lastSeenAt: NOW,
      ipHash: Buffer.from('abc'),
      userAgent: 'ua',
    });
  });

  it('returns a token whose sid equals the row id and that verifies with the same secret', async () => {
    const service = makeService();
    const created = await service.create(createInput);

    expect(created.sessionId).toBe(SESSION_ID);
    expect(created.expiresAt).toEqual(new Date(NOW.getTime() + TTL_MS));

    const claims = await verifySessionToken(created.token, SECRET);
    expect(claims).toEqual({
      sub: USER_ID,
      sid: SESSION_ID,
      staffId: STAFF_ID,
      venueId: VENUE_ID,
      role: 'encargado',
      surface: 'panel',
    });
  });

  it('uses crypto.randomUUID and the real clock when optional deps are omitted', async () => {
    const before = Date.now();
    const service = createSessionService({ pool: POOL, jwtSecret: SECRET });
    const created = await service.create(createInput);

    expect(created.sessionId).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    const insertedId = insertMock.mock.calls[0]?.[1].id;
    expect(insertedId).toBe(created.sessionId);
    expect(created.expiresAt.getTime()).toBeGreaterThanOrEqual(before + TTL_MS);
    expect(created.expiresAt.getTime()).toBeLessThanOrEqual(Date.now() + TTL_MS);
  });
});

describe('createSessionService.verify', () => {
  it('returns the session and claims for a valid token', async () => {
    const token = await signSessionToken(
      {
        sub: USER_ID,
        sid: SESSION_ID,
        staffId: STAFF_ID,
        venueId: VENUE_ID,
        role: 'encargado',
        surface: 'panel',
      },
      SECRET,
    );
    const session = record();
    findMock.mockResolvedValue(session);

    const result = await makeService().verify(token);

    expect(findMock).toHaveBeenCalledWith(POOL, SESSION_ID);
    expect(result?.session).toEqual(session);
    expect(result?.claims.sid).toBe(SESSION_ID);
    expect(result?.claims.role).toBe('encargado');
  });

  it('returns null for a token signed with another secret without touching the DB', async () => {
    const token = await signSessionToken(
      {
        sub: USER_ID,
        sid: SESSION_ID,
        staffId: STAFF_ID,
        venueId: VENUE_ID,
        role: 'x',
        surface: 'panel',
      },
      OTHER_SECRET,
    );
    findMock.mockResolvedValue(record());

    await expect(makeService().verify(token)).resolves.toBeNull();
    expect(findMock).not.toHaveBeenCalled();
  });

  it('returns null for a revoked session', async () => {
    const token = await signSessionToken(
      {
        sub: USER_ID,
        sid: SESSION_ID,
        staffId: STAFF_ID,
        venueId: VENUE_ID,
        role: 'x',
        surface: 'panel',
      },
      SECRET,
    );
    findMock.mockResolvedValue(record({ revokedAt: NOW }));

    await expect(makeService().verify(token)).resolves.toBeNull();
  });

  it('returns null when expiresAt is in the past', async () => {
    const token = await signSessionToken(
      {
        sub: USER_ID,
        sid: SESSION_ID,
        staffId: STAFF_ID,
        venueId: VENUE_ID,
        role: 'x',
        surface: 'panel',
      },
      SECRET,
    );
    findMock.mockResolvedValue(record({ expiresAt: new Date(NOW.getTime() - 1) }));

    await expect(makeService().verify(token)).resolves.toBeNull();
  });

  it('returns null when expiresAt equals now', async () => {
    const token = await signSessionToken(
      {
        sub: USER_ID,
        sid: SESSION_ID,
        staffId: STAFF_ID,
        venueId: VENUE_ID,
        role: 'x',
        surface: 'panel',
      },
      SECRET,
    );
    findMock.mockResolvedValue(record({ expiresAt: new Date(NOW.getTime()) }));

    await expect(makeService().verify(token)).resolves.toBeNull();
  });

  it('returns null when the session id is unknown', async () => {
    const token = await signSessionToken(
      {
        sub: USER_ID,
        sid: SESSION_ID,
        staffId: STAFF_ID,
        venueId: VENUE_ID,
        role: 'x',
        surface: 'panel',
      },
      SECRET,
    );
    findMock.mockResolvedValue(null);

    await expect(makeService().verify(token)).resolves.toBeNull();
  });

  it('returns null for garbage input', async () => {
    await expect(makeService().verify('not-a-jwt')).resolves.toBeNull();
    expect(findMock).not.toHaveBeenCalled();
  });
});

describe('createSessionService.refresh', () => {
  it('slides expiry to now + TTL and returns the new expiry', async () => {
    findMock.mockResolvedValue(record());

    const expiresAt = await makeService().refresh(SESSION_ID);

    expect(expiresAt).toEqual(new Date(NOW.getTime() + TTL_MS));
    expect(touchMock).toHaveBeenCalledWith(POOL, SESSION_ID, NOW, new Date(NOW.getTime() + TTL_MS));
  });

  it('returns null and does not touch when the session is missing', async () => {
    findMock.mockResolvedValue(null);

    await expect(makeService().refresh(SESSION_ID)).resolves.toBeNull();
    expect(touchMock).not.toHaveBeenCalled();
  });

  it('returns null and does not touch when the session is revoked', async () => {
    findMock.mockResolvedValue(record({ revokedAt: NOW }));

    await expect(makeService().refresh(SESSION_ID)).resolves.toBeNull();
    expect(touchMock).not.toHaveBeenCalled();
  });
});

describe('createSessionService.revoke', () => {
  it('delegates to revokeSession with the current time', async () => {
    const service = makeService();

    await expect(service.revoke(SESSION_ID)).resolves.toBe(true);
    expect(revokeMock).toHaveBeenCalledWith(POOL, SESSION_ID, NOW);
  });

  it('returns false when no row was revoked', async () => {
    revokeMock.mockResolvedValue(false);

    await expect(makeService().revoke(SESSION_ID)).resolves.toBe(false);
  });
});
