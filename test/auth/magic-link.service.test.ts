import { createHmac, randomBytes } from 'node:crypto';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../src/db/pool.js';
import {
  consumeMagicLink,
  findLatestLinkForUser,
  findMagicLinkByHash,
  releaseMagicLink,
  type LatestLinkRecord,
} from '../../src/auth/repositories/magic-link.repository.js';
import {
  findActiveUserByEmail,
  findUserById,
  markLastLogin,
} from '../../src/auth/repositories/user.repository.js';
import {
  findActiveStaffByUserId,
  markStaffAccess,
} from '../../src/auth/repositories/staff.repository.js';
import { createMagicLinkService } from '../../src/auth/magic-link.service.js';

vi.mock('../../src/auth/repositories/magic-link.repository.js', () => ({
  consumeMagicLink: vi.fn(),
  findLatestLinkForUser: vi.fn(),
  findMagicLinkByHash: vi.fn(),
  incrementCodeAttempts: vi.fn(),
  findRecentLinkCodes: vi.fn().mockResolvedValue([]),
  releaseMagicLink: vi.fn(),

  insertMagicLink: vi.fn(),
  insertMagicLinkCode: vi.fn(),
  invalidateOpenLinks: vi.fn(),
}));
vi.mock('../../src/auth/repositories/user.repository.js', () => ({
  findActiveUserByEmail: vi.fn(),
  findUserById: vi.fn(),
  markLastLogin: vi.fn(),
}));
vi.mock('../../src/auth/repositories/staff.repository.js', () => ({
  findActiveStaffByUserId: vi.fn(),
  markStaffAccess: vi.fn(),
}));
vi.mock('../../src/auth/repositories/auth-attempt.repository.js', () => ({
  recordAuthAttempt: vi.fn(),
  lastAttemptAt: vi.fn().mockResolvedValue(null),
  countRequestsFromIp: vi.fn().mockResolvedValue(0),
}));

const NOW = new Date('2026-11-08T12:00:00.000Z');
const PEPPER = 'unit-test-pepper-with-at-least-32-characters';
const USER_ID = '29573047-daaf-11f1-a915-f2a356fa560e';
const STAFF_ID = '295b8be9-daaf-11f1-a915-f2a356fa560e';
const LINK_ID = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const CODE = '123456';
const POOL = {} as DbPool;

const user = {
  id: USER_ID,
  email: 'encargado@example.com',
  displayName: 'Encargado Test',
  isLocked: false,
};
const staff = { id: STAFF_ID, venueId: 'venue-1', roleKey: 'owner' };

function link(overrides: Partial<LatestLinkRecord> = {}): LatestLinkRecord {
  return {
    id: LINK_ID,
    userId: USER_ID,
    rememberDevice: false,
    expiresAt: new Date(NOW.getTime() + 60_000),
    usedAt: null,
    codeHash: createHmac('sha256', PEPPER).update(CODE).digest(),
    codeAttempts: 0,
    ...overrides,
  };
}

function makeService(): ReturnType<typeof createMagicLinkService> {
  return createMagicLinkService({
    ownerFactor: { owed: () => Promise.resolve(null) },
    pool: POOL,
    mailer: { send: vi.fn().mockResolvedValue(undefined) },
    codePepper: PEPPER,
    sessions: { create: vi.fn() } as never,
    devices: { clearPinLock: vi.fn(), remember: vi.fn() } as never,
    now: () => NOW,
  });
}

const SIGN_IN_INPUT = { ipHash: null, userAgent: null, existingDeviceToken: null };

beforeEach(() => {
  vi.clearAllMocks();
});

describe('verify (link) when the person cannot be loaded', () => {
  it('refuses with no_panel_access and does not spend the link', async () => {
    vi.mocked(findMagicLinkByHash).mockResolvedValue({
      id: LINK_ID,
      userId: USER_ID,
      rememberDevice: false,
      expiresAt: new Date(NOW.getTime() + 60_000),
      usedAt: null,
    });
    vi.mocked(findUserById).mockResolvedValue(null);

    const result = await makeService().verify(randomBytes(32).toString('base64url'), SIGN_IN_INPUT);

    expect(result).toEqual({ ok: false, reason: 'no_panel_access' });
    expect(consumeMagicLink).not.toHaveBeenCalled();
  });
});

describe('verifyCode when sign-in fails after the link was spent', () => {
  function signInReady(): void {
    vi.mocked(findActiveUserByEmail).mockResolvedValue(user as never);
    vi.mocked(findLatestLinkForUser).mockResolvedValue(link());
    vi.mocked(findActiveStaffByUserId).mockResolvedValue(staff as never);
    vi.mocked(consumeMagicLink).mockResolvedValue(true);
  }

  it('releases the link again when the session cannot be created, so the code still works', async () => {
    signInReady();
    const sessions = { create: vi.fn().mockRejectedValue(new Error('db down')), revoke: vi.fn() };
    const service = createMagicLinkService({
      ownerFactor: { owed: () => Promise.resolve(null) },
      pool: POOL,
      mailer: { send: vi.fn().mockResolvedValue(undefined) },
      codePepper: PEPPER,
      sessions: sessions as never,
      devices: { clearPinLock: vi.fn(), remember: vi.fn() } as never,
      now: () => NOW,
    });

    await expect(
      service.verifyCode({ ...SIGN_IN_INPUT, email: user.email, code: CODE }),
    ).rejects.toThrow('db down');
    expect(releaseMagicLink).toHaveBeenCalledWith(POOL, LINK_ID);
    expect(sessions.revoke).not.toHaveBeenCalled();
  });

  it('revokes the new session and releases the link when linking the device fails', async () => {
    signInReady();
    const sessions = {
      create: vi.fn().mockResolvedValue({ sessionId: 'session-1', expiresAt: NOW }),
      revoke: vi.fn().mockResolvedValue(true),
    };
    const devices = {
      clearPinLock: vi.fn(),
      remember: vi.fn().mockRejectedValue(new Error('device store down')),
    };
    const service = createMagicLinkService({
      ownerFactor: { owed: () => Promise.resolve(null) },
      pool: POOL,
      mailer: { send: vi.fn().mockResolvedValue(undefined) },
      codePepper: PEPPER,
      sessions: sessions as never,
      devices: devices as never,
      now: () => NOW,
    });

    vi.mocked(findLatestLinkForUser).mockResolvedValue(link({ rememberDevice: true }));

    await expect(
      service.verifyCode({ ...SIGN_IN_INPUT, email: user.email, code: CODE }),
    ).rejects.toThrow('device store down');
    expect(sessions.revoke).toHaveBeenCalledWith('session-1');
    expect(releaseMagicLink).toHaveBeenCalledWith(POOL, LINK_ID);
  });
});

describe('verifyCode when another request spends the link first', () => {
  it('answers link_expired when the link is consumed between lookup and sign-in', async () => {
    vi.mocked(findActiveUserByEmail).mockResolvedValue(user as never);
    vi.mocked(findLatestLinkForUser).mockResolvedValue(link());
    vi.mocked(findActiveStaffByUserId).mockResolvedValue(staff as never);
    vi.mocked(consumeMagicLink).mockResolvedValue(false);

    const result = await makeService().verifyCode({
      ...SIGN_IN_INPUT,
      email: user.email,
      code: CODE,
    });

    expect(result).toEqual({ ok: false, reason: 'link_expired' });
    expect(markLastLogin).not.toHaveBeenCalled();
    expect(markStaffAccess).not.toHaveBeenCalled();
  });
});
