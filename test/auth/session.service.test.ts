import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../src/db/pool.js';
import {
  findSessionById,
  insertSession,
  revokeSession,
  revokeSessionsByUser,
  touchSession,
  type SessionRecord,
} from '../../src/auth/repositories/session.repository.js';
import { findStaffById } from '../../src/auth/repositories/staff.repository.js';
import { createSessionService, type SessionService } from '../../src/auth/session.service.js';

vi.mock('../../src/auth/repositories/session.repository.js', () => ({
  insertSession: vi.fn(),
  findSessionById: vi.fn(),
  touchSession: vi.fn(),
  revokeSession: vi.fn(),
  revokeSessionsByUser: vi.fn(),
}));
vi.mock('../../src/auth/repositories/staff.repository.js', () => ({
  findStaffById: vi.fn(),
}));

const TTL = 43200;
const NOW = new Date('2026-11-07T12:00:00.000Z');
const POOL = {} as DbPool;
const SESSION_ID = '5c1f0a7e-1b2c-4d3e-8f90-123456789abc';
const USER_ID = '29573047-daaf-11f1-a915-f2a356fa560e';
const STAFF_ID = '295b8be9-daaf-11f1-a915-f2a356fa560e';

function makeService(): SessionService {
  return createSessionService({
    pool: POOL,
    sessionTtlSeconds: TTL,
    now: () => NOW,
    newId: () => SESSION_ID,
  });
}

const liveRow: SessionRecord = {
  id: SESSION_ID,
  userId: USER_ID,
  staffId: STAFF_ID,
  surface: 'panel',
  authMethod: 'password',
  expiresAt: new Date(NOW.getTime() + 60_000),
  lastSeenAt: NOW,
  revokedAt: null,
  deviceId: null,
};

describe('session.service', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe('create', () => {
    it('inserts a panel/password session with a TTL from now and returns its id', async () => {
      const created = await makeService().create({
        userId: USER_ID,
        staffId: STAFF_ID,
        ipHash: null,
        userAgent: 'ua',
      });

      expect(created.sessionId).toBe(SESSION_ID);
      expect(created.expiresAt.getTime()).toBe(NOW.getTime() + TTL * 1000);
      expect(insertSession).toHaveBeenCalledWith(
        POOL,
        expect.objectContaining({
          id: SESSION_ID,
          surface: 'panel',
          authMethod: 'password',
          userAgent: 'ua',
        }),
      );
    });

    it('honours an explicit authMethod such as pin', async () => {
      await makeService().create({
        userId: USER_ID,
        staffId: STAFF_ID,
        ipHash: null,
        userAgent: null,
        authMethod: 'pin',
      });
      expect(insertSession).toHaveBeenCalledWith(
        POOL,
        expect.objectContaining({ authMethod: 'pin' }),
      );
    });
  });

  describe('findActive', () => {
    it('returns the session when it is unrevoked and unexpired', async () => {
      vi.mocked(findSessionById).mockResolvedValue(liveRow);
      await expect(makeService().findActive(SESSION_ID)).resolves.toEqual(liveRow);
    });

    it('returns null for a revoked session', async () => {
      vi.mocked(findSessionById).mockResolvedValue({ ...liveRow, revokedAt: NOW });
      await expect(makeService().findActive(SESSION_ID)).resolves.toBeNull();
    });

    it('returns null when expiresAt is in the past', async () => {
      vi.mocked(findSessionById).mockResolvedValue({
        ...liveRow,
        expiresAt: new Date(NOW.getTime() - 1),
      });
      await expect(makeService().findActive(SESSION_ID)).resolves.toBeNull();
    });

    it('returns null when expiresAt equals now', async () => {
      vi.mocked(findSessionById).mockResolvedValue({ ...liveRow, expiresAt: NOW });
      await expect(makeService().findActive(SESSION_ID)).resolves.toBeNull();
    });

    it('returns null when the session id is unknown', async () => {
      vi.mocked(findSessionById).mockResolvedValue(null);
      await expect(makeService().findActive('missing')).resolves.toBeNull();
    });
  });

  describe('refresh', () => {
    it('slides expiry to now + TTL and returns the new expiry', async () => {
      vi.mocked(findSessionById).mockResolvedValue(liveRow);
      const expiresAt = await makeService().refresh(SESSION_ID);

      expect(expiresAt?.getTime()).toBe(NOW.getTime() + TTL * 1000);
      expect(touchSession).toHaveBeenCalledWith(POOL, SESSION_ID, NOW, expect.any(Date));
    });

    it('returns null and does not touch when the session is missing', async () => {
      vi.mocked(findSessionById).mockResolvedValue(null);
      await expect(makeService().refresh('missing')).resolves.toBeNull();
      expect(touchSession).not.toHaveBeenCalled();
    });

    it('returns null and does not touch when the session is revoked', async () => {
      vi.mocked(findSessionById).mockResolvedValue({ ...liveRow, revokedAt: NOW });
      await expect(makeService().refresh(SESSION_ID)).resolves.toBeNull();
      expect(touchSession).not.toHaveBeenCalled();
    });
  });

  describe('revoke', () => {
    it('delegates to revokeSession with the current time', async () => {
      vi.mocked(revokeSession).mockResolvedValue(true);
      await expect(makeService().revoke(SESSION_ID)).resolves.toBe(true);
      expect(revokeSession).toHaveBeenCalledWith(POOL, SESSION_ID, NOW);
    });

    it('returns false when no row was revoked', async () => {
      vi.mocked(revokeSession).mockResolvedValue(false);
      await expect(makeService().revoke(SESSION_ID)).resolves.toBe(false);
    });
  });

  describe('revokeAllForUser', () => {
    it('ends every session of the person with the current time and returns the count', async () => {
      vi.mocked(revokeSessionsByUser).mockResolvedValue(4);
      await expect(makeService().revokeAllForUser(USER_ID)).resolves.toBe(4);
      expect(revokeSessionsByUser).toHaveBeenCalledWith(POOL, USER_ID, NOW);
    });
  });

  describe('isActive', () => {
    it('is true when the session is live and its staff member is still active', async () => {
      vi.mocked(findSessionById).mockResolvedValue(liveRow);
      vi.mocked(findStaffById).mockResolvedValue({
        id: STAFF_ID,
        userId: USER_ID,
        venueId: 'venue-1',
        roleKey: 'owner',
        roleLabel: 'Encargado',
      });
      await expect(makeService().isActive(SESSION_ID, STAFF_ID)).resolves.toBe(true);
    });

    it('is false when the staff member is no longer active', async () => {
      vi.mocked(findSessionById).mockResolvedValue(liveRow);
      vi.mocked(findStaffById).mockResolvedValue(null);
      await expect(makeService().isActive(SESSION_ID, STAFF_ID)).resolves.toBe(false);
    });

    it('is false when the session belongs to a different staff member', async () => {
      vi.mocked(findSessionById).mockResolvedValue(liveRow);
      await expect(makeService().isActive(SESSION_ID, 'other-staff')).resolves.toBe(false);
      expect(findStaffById).not.toHaveBeenCalled();
    });

    it('is false for a revoked session without checking staff', async () => {
      vi.mocked(findSessionById).mockResolvedValue({ ...liveRow, revokedAt: NOW });
      await expect(makeService().isActive(SESSION_ID, STAFF_ID)).resolves.toBe(false);
      expect(findStaffById).not.toHaveBeenCalled();
    });
  });

  describe('isStaffDeactivated', () => {
    it('is true when the session is live but its staff member is no longer active', async () => {
      vi.mocked(findSessionById).mockResolvedValue(liveRow);
      vi.mocked(findStaffById).mockResolvedValue(null);
      await expect(makeService().isStaffDeactivated(SESSION_ID, STAFF_ID)).resolves.toBe(true);
    });

    it('is false when the staff member is still active', async () => {
      vi.mocked(findSessionById).mockResolvedValue(liveRow);
      vi.mocked(findStaffById).mockResolvedValue({
        id: STAFF_ID,
        userId: USER_ID,
        venueId: 'venue-1',
        roleKey: 'owner',
        roleLabel: 'Encargado',
      });
      await expect(makeService().isStaffDeactivated(SESSION_ID, STAFF_ID)).resolves.toBe(false);
    });

    it('is false for a revoked session or another staff member, without checking staff', async () => {
      vi.mocked(findSessionById).mockResolvedValue({ ...liveRow, revokedAt: NOW });
      await expect(makeService().isStaffDeactivated(SESSION_ID, STAFF_ID)).resolves.toBe(false);
      vi.mocked(findSessionById).mockResolvedValue(liveRow);
      await expect(makeService().isStaffDeactivated(SESSION_ID, 'other-staff')).resolves.toBe(
        false,
      );
      expect(findStaffById).not.toHaveBeenCalled();
    });
  });
});
