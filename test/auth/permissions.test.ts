import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { DbPool } from '../../src/db/pool.js';
import {
  assertRoleKeepsLockedPermissions,
  createPermissionCache,
  OWNER_LOCKED_PERMISSIONS,
  PermissionLockError,
  ROLE_FLOOR,
  ROLE_KITCHEN,
  ROLE_OWNER,
} from '../../src/auth/permissions.js';
import { findPermissionsByRoleKey } from '../../src/auth/repositories/role-permission.repository.js';

vi.mock('../../src/auth/repositories/role-permission.repository.js', () => ({
  findPermissionsByRoleKey: vi.fn(),
  findPermissionsByRoleId: vi.fn(),
  removePermissionFromRole: vi.fn(),
}));

const fakePool = {} as unknown as DbPool;
const findMock = vi.mocked(findPermissionsByRoleKey);

describe('constants', () => {
  it('exposes the role names and the owner-locked list', () => {
    expect(ROLE_OWNER).toBe('owner');
    expect(ROLE_FLOOR).toBe('floor');
    expect(ROLE_KITCHEN).toBe('kitchen');
    expect(OWNER_LOCKED_PERMISSIONS).toEqual([
      'staff.manage',
      'devices.manage',
      'settings.manage',
      'audit.view',
      'integrations.manage',
      'customers.privacy',
      'payments.refund',
      'fiscal.manage',
    ]);
  });
});

describe('assertRoleKeepsLockedPermissions', () => {
  it('throws for owner when any locked permission is missing', () => {
    for (const missing of OWNER_LOCKED_PERMISSIONS) {
      const permissions = OWNER_LOCKED_PERMISSIONS.filter((p) => p !== missing);
      expect(() => {
        assertRoleKeepsLockedPermissions(ROLE_OWNER, permissions);
      }).toThrow(PermissionLockError);
    }
  });

  it('throws for owner with no permissions at all', () => {
    expect(() => {
      assertRoleKeepsLockedPermissions(ROLE_OWNER, []);
    }).toThrow(PermissionLockError);
  });

  it('names the missing permissions in the message', () => {
    expect(() => {
      assertRoleKeepsLockedPermissions(ROLE_OWNER, ['staff.manage', 'extra.thing']);
    }).toThrow(
      'Owner role must keep locked permissions: devices.manage, settings.manage, audit.view, integrations.manage, customers.privacy, payments.refund, fiscal.manage',
    );
  });

  it('throws an error with code owner_locked_permission that is a PermissionLockError', () => {
    let caught: unknown;
    try {
      assertRoleKeepsLockedPermissions(ROLE_OWNER, []);
    } catch (error) {
      caught = error;
    }

    expect(caught).toBeInstanceOf(PermissionLockError);
    expect(caught).toBeInstanceOf(Error);
    expect((caught as PermissionLockError).code).toBe('owner_locked_permission');
    expect((caught as PermissionLockError).name).toBe('PermissionLockError');
  });

  it('passes for owner when all locked permissions are present', () => {
    expect(() => {
      assertRoleKeepsLockedPermissions(ROLE_OWNER, [...OWNER_LOCKED_PERMISSIONS, 'reports.view']);
    }).not.toThrow();
    expect(() => {
      assertRoleKeepsLockedPermissions(ROLE_OWNER, [...OWNER_LOCKED_PERMISSIONS]);
    }).not.toThrow();
  });

  it('passes for floor and kitchen with no locked permissions', () => {
    expect(() => {
      assertRoleKeepsLockedPermissions(ROLE_FLOOR, []);
    }).not.toThrow();
    expect(() => {
      assertRoleKeepsLockedPermissions(ROLE_KITCHEN, []);
    }).not.toThrow();
  });

  it('refuses every owner-locked permission on a non-owner role', () => {
    for (const roleKey of [ROLE_FLOOR, ROLE_KITCHEN]) {
      for (const locked of OWNER_LOCKED_PERMISSIONS) {
        expect(() => {
          assertRoleKeepsLockedPermissions(roleKey, ['orders.view', locked]);
        }).toThrow(PermissionLockError);
      }
    }
  });

  it('names the locked permissions a non-owner role may not hold', () => {
    expect(() => {
      assertRoleKeepsLockedPermissions(ROLE_FLOOR, [
        'staff.manage',
        'payments.refund',
        'orders.view',
      ]);
    }).toThrow('Only the owner role may hold locked permissions: staff.manage, payments.refund');
  });

  it('gives a non-owner role the owner_locked_permission code', () => {
    let caught: unknown;
    try {
      assertRoleKeepsLockedPermissions(ROLE_KITCHEN, ['payments.refund']);
    } catch (error) {
      caught = error;
    }

    expect(caught).toBeInstanceOf(PermissionLockError);
    expect((caught as PermissionLockError).code).toBe('owner_locked_permission');
  });

  it('passes for a non-owner role with only unlocked permissions', () => {
    expect(() => {
      assertRoleKeepsLockedPermissions(ROLE_FLOOR, ['orders.view', 'customers.view']);
    }).not.toThrow();
  });
});

describe('createPermissionCache', () => {
  beforeEach(() => {
    findMock.mockReset();
  });

  it('loads on the first get and does not reload within the TTL', async () => {
    findMock.mockResolvedValue(['audit.view']);
    let clock = 1_000;
    const cache = createPermissionCache({ pool: fakePool, ttlMs: 500, now: () => clock });

    await expect(cache.get('floor')).resolves.toEqual(['audit.view']);
    clock += 499;
    await expect(cache.get('floor')).resolves.toEqual(['audit.view']);

    expect(findMock).toHaveBeenCalledTimes(1);
    expect(findMock).toHaveBeenCalledWith(fakePool, 'floor');
  });

  it('uses a 60000 ms default TTL', async () => {
    findMock.mockResolvedValue(['staff.manage']);
    let clock = 0;
    const cache = createPermissionCache({ pool: fakePool, now: () => clock });

    await cache.get(ROLE_OWNER);
    clock = 59_999;
    await cache.get(ROLE_OWNER);
    expect(findMock).toHaveBeenCalledTimes(1);

    clock = 60_000;
    await cache.get(ROLE_OWNER);
    expect(findMock).toHaveBeenCalledTimes(2);
  });

  it('reloads on get after the TTL has elapsed', async () => {
    findMock.mockResolvedValueOnce(['audit.view']).mockResolvedValueOnce(['fiscal.manage']);
    let clock = 0;
    const cache = createPermissionCache({ pool: fakePool, ttlMs: 100, now: () => clock });

    await expect(cache.get('floor')).resolves.toEqual(['audit.view']);
    clock = 100;
    await expect(cache.get('floor')).resolves.toEqual(['fiscal.manage']);

    expect(findMock).toHaveBeenCalledTimes(2);
  });

  it('invalidate(role) forces a reload for that role only', async () => {
    findMock
      .mockResolvedValueOnce(['audit.view']) // floor, first load
      .mockResolvedValueOnce(['settings.manage']) // kitchen, first load
      .mockResolvedValueOnce(['fiscal.manage']); // floor, reload after invalidate
    const cache = createPermissionCache({ pool: fakePool, now: () => 0 });

    await cache.get('floor');
    await cache.get('kitchen');
    cache.invalidate('floor');

    await expect(cache.get('floor')).resolves.toEqual(['fiscal.manage']);
    await expect(cache.get('kitchen')).resolves.toEqual(['settings.manage']);
    expect(findMock).toHaveBeenCalledTimes(3);
  });

  it('invalidate() with no arguments clears all entries', async () => {
    findMock
      .mockResolvedValueOnce(['a.one'])
      .mockResolvedValueOnce(['b.two'])
      .mockResolvedValueOnce(['a.new'])
      .mockResolvedValueOnce(['b.new']);
    const cache = createPermissionCache({ pool: fakePool, now: () => 0 });

    await cache.get('floor');
    await cache.get('kitchen');
    cache.invalidate();

    await expect(cache.get('floor')).resolves.toEqual(['a.new']);
    await expect(cache.get('kitchen')).resolves.toEqual(['b.new']);
    expect(findMock).toHaveBeenCalledTimes(4);
  });

  it('invalidating an unknown role is a no-op', async () => {
    findMock.mockResolvedValue(['audit.view']);
    const cache = createPermissionCache({ pool: fakePool, now: () => 0 });

    await cache.get('floor');
    cache.invalidate('never-cached');
    await cache.get('floor');

    expect(findMock).toHaveBeenCalledTimes(1);
  });

  it('keeps separate caches independent of each other', async () => {
    findMock
      .mockResolvedValueOnce(['from.cacheA']) // cacheA, first load
      .mockResolvedValueOnce(['from.cacheB']) // cacheB, first load
      .mockResolvedValueOnce(['from.cacheA.reloaded']); // cacheA, reload after its own invalidate
    const cacheA = createPermissionCache({ pool: fakePool, now: () => 0 });
    const cacheB = createPermissionCache({ pool: fakePool, now: () => 0 });

    await expect(cacheA.get('floor')).resolves.toEqual(['from.cacheA']);
    await expect(cacheB.get('floor')).resolves.toEqual(['from.cacheB']);

    cacheA.invalidate();
    await expect(cacheA.get('floor')).resolves.toEqual(['from.cacheA.reloaded']);
    await expect(cacheB.get('floor')).resolves.toEqual(['from.cacheB']);
    expect(findMock).toHaveBeenCalledTimes(3);
  });

  it('returns a copy so callers cannot mutate cached data', async () => {
    findMock.mockResolvedValue(['audit.view']);
    const cache = createPermissionCache({ pool: fakePool, now: () => 0 });

    const first = await cache.get('floor');
    first.push('tampered');
    await expect(cache.get('floor')).resolves.toEqual(['audit.view']);
  });

  it('uses Date.now when no clock is injected', async () => {
    findMock.mockResolvedValue(['audit.view']);
    const nowSpy = vi.spyOn(Date, 'now').mockReturnValue(1_000);
    try {
      const cache = createPermissionCache({ pool: fakePool });
      await cache.get('floor');
      nowSpy.mockReturnValue(1_000 + 59_999);
      await cache.get('floor');
      expect(findMock).toHaveBeenCalledTimes(1);
      nowSpy.mockReturnValue(1_000 + 60_000);
      await cache.get('floor');
      expect(findMock).toHaveBeenCalledTimes(2);
    } finally {
      nowSpy.mockRestore();
    }
  });

  it('propagates repository errors and does not cache a failed load', async () => {
    findMock.mockRejectedValueOnce(new Error('db down')).mockResolvedValueOnce(['audit.view']);
    const cache = createPermissionCache({ pool: fakePool, now: () => 0 });

    await expect(cache.get('floor')).rejects.toThrow('db down');
    await expect(cache.get('floor')).resolves.toEqual(['audit.view']);
    expect(findMock).toHaveBeenCalledTimes(2);
  });
});
