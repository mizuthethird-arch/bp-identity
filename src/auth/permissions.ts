import type { DbPool } from '../db/pool.js';
import { findPermissionsByRoleKey } from './repositories/role-permission.repository.js';

export const OWNER_LOCKED_PERMISSIONS: ReadonlyArray<string> = [
  'staff.manage',
  'devices.manage',
  'settings.manage',
  'audit.view',
  'integrations.manage',
  'customers.privacy',
  'payments.refund',
  'fiscal.manage',
];

export const ROLE_OWNER = 'owner';
export const ROLE_FLOOR = 'floor';
export const ROLE_KITCHEN = 'kitchen';

export class PermissionLockError extends Error {
  readonly code = 'owner_locked_permission';

  constructor(message: string) {
    super(message);
    this.name = 'PermissionLockError';
  }
}

/**
 * Throws PermissionLockError when the owner role would lose an owner-locked
 * permission, or when any other role would hold one.
 */
export function assertRoleKeepsLockedPermissions(
  roleKey: string,
  permissionsAfterChange: ReadonlyArray<string>,
): void {
  const granted = new Set(permissionsAfterChange);

  if (roleKey !== ROLE_OWNER) {
    const held = OWNER_LOCKED_PERMISSIONS.filter((permission) => granted.has(permission));
    if (held.length > 0) {
      throw new PermissionLockError(
        `Only the owner role may hold locked permissions: ${held.join(', ')}`,
      );
    }
    return;
  }

  const missing = OWNER_LOCKED_PERMISSIONS.filter((permission) => !granted.has(permission));
  if (missing.length > 0) {
    throw new PermissionLockError(`Owner role must keep locked permissions: ${missing.join(', ')}`);
  }
}

export interface PermissionCache {
  get(roleKey: string): Promise<string[]>;
  invalidate(roleKey?: string): void;
}

interface CacheEntry {
  permissions: string[];
  loadedAt: number;
}

const DEFAULT_PERMISSION_CACHE_TTL_MS = 60_000;

/**
 * Creates an in-process cache of role permissions keyed by role name.
 *
 * Staleness guarantee: a cached entry may be served for up to `ttlMs`
 * (default 60 000 ms) after it was loaded. Role changes made by another
 * process, or by this process without a matching `invalidate` call, become
 * visible to every request within that window at the latest. Callers that
 * change a role in this process should call `invalidate(roleKey)` so the
 * change is visible immediately here.
 *
 * Each factory call owns its own Map; caches never share state.
 */
export function createPermissionCache(deps: {
  pool: DbPool;
  ttlMs?: number;
  now?: () => number;
}): PermissionCache {
  const { pool } = deps;
  const ttlMs = deps.ttlMs ?? DEFAULT_PERMISSION_CACHE_TTL_MS;
  const now = deps.now ?? (() => Date.now());
  const entries = new Map<string, CacheEntry>();

  return {
    async get(roleKey) {
      const current = now();
      const cached = entries.get(roleKey);
      if (cached && current - cached.loadedAt < ttlMs) {
        return [...cached.permissions];
      }

      const permissions = await findPermissionsByRoleKey(pool, roleKey);
      entries.set(roleKey, { permissions, loadedAt: current });
      return [...permissions];
    },

    invalidate(roleKey) {
      if (roleKey === undefined) {
        entries.clear();
      } else {
        entries.delete(roleKey);
      }
    },
  };
}
