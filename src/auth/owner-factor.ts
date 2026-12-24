import type { DbPool } from '../db/pool.js';
import { OWNER_LOCKED_PERMISSIONS, ROLE_OWNER } from './permissions.js';
import { readFactors, type StoredFactors } from './repositories/mfa.repository.js';
import { findUserById } from './repositories/user.repository.js';
import type { StaffAccessClaims } from './staff-token.js';

export type FactorMethod = 'totp' | 'passkey' | 'recovery_code';

export interface FactorStep {
  step: 'setup' | 'verify';
  methods: FactorMethod[];
}

/** The second step a person still owes after a right first step. */
export interface OwedFactor extends FactorStep {
  userId: string;
  staffId: string;
}

/** Who is signed in, as far as the permissions depend on it. */
export interface PermissionSession {
  userId: string;
  amr: StaffAccessClaims['amr'];
}

export interface OwnerFactorService {
  isRequired(userId: string, role: string): Promise<boolean>;
  /** Null when the person may sign in without a second step. */
  owed(userId: string, staff: { id: string; roleKey: string }): Promise<OwedFactor | null>;
  /** The permissions of the role. The PIN alone never gives an owner the owner-only ones. */
  permissionsFor(role: string, session: PermissionSession): Promise<ReadonlyArray<string>>;
}

export interface OwnerFactorDeps {
  pool: DbPool;
  /** Exact emails, or "@domain" entries. */
  exempt: ReadonlyArray<string>;
  permissionsForRole: (role: string) => Promise<ReadonlyArray<string>>;
}

export function needsOwnerFactor(
  role: string,
  email: string,
  exempt: ReadonlyArray<string>,
): boolean {
  if (role !== ROLE_OWNER) return false;
  const address = email.toLowerCase();
  const domain = address.slice(address.lastIndexOf('@'));
  return !exempt.some((entry) => [address, domain].includes(entry.toLowerCase()));
}

export function factorStep(factors: StoredFactors): FactorStep {
  if (!factors.totpEnabled && factors.passkeys === 0) {
    return { step: 'setup', methods: ['totp', 'passkey'] };
  }
  const methods: FactorMethod[] = [];
  if (factors.totpEnabled) methods.push('totp');
  if (factors.passkeys > 0) methods.push('passkey');
  if (factors.recoveryCodesLeft > 0) methods.push('recovery_code');
  return { step: 'verify', methods };
}

/** Decides which owners need a second factor and what they can do without it. */
export function createOwnerFactorService(deps: OwnerFactorDeps): OwnerFactorService {
  const { pool, exempt, permissionsForRole } = deps;

  async function isRequired(userId: string, role: string): Promise<boolean> {
    if (role !== ROLE_OWNER) return false;
    const user = await findUserById(pool, userId);
    return needsOwnerFactor(role, String(user?.email), exempt);
  }

  return {
    isRequired,

    async owed(userId, staff) {
      if (!(await isRequired(userId, staff.roleKey))) return null;
      return { userId, staffId: staff.id, ...factorStep(await readFactors(pool, userId)) };
    },

    async permissionsFor(role, { userId, amr }) {
      const permissions = await permissionsForRole(role);
      if (amr !== 'pin' || !(await isRequired(userId, role))) return permissions;
      return permissions.filter((permission) => !OWNER_LOCKED_PERMISSIONS.includes(permission));
    },
  };
}
