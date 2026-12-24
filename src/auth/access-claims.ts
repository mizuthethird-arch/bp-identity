import type { PermissionSession } from './owner-factor.js';
import type { StaffAccessClaims } from './staff-token.js';

export interface StaffAccessLookups {
  permissionsForRole: (
    roleKey: string,
    session: PermissionSession,
  ) => Promise<ReadonlyArray<string>>;
  staffName: (staffId: string) => Promise<string>;
}

/**
 * Adds the claims other services read from the staff access token: venue_id, role and permissions for
 * their route guards, and the display name of the staff member.
 */
export async function staffAccessClaims(
  claims: StaffAccessClaims,
  lookups: StaffAccessLookups,
): Promise<StaffAccessClaims> {
  const session = { userId: claims.sub, amr: claims.amr };
  return {
    ...claims,
    venue_id: claims.vid,
    role: claims.rol,
    permissions: [...(await lookups.permissionsForRole(claims.rol, session))],
    name: await lookups.staffName(claims.stf),
  };
}
