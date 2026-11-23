/** Public API contract for a successful staff login. */
export interface LoginResponseDto {
  user: {
    id: string;
    email: string;
    displayName: string;
  };
  staff: {
    id: string;
    venueId: string;
    role: string;
  };
  staff_id: string;
  display_name: string;
  role: string;
  permissions: ReadonlyArray<string>;
  expires_at: string;
}

/** What the access token grants and when it ends. */
export interface SessionGrant {
  permissions: ReadonlyArray<string>;
  expiresAt: Date;
}

/** Internal user shape handed over by the login service. */
export interface LoginUserInput {
  id: string;
  email: string;
  displayName: string;
}

/** Internal staff shape handed over by the login service. */
export interface LoginStaffInput {
  id: string;
  venueId: string;
  role: string;
}

/**
 * Maps internal login data to the public response contract.
 * Only whitelisted fields are copied; the inputs are never spread, so extra
 * properties (e.g. password hashes or tokens) can never leak into the response.
 */
export function toLoginResponseDto(
  user: LoginUserInput,
  staff: LoginStaffInput,
  session: SessionGrant,
): LoginResponseDto {
  return {
    user: {
      id: user.id,
      email: user.email,
      displayName: user.displayName,
    },
    staff: {
      id: staff.id,
      venueId: staff.venueId,
      role: staff.role,
    },
    staff_id: staff.id,
    display_name: user.displayName,
    role: staff.role,
    permissions: [...session.permissions],
    expires_at: session.expiresAt.toISOString(),
  };
}
