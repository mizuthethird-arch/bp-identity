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
export function toLoginResponseDto(user: LoginUserInput, staff: LoginStaffInput): LoginResponseDto {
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
  };
}
