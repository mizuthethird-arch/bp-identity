export interface MeViewInput {
  user: { id: string; email: string; displayName: string };
  staff: { id: string; venueId: string };
  roleKey: string;
  roleLabel: string;
  permissions: ReadonlyArray<string>;
  venue: { id: string; name: string };
  deviceId: string | null;
  sessionId: string;
  authMethod: string;
  hasPin: boolean;
  expiresAt: Date;
}

/** The body of GET /api/v1/staff/auth/me, also returned by sign-ins that end on it. */
export function toMeViewDto(input: MeViewInput): Record<string, unknown> {
  return {
    user: { id: input.user.id, email: input.user.email, displayName: input.user.displayName },
    staff_member: { id: input.staff.id, venueId: input.staff.venueId },
    staff_id: input.staff.id,
    expires_at: input.expiresAt.toISOString(),
    role: input.roleKey,
    role_name: input.roleLabel,
    display_name: input.user.displayName,
    permissions: input.permissions,
    venue: { id: input.venue.id, name: input.venue.name },
    device: input.deviceId === null ? null : { id: input.deviceId },
    has_pin: input.hasPin,
    session: {
      id: input.sessionId,
      surface: 'panel',
      auth_method: input.authMethod,
    },
  };
}
