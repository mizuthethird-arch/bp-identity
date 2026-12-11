export interface MeViewInput {
  staffId: string;
  displayName: string;
  roleKey: string;
  roleLabel: string;
  permissions: ReadonlyArray<string>;
  hasPin: boolean;
  expiresAt: Date;
}

export interface MeViewDto {
  staff_id: string;
  display_name: string;
  role: string;
  role_name: string;
  permissions: string[];
  has_pin: boolean;
  expires_at: string;
}

/** The StaffMe body of GET /api/v1/staff/auth/me, as @barpraza/contracts declares it. */
export function toMeViewDto(input: MeViewInput): MeViewDto {
  return {
    staff_id: input.staffId,
    display_name: input.displayName,
    role: input.roleKey,
    role_name: input.roleLabel,
    permissions: [...input.permissions],
    has_pin: input.hasPin,
    expires_at: input.expiresAt.toISOString(),
  };
}
