/** The customer shape every customer response returns: the profile of one account. */
export interface CustomerProfileInput {
  id: string;
  email: string;
  displayName: string;
  /** Left out of the answer when undefined, so sign-in answers keep their four fields. */
  phone?: string | null;
  locale: string;
}

export interface CustomerSessionInput {
  id: string;
  createdAt: Date;
  lastSeenAt: Date;
  current: boolean;
}

export function toCustomerProfileDto(input: CustomerProfileInput): Record<string, string | null> {
  return {
    id: input.id,
    email: input.email,
    display_name: input.displayName,
    ...(input.phone === undefined ? {} : { phone: input.phone }),
    locale: input.locale,
  };
}

export function toCustomerSessionDto(
  input: CustomerSessionInput,
): Record<string, string | boolean> {
  return {
    id: input.id,
    created_at: input.createdAt.toISOString(),
    last_seen_at: input.lastSeenAt.toISOString(),
    current: input.current,
  };
}
