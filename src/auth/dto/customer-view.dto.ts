/** The customer shape every customer response returns: the profile of one account. */
export interface CustomerProfileInput {
  id: string;
  email: string;
  displayName: string;
  locale: string;
}

export interface CustomerSessionInput {
  id: string;
  createdAt: Date;
  lastSeenAt: Date;
  current: boolean;
}

export function toCustomerProfileDto(input: CustomerProfileInput): Record<string, string> {
  return {
    id: input.id,
    email: input.email,
    display_name: input.displayName,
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
