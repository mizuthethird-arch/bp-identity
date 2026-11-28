/** The identity a provider vouches for after it exchanges an authorization code. */
export interface OidcIdentity {
  /** Stable account id at the provider (the `sub` claim). */
  subject: string;
  /** Verified by the provider before this identity is returned. */
  email: string;
  name: string | null;
}

export interface OidcCodeExchange {
  code: string;
  codeVerifier: string;
  nonce: string;
}

/** Answers null when the provider refuses the code or the id token fails any check. */
export interface OidcProvider {
  exchangeCode(exchange: OidcCodeExchange): Promise<OidcIdentity | null>;
}

/** The provider could not be reached, timed out or answered with a server error. */
export class OidcUnavailableError extends Error {
  constructor() {
    super('OIDC provider unavailable');
    this.name = 'OidcUnavailableError';
  }
}
