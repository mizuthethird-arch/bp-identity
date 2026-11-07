import type { JWK } from 'jose';
import type { SigningKey } from './staff-token.js';

/**
 * Splits a configured private EC JWK into the private and public halves that
 * staff-token needs. The public JWK drops the private scalar `d`, so it can be
 * published safely.
 */
export function importSigningKey(privateJwk: JWK & { kid: string }): SigningKey {
  const { d: _privateScalar, ...publicFields } = privateJwk;
  return {
    kid: privateJwk.kid,
    privateJwk,
    publicJwk: { ...publicFields, kid: privateJwk.kid },
  };
}
