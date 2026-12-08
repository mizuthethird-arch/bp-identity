import { decodeJwt } from 'jose';
import { importSigningKey } from '../../src/auth/signing-keys.js';
import { signPinConfirmation } from '../../src/auth/staff-token.js';
import type { parseEnv } from '../../src/config/env.js';

/** The confirmation identity would give the person behind this access token after their PIN. */
export function pinProof(env: ReturnType<typeof parseEnv>, access: string): Promise<string> {
  const { stf, sid } = decodeJwt(access);
  return signPinConfirmation(
    { stf: String(stf), sid: String(sid) },
    {
      keys: env.signingKeys.map(importSigningKey),
      activeKid: env.JWT_ACTIVE_KID,
      issuer: env.JWT_ISSUER,
      audience: env.JWT_AUDIENCE_STAFF,
      clockSkewSeconds: env.JWT_CLOCK_SKEW_SECONDS,
    },
  );
}
