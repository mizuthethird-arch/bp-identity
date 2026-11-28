import { beforeAll, describe, expect, it } from 'vitest';
import { exportJWK, generateKeyPair, importJWK, SignJWT } from 'jose';
import {
  signCustomerAccessToken,
  signStaffAccessToken,
  verifyCustomerAccessToken,
  type SigningKey,
  type StaffTokenConfig,
} from '../../src/auth/staff-token.js';

const ISSUER = 'https://identity.test';
const SKEW = 0;
const NOW = new Date('2026-11-07T10:00:00.000Z');
const SUB = '29573047-daaf-11f1-a915-f2a356fa560e';
const SID = '5c1f0a7e-1b2c-4d3e-8f90-123456789abc';

let key: SigningKey;

beforeAll(async () => {
  const pair = await generateKeyPair('ES256', { extractable: true });
  key = {
    kid: 'key-1',
    privateJwk: await exportJWK(pair.privateKey),
    publicJwk: await exportJWK(pair.publicKey),
  };
});

function configFor(audience: string): StaffTokenConfig {
  return { keys: [key], activeKid: key.kid, issuer: ISSUER, audience, clockSkewSeconds: SKEW };
}

/** Signs a token by hand, so a test can leave out a claim the real signer always sets. */
async function craftToken(payload: Record<string, unknown>, audience: string): Promise<string> {
  const privateKey = await importJWK(key.privateJwk, 'ES256');
  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'ES256', kid: key.kid, typ: 'JWT' })
    .setIssuer(ISSUER)
    .setAudience(audience)
    .setIssuedAt(Math.floor(NOW.getTime() / 1000))
    .setExpirationTime(Math.floor(NOW.getTime() / 1000) + 300)
    .sign(privateKey);
}

describe('customer access token', () => {
  it('round-trips the subject and session id under the customer audience', async () => {
    const token = await signCustomerAccessToken(
      { sub: SUB, sid: SID },
      configFor('customer'),
      300,
      NOW,
    );

    await expect(verifyCustomerAccessToken(token, configFor('customer'), NOW)).resolves.toEqual({
      sub: SUB,
      sid: SID,
    });
  });

  it('answers null for a staff token, which carries the staff audience', async () => {
    const staffToken = await signStaffAccessToken(
      {
        sub: SUB,
        sid: SID,
        stf: SUB,
        vid: SUB,
        rol: 'owner',
        amr: 'password',
      },
      configFor('staff'),
      300,
      NOW,
    );

    await expect(
      verifyCustomerAccessToken(staffToken, configFor('customer'), NOW),
    ).resolves.toBeNull();
  });

  it('answers null when the token has no subject', async () => {
    const token = await craftToken({ sid: SID }, 'customer');

    await expect(verifyCustomerAccessToken(token, configFor('customer'), NOW)).resolves.toBeNull();
  });

  it('answers null when the token has no session id', async () => {
    const token = await craftToken({ sub: SUB, sid: '' }, 'customer');

    await expect(verifyCustomerAccessToken(token, configFor('customer'), NOW)).resolves.toBeNull();
  });

  it('answers null for garbage input', async () => {
    await expect(
      verifyCustomerAccessToken('not-a-token', configFor('customer'), NOW),
    ).resolves.toBeNull();
  });
});
