import { beforeAll, describe, expect, it } from 'vitest';
import {
  exportJWK,
  generateKeyPair,
  importJWK,
  SignJWT,
  type JWK,
  type JWTHeaderParameters,
} from 'jose';
import {
  publicJwks,
  signStaffAccessToken,
  verifyStaffAccessToken,
  type SigningKey,
  type StaffAccessClaims,
  type StaffTokenConfig,
} from '../../src/auth/staff-token.js';

const ISSUER = 'https://auth.praza.test';
const TTL = 900;
const SKEW = 30;

/** Fixed clock so every assertion is deterministic. */
const NOW = new Date('2026-01-01T00:00:00Z');
const IAT = Math.floor(NOW.getTime() / 1000);

function at(offsetSeconds: number): Date {
  return new Date(NOW.getTime() + offsetSeconds * 1000);
}

let key1: SigningKey;
let key2: SigningKey;

beforeAll(async () => {
  key1 = await makeKey('key-1');
  key2 = await makeKey('key-2');
});

async function makeKey(kid: string): Promise<SigningKey> {
  const pair = await generateKeyPair('ES256', { extractable: true });
  const privateJwk = await exportJWK(pair.privateKey);
  const publicJwk = await exportJWK(pair.publicKey);
  return { kid, privateJwk, publicJwk };
}

function configWith(keys: SigningKey[], activeKid: string): StaffTokenConfig {
  return { keys, activeKid, issuer: ISSUER, audience: 'staff', clockSkewSeconds: SKEW };
}

function config(): StaffTokenConfig {
  return configWith([key1, key2], key1.kid);
}

const claims: StaffAccessClaims = {
  sub: '29573047-daaf-11f1-a915-f2a356fa560e',
  sid: '5c1f0a7e-1b2c-4d3e-8f90-123456789abc',
  stf: '295b8be9-daaf-11f1-a915-f2a356fa560e',
  vid: '11111111-1111-1111-1111-111111111111',
  rol: 'encargado',
  amr: 'password',
};

function decodeSegment(segment: string | undefined): Record<string, unknown> {
  const json = Buffer.from(segment ?? '', 'base64url').toString('utf8');
  return JSON.parse(json) as Record<string, unknown>;
}

function segments(token: string): {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
} {
  const [header = '', payload = ''] = token.split('.');
  return { header: decodeSegment(header), payload: decodeSegment(payload) };
}

interface CraftOptions {
  kid?: string | undefined;
  issuer?: string;
  audience?: string;
  iat?: number;
  nbf?: number;
  exp?: number;
}

/** Builds an otherwise-well-formed ES256 token to exercise verifier rejection paths. */
async function craft(
  payload: Record<string, unknown>,
  key: SigningKey,
  options: CraftOptions = {},
): Promise<string> {
  const header: JWTHeaderParameters = { alg: 'ES256', typ: 'JWT' };
  if (options.kid !== undefined) header.kid = options.kid;
  const privateKey = await importJWK(key.privateJwk, 'ES256');
  return new SignJWT(payload)
    .setProtectedHeader(header)
    .setIssuer(options.issuer ?? ISSUER)
    .setAudience(options.audience ?? 'staff')
    .setIssuedAt(options.iat ?? IAT)
    .setNotBefore(options.nbf ?? IAT)
    .setExpirationTime(options.exp ?? IAT + TTL)
    .sign(privateKey);
}

function basePayload(): Record<string, unknown> {
  return { ...claims, iss: ISSUER, aud: 'staff', iat: IAT, nbf: IAT, exp: IAT + TTL };
}

describe('signStaffAccessToken / verifyStaffAccessToken', () => {
  it('round-trips claims without dev', async () => {
    const token = await signStaffAccessToken(claims, config(), TTL, NOW);
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toEqual(claims);
  });

  it('round-trips claims with dev', async () => {
    const withDevice: StaffAccessClaims = { ...claims, dev: 'device-abc', amr: 'google' };
    const token = await signStaffAccessToken(withDevice, config(), TTL, NOW);
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toEqual(withDevice);
  });

  it('round-trips every amr value', async () => {
    for (const amr of ['password', 'google', 'pin'] as const) {
      const token = await signStaffAccessToken({ ...claims, amr }, config(), TTL, NOW);
      const verified = await verifyStaffAccessToken(token, config(), NOW);
      expect(verified?.amr).toBe(amr);
    }
  });

  it('emits alg ES256, typ JWT and the active kid in the header', async () => {
    const token = await signStaffAccessToken(claims, config(), TTL, NOW);
    const { header } = segments(token);
    expect(header['alg']).toBe('ES256');
    expect(header['typ']).toBe('JWT');
    expect(header['kid']).toBe(key1.kid);
  });

  it('sets exp = iat + ttl and nbf = iat', async () => {
    const token = await signStaffAccessToken(claims, config(), TTL, NOW);
    const { payload } = segments(token);
    expect(payload['iat']).toBe(IAT);
    expect((payload['exp'] as number) - (payload['iat'] as number)).toBe(TTL);
    expect(payload['nbf']).toBe(payload['iat']);
    expect(payload['iss']).toBe(ISSUER);
    expect(payload['aud']).toBe('staff');
  });

  it('honours the supplied now when signing', async () => {
    const later = at(3600);
    const token = await signStaffAccessToken(claims, config(), TTL, later);
    const { payload } = segments(token);
    expect(payload['iat']).toBe(Math.floor(later.getTime() / 1000));
  });

  it('verifies a token signed by a non-active key that is still published (rotation)', async () => {
    const rotated = configWith([key1, key2], key2.kid);
    const token = await signStaffAccessToken(claims, rotated, TTL, NOW);
    expect(segments(token).header['kid']).toBe(key2.kid);
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toEqual(claims);
  });

  it('returns null for an unknown kid', async () => {
    const token = await craft(basePayload(), key1, { kid: 'not-published' });
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toBeNull();
  });

  it('returns null when the header carries no kid', async () => {
    const token = await craft(basePayload(), key1, { kid: undefined });
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toBeNull();
  });

  it('returns null for a forged signature with a known kid', async () => {
    const token = await craft(basePayload(), key2, { kid: key1.kid });
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toBeNull();
  });

  it('returns null for an HS256 token', async () => {
    const token = await new SignJWT(basePayload())
      .setProtectedHeader({ alg: 'HS256', typ: 'JWT', kid: key1.kid })
      .setIssuedAt(IAT)
      .setExpirationTime(IAT + TTL)
      .sign(new TextEncoder().encode('a'.repeat(48)));
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toBeNull();
  });

  it('returns null for an alg=none token', async () => {
    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT', kid: key1.kid })).toString(
      'base64url',
    );
    const payload = Buffer.from(JSON.stringify(basePayload())).toString('base64url');
    await expect(
      verifyStaffAccessToken(`${header}.${payload}.`, config(), NOW),
    ).resolves.toBeNull();
  });

  it('returns null for the customer audience', async () => {
    const token = await craft(basePayload(), key1, { kid: key1.kid, audience: 'customer' });
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toBeNull();
  });

  it('returns null for a wrong issuer', async () => {
    const token = await craft(basePayload(), key1, { kid: key1.kid, issuer: 'https://evil.test' });
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toBeNull();
  });

  it('returns null once expired beyond the skew window', async () => {
    const token = await signStaffAccessToken(claims, config(), TTL, NOW);
    await expect(verifyStaffAccessToken(token, config(), at(TTL + SKEW + 1))).resolves.toBeNull();
  });

  it('accepts a token expired within the skew window', async () => {
    const token = await signStaffAccessToken(claims, config(), TTL, NOW);
    await expect(verifyStaffAccessToken(token, config(), at(TTL + SKEW - 5))).resolves.toEqual(
      claims,
    );
  });

  it('returns null when nbf is in the future beyond the skew window', async () => {
    const token = await craft(basePayload(), key1, { kid: key1.kid, nbf: IAT + SKEW + 60 });
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toBeNull();
  });

  it('accepts nbf slightly in the future within the skew window', async () => {
    const token = await craft(basePayload(), key1, { kid: key1.kid, nbf: IAT + SKEW - 5 });
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toEqual(claims);
  });

  it('returns null for garbage and empty input without throwing', async () => {
    await expect(verifyStaffAccessToken('not-a-jwt', config(), NOW)).resolves.toBeNull();
    await expect(verifyStaffAccessToken('', config(), NOW)).resolves.toBeNull();
    await expect(verifyStaffAccessToken('a.b.c', config(), NOW)).resolves.toBeNull();
  });

  it('returns null when sub is missing', async () => {
    const { sub: _sub, ...withoutSub } = claims;
    const payload = {
      ...withoutSub,
      iss: ISSUER,
      aud: 'staff',
      iat: IAT,
      nbf: IAT,
      exp: IAT + TTL,
    };
    const token = await craft(payload, key1, { kid: key1.kid });
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toBeNull();
  });

  it('returns null when sub is empty', async () => {
    const token = await craft({ ...basePayload(), sub: '' }, key1, { kid: key1.kid });
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toBeNull();
  });

  it('returns null for an unknown amr', async () => {
    const token = await craft({ ...basePayload(), amr: 'sms' }, key1, { kid: key1.kid });
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toBeNull();
  });

  it('returns null for a non-string dev', async () => {
    const token = await craft({ ...basePayload(), dev: 42 }, key1, { kid: key1.kid });
    await expect(verifyStaffAccessToken(token, config(), NOW)).resolves.toBeNull();
  });

  it('throws when activeKid is absent from keys', async () => {
    const broken = configWith([key2], key1.kid);
    await expect(signStaffAccessToken(claims, broken, TTL, NOW)).rejects.toThrow(
      /active signing key/i,
    );
  });
});

describe('publicJwks', () => {
  it('publishes every key without private members', () => {
    const jwks = publicJwks(config());
    expect(jwks.keys).toHaveLength(2);
    expect(jwks.keys.map((jwk) => jwk.kid)).toEqual([key1.kid, key2.kid]);
    for (const jwk of jwks.keys) {
      expect(jwk.d).toBeUndefined();
      expect(jwk).not.toHaveProperty('d');
      expect(jwk.kty).toBe('EC');
      expect(jwk.crv).toBe('P-256');
      expect(jwk.kid).toBeDefined();
    }
  });

  it('strips a private member that leaked into publicJwk', () => {
    const leaked: JWK = { ...key1.publicJwk, d: 'leaked-private-value' };
    const jwks = publicJwks(configWith([{ ...key1, publicJwk: leaked }], key1.kid));
    expect(jwks.keys[0]).not.toHaveProperty('d');
  });
});
