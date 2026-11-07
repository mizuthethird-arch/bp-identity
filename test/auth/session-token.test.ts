import { describe, expect, it } from 'vitest';
import { SignJWT } from 'jose';
import {
  signSessionToken,
  verifySessionToken,
  type SessionClaims,
} from '../../src/auth/session-token.js';

const SECRET = 'a'.repeat(48);

interface RawJwtPart {
  alg?: string;
  iat?: number;
  exp?: number;
}

function decodeSegment(segment: string | undefined): RawJwtPart {
  const json = Buffer.from(segment ?? '', 'base64url').toString('utf8');
  return JSON.parse(json) as RawJwtPart;
}

const claims: SessionClaims = {
  sub: '29573047-daaf-11f1-a915-f2a356fa560e',
  sid: '5c1f0a7e-1b2c-4d3e-8f90-123456789abc',
  staffId: '295b8be9-daaf-11f1-a915-f2a356fa560e',
  venueId: '11111111-1111-1111-1111-111111111111',
  role: 'encargado',
  surface: 'panel',
};

describe('signSessionToken / verifySessionToken', () => {
  it('round-trips the session claims through a compact HS256 JWT', async () => {
    const token = await signSessionToken(claims, SECRET);

    expect(token.split('.')).toHaveLength(3);
    expect(decodeSegment(token.split('.')[0]).alg).toBe('HS256');

    await expect(verifySessionToken(token, SECRET)).resolves.toEqual(claims);
  });

  it('sets iat and a 24 hour exp by default', async () => {
    const token = await signSessionToken(claims, SECRET);
    const payload = decodeSegment(token.split('.')[1]);
    expect((payload.exp ?? 0) - (payload.iat ?? 0)).toBe(24 * 60 * 60);
  });

  it('rejects a token signed with a different secret', async () => {
    const token = await signSessionToken(claims, SECRET);
    await expect(verifySessionToken(token, 'b'.repeat(48))).resolves.toBeNull();
  });

  it('rejects a token whose payload was altered', async () => {
    const token = await signSessionToken(claims, SECRET);
    const [header = '', , signature = ''] = token.split('.');
    const forgedPayload = Buffer.from(
      JSON.stringify({ ...claims, role: 'admin', iat: 1, exp: 9999999999 }),
    ).toString('base64url');
    await expect(
      verifySessionToken(`${header}.${forgedPayload}.${signature}`, SECRET),
    ).resolves.toBeNull();
  });

  it('rejects an expired token', async () => {
    const token = await signSessionToken(claims, SECRET, { ttlSeconds: -60 });
    await expect(verifySessionToken(token, SECRET)).resolves.toBeNull();
  });

  it('rejects the alg=none downgrade', async () => {
    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
    await expect(verifySessionToken(`${header}.${payload}.`, SECRET)).resolves.toBeNull();
  });

  it('returns null for garbage input instead of throwing', async () => {
    await expect(verifySessionToken('not-a-jwt', SECRET)).resolves.toBeNull();
    await expect(verifySessionToken('', SECRET)).resolves.toBeNull();
  });

  it('returns null when required claims are missing', async () => {
    const token = await new SignJWT({ sub: claims.sub })
      .setProtectedHeader({ alg: 'HS256' })
      .setIssuedAt()
      .setExpirationTime('1h')
      .sign(new TextEncoder().encode(SECRET));
    await expect(verifySessionToken(token, SECRET)).resolves.toBeNull();
  });
});
