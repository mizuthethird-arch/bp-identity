import { jwtVerify, SignJWT } from 'jose';

export const SESSION_TTL_SECONDS = 24 * 60 * 60;

const ALGORITHM = 'HS256';

export interface SessionClaims {
  /** user id (identity_users.id) */
  sub: string;
  /** session id (identity_sessions.id), used for revocation and audit */
  sid: string;
  staffId: string;
  venueId: string;
  role: string;
  surface: 'panel';
}

export interface SignOptions {
  ttlSeconds?: number;
}

const REQUIRED_CLAIMS: ReadonlyArray<keyof SessionClaims> = [
  'sub',
  'sid',
  'staffId',
  'venueId',
  'role',
  'surface',
];

function keyFor(secret: string): Uint8Array {
  return new TextEncoder().encode(secret);
}

export async function signSessionToken(
  claims: SessionClaims,
  secret: string,
  options: SignOptions = {},
): Promise<string> {
  const ttl = options.ttlSeconds ?? SESSION_TTL_SECONDS;
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ ...claims })
    .setProtectedHeader({ alg: ALGORITHM, typ: 'JWT' })
    .setIssuedAt(now)
    .setExpirationTime(now + ttl)
    .sign(keyFor(secret));
}

/**
 * Returns the session claims when the token is authentic, unexpired and carries
 * every required claim. Any failure yields null so callers never see crypto or
 * parsing details.
 */
export async function verifySessionToken(
  token: string,
  secret: string,
): Promise<SessionClaims | null> {
  try {
    const { payload } = await jwtVerify(token, keyFor(secret), { algorithms: [ALGORITHM] });
    const claims: Record<string, unknown> = { ...payload };
    const complete = REQUIRED_CLAIMS.every((key) => typeof claims[key] === 'string');
    if (!complete || claims['surface'] !== 'panel') return null;
    return {
      sub: String(claims['sub']),
      sid: String(claims['sid']),
      staffId: String(claims['staffId']),
      venueId: String(claims['venueId']),
      role: String(claims['role']),
      surface: 'panel',
    };
  } catch {
    return null;
  }
}
