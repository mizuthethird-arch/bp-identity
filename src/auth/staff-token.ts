import { decodeProtectedHeader, importJWK, jwtVerify, SignJWT, type JWK } from 'jose';

const ALGORITHM = 'ES256';
const AUDIENCE = 'staff';
const AMR_VALUES: ReadonlyArray<StaffAccessClaims['amr']> = [
  'password',
  'google',
  'pin',
  'magic_link',
];
const PRIVATE_MEMBERS: ReadonlyArray<string> = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

export interface SigningKey {
  kid: string;
  privateJwk: JWK;
  /** Must not contain the private member `d`. */
  publicJwk: JWK;
}

export interface StaffTokenConfig {
  keys: ReadonlyArray<SigningKey>;
  activeKid: string;
  issuer: string;
  audience: string;
  clockSkewSeconds: number;
}

export interface StaffAccessClaims {
  /** user id */
  sub: string;
  /** session id (identity_sessions.id) */
  sid: string;
  /** staff_member id */
  stf: string;
  /** venue id */
  vid: string;
  /** role name (informational only; permissions are NOT in the token) */
  rol: string;
  /** device id, optional */
  dev?: string;
  amr: 'password' | 'google' | 'pin' | 'magic_link';
}

function findKey(keys: ReadonlyArray<SigningKey>, kid: string): SigningKey | undefined {
  return keys.find((key) => key.kid === kid);
}

export async function signStaffAccessToken(
  claims: StaffAccessClaims,
  config: StaffTokenConfig,
  ttlSeconds: number,
  now: Date = new Date(),
): Promise<string> {
  const signing = findKey(config.keys, config.activeKid);
  if (!signing) {
    throw new Error(`Active signing key "${config.activeKid}" is not present in keys`);
  }
  const privateKey = await importJWK(signing.privateJwk, ALGORITHM);
  const iat = Math.floor(now.getTime() / 1000);
  return new SignJWT({ ...claims })
    .setProtectedHeader({ alg: ALGORITHM, kid: config.activeKid, typ: 'JWT' })
    .setIssuer(config.issuer)
    .setAudience(AUDIENCE)
    .setIssuedAt(iat)
    .setNotBefore(iat)
    .setExpirationTime(iat + ttlSeconds)
    .sign(privateKey);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

/**
 * Returns the staff claims when the token is authentic, within its validity
 * window and carries every required claim. Any failure yields null.
 */
export async function verifyStaffAccessToken(
  token: string,
  config: StaffTokenConfig,
  now: Date = new Date(),
): Promise<StaffAccessClaims | null> {
  try {
    const header = decodeProtectedHeader(token);
    if (header.alg !== ALGORITHM || typeof header.kid !== 'string') return null;
    const key = findKey(config.keys, header.kid);
    if (!key) return null;

    const publicKey = await importJWK(key.publicJwk, ALGORITHM);
    const { payload } = await jwtVerify(token, publicKey, {
      algorithms: [ALGORITHM],
      issuer: config.issuer,
      audience: AUDIENCE,
      clockTolerance: config.clockSkewSeconds,
      currentDate: now,
    });

    const claims: Record<string, unknown> = { ...payload };
    const required = ['sub', 'sid', 'stf', 'vid', 'rol'] as const;
    if (!required.every((name) => isNonEmptyString(claims[name]))) return null;
    if (claims['dev'] !== undefined && typeof claims['dev'] !== 'string') return null;
    const amr = claims['amr'];
    if (!AMR_VALUES.some((value) => value === amr)) return null;

    const result: StaffAccessClaims = {
      sub: String(claims['sub']),
      sid: String(claims['sid']),
      stf: String(claims['stf']),
      vid: String(claims['vid']),
      rol: String(claims['rol']),
      amr: amr as StaffAccessClaims['amr'],
    };
    if (typeof claims['dev'] === 'string') result.dev = claims['dev'];
    return result;
  } catch {
    return null;
  }
}

/** Public JWK set for publishing. Keys carry their kid; private members are stripped defensively. */
export function publicJwks(config: StaffTokenConfig): { keys: JWK[] } {
  return {
    keys: config.keys.map((key) => {
      const copy: Record<string, unknown> = {};
      for (const [member, value] of Object.entries(key.publicJwk)) {
        if (!PRIVATE_MEMBERS.includes(member)) copy[member] = value;
      }
      copy['kid'] = key.kid;
      return copy;
    }),
  };
}
