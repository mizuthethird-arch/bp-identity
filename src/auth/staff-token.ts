import { decodeProtectedHeader, importJWK, jwtVerify, SignJWT, type JWK } from 'jose';

const ALGORITHM = 'ES256';
const AMR_VALUES: ReadonlyArray<StaffAccessClaims['amr']> = [
  'password',
  'google',
  'pin',
  'magic_link',
  'passkey',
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
  /** session id (sessions.id) */
  sid: string;
  /** staff_member id */
  stf: string;
  /** venue id */
  vid: string;
  /** role name (informational only; permissions are NOT in the token) */
  rol: string;
  /** device id, optional */
  dev?: string;
  amr: 'password' | 'google' | 'pin' | 'magic_link' | 'passkey';
  /** Read by other services. See staffAccessClaims(). */
  venue_id?: string;
  role?: string;
  permissions?: string[];
  name?: string;
  device_name?: string;
}

function findKey(keys: ReadonlyArray<SigningKey>, kid: string): SigningKey | undefined {
  return keys.find((key) => key.kid === kid);
}

export interface CustomerAccessClaims {
  /** user id */
  sub: string;
  /** session id (sessions.id) */
  sid: string;
}

async function signClaims(
  claims: Record<string, unknown>,
  config: StaffTokenConfig,
  ttlSeconds: number,
  now: Date,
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
    .setAudience(config.audience)
    .setIssuedAt(iat)
    .setNotBefore(iat)
    .setExpirationTime(iat + ttlSeconds)
    .sign(privateKey);
}

/** The verified payload when the token is authentic, unexpired and for this config's audience. */
async function verifyClaims(
  token: string,
  config: StaffTokenConfig,
  now: Date,
): Promise<Record<string, unknown> | null> {
  try {
    const header = decodeProtectedHeader(token);
    if (header.alg !== ALGORITHM || typeof header.kid !== 'string') return null;
    const key = findKey(config.keys, header.kid);
    if (!key) return null;

    const publicKey = await importJWK(key.publicJwk, ALGORITHM);
    const { payload } = await jwtVerify(token, publicKey, {
      algorithms: [ALGORITHM],
      issuer: config.issuer,
      audience: config.audience,
      clockTolerance: config.clockSkewSeconds,
      currentDate: now,
    });
    return { ...payload };
  } catch {
    return null;
  }
}

export function signStaffAccessToken(
  claims: StaffAccessClaims,
  config: StaffTokenConfig,
  ttlSeconds: number,
  now: Date = new Date(),
): Promise<string> {
  return signClaims({ ...claims }, config, ttlSeconds, now);
}

export function signCustomerAccessToken(
  claims: CustomerAccessClaims,
  config: StaffTokenConfig,
  ttlSeconds: number,
  now: Date = new Date(),
): Promise<string> {
  return signClaims({ ...claims }, config, ttlSeconds, now);
}

/** Signs the access token of a paired TV. It names no person or session and can only read the display. */
export function signDisplayToken(
  device: { id: string; venueId: string },
  config: StaffTokenConfig,
  ttlSeconds: number,
): Promise<string> {
  const claims = {
    sub: device.id,
    dev: device.id,
    vid: device.venueId,
    venue_id: device.venueId,
    rol: 'display',
    role: 'display',
    permissions: ['display.view'],
  };
  return signClaims(claims, config, ttlSeconds, new Date());
}

const PIN_CONFIRMATION_SECONDS = 120;

/** Signs the proof that this staff member just typed their PIN. Other services require it on sensitive changes. */
export function signPinConfirmation(
  claims: { stf: string; sid: string },
  config: StaffTokenConfig,
  now: Date = new Date(),
): Promise<string> {
  return signClaims(
    { ...claims },
    { ...config, audience: 'pin-confirmation' },
    PIN_CONFIRMATION_SECONDS,
    now,
  );
}

/** True when the token proves that this staff member typed their PIN in the last two minutes. */
export async function isPinConfirmedBy(
  token: string,
  staffId: string,
  config: StaffTokenConfig,
  now: Date = new Date(),
): Promise<boolean> {
  const claims = await verifyClaims(token, { ...config, audience: 'pin-confirmation' }, now);
  return claims?.['stf'] === staffId;
}

/** A person who passed the first step of the sign-in and owes the second one. */
export interface FactorStepClaims {
  /** user id */
  sub: string;
  /** staff_member id */
  stf: string;
  /** How the first step was passed. */
  amr: StaffAccessClaims['amr'];
  /** Whether the device is remembered once the person is in. */
  rem: boolean;
}

const FACTOR_AUDIENCE = 'staff-factor';

/** Signs the proof of the first step. Its own audience keeps it from opening any other route. */
export function signFactorStep(
  claims: FactorStepClaims,
  config: StaffTokenConfig,
  ttlSeconds: number,
): Promise<string> {
  return signClaims(
    { ...claims },
    { ...config, audience: FACTOR_AUDIENCE },
    ttlSeconds,
    new Date(),
  );
}

export async function verifyFactorStep(
  token: string,
  config: StaffTokenConfig,
): Promise<FactorStepClaims | null> {
  const claims = await verifyClaims(token, { ...config, audience: FACTOR_AUDIENCE }, new Date());
  if (claims === null) return null;
  return {
    sub: String(claims['sub']),
    stf: String(claims['stf']),
    amr: claims['amr'] as FactorStepClaims['amr'],
    rem: claims['rem'] === true,
  };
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
  const claims = await verifyClaims(token, config, now);
  if (claims === null) return null;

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
}

/** The customer claims when the token is authentic and for this config's (customer) audience. */
export async function verifyCustomerAccessToken(
  token: string,
  config: StaffTokenConfig,
  now: Date = new Date(),
): Promise<CustomerAccessClaims | null> {
  const claims = await verifyClaims(token, config, now);
  if (claims === null) return null;
  if (!isNonEmptyString(claims['sub']) || !isNonEmptyString(claims['sid'])) return null;
  return { sub: claims['sub'], sid: claims['sid'] };
}

/** The client and scopes of a service token that is authentic, unexpired and for this config's (service) audience. */
export async function verifyServiceAccessToken(
  token: string,
  config: StaffTokenConfig,
  now: Date = new Date(),
): Promise<{ clientId: string; scopes: string[] } | null> {
  const claims = await verifyClaims(token, config, now);
  if (claims === null || !isNonEmptyString(claims['sub']) || typeof claims['scope'] !== 'string')
    return null;
  return { clientId: claims['sub'], scopes: claims['scope'].split(' ') };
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
