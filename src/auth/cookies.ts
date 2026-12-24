export type CookieKind =
  | 'staff_access'
  | 'staff_refresh'
  | 'staff_factor'
  | 'customer_access'
  | 'customer_refresh'
  | 'csrf'
  | 'device';

export interface CookieSpec {
  name: string;
  path: string;
  maxAgeSeconds: number;
  httpOnly: boolean;
  sameSite: 'strict' | 'lax';
  secure: boolean;
}

export interface CookieConfig {
  prefix: '' | '__Host-';
  secure: boolean;
}

const DEFAULT_MAX_AGE_SECONDS = 43200;
const ACCESS_DEFAULT_MAX_AGE_SECONDS = 900;
const STAFF_REFRESH_PATH = '/api/v1/staff/auth';
/** How long a person has for the second step of the sign-in. */
export const FACTOR_STEP_SECONDS = 600;
const CUSTOMER_REFRESH_PATH = '/api/v1/auth';
/** Remembered-device cookie lifetime: 30 days, matching the blueprint's sliding idle expiry. */
export const DEVICE_COOKIE_MAX_AGE_SECONDS = 2592000;

/**
 * Builds the attributes for one auth cookie. Throws when a `__Host-` prefix would be
 * combined with a cookie that is not `Secure`. The refresh cookies have a non-root path and never take the prefix.
 */
export function cookieSpec(
  kind: CookieKind,
  config: CookieConfig,
  opts?: { maxAgeSeconds?: number },
): CookieSpec {
  if (kind === 'device') {
    return deviceCookieSpec(config);
  }

  const { prefix, secure } = config;
  let spec: CookieSpec;

  switch (kind) {
    case 'staff_access':
      spec = {
        name: `${prefix}bp_s_at`,
        path: '/',
        maxAgeSeconds: opts?.maxAgeSeconds ?? ACCESS_DEFAULT_MAX_AGE_SECONDS,
        httpOnly: true,
        sameSite: 'lax',
        secure,
      };
      break;
    case 'staff_refresh':
      if (opts?.maxAgeSeconds === undefined) {
        throw new Error('staff_refresh cookie requires maxAgeSeconds');
      }
      spec = {
        name: 'bp_s_rt',
        path: STAFF_REFRESH_PATH,
        maxAgeSeconds: opts.maxAgeSeconds,
        httpOnly: true,
        sameSite: 'strict',
        secure,
      };
      break;
    case 'staff_factor':
      spec = {
        name: 'bp_s_2fa',
        path: STAFF_REFRESH_PATH,
        maxAgeSeconds: FACTOR_STEP_SECONDS,
        httpOnly: true,
        sameSite: 'strict',
        secure,
      };
      break;
    case 'customer_access':
      spec = {
        name: `${prefix}bp_c_at`,
        path: '/',
        maxAgeSeconds: opts?.maxAgeSeconds ?? ACCESS_DEFAULT_MAX_AGE_SECONDS,
        httpOnly: true,
        sameSite: 'lax',
        secure,
      };
      break;
    case 'customer_refresh':
      if (opts?.maxAgeSeconds === undefined) {
        throw new Error('customer_refresh cookie requires maxAgeSeconds');
      }
      spec = {
        name: 'bp_c_rt',
        path: CUSTOMER_REFRESH_PATH,
        maxAgeSeconds: opts.maxAgeSeconds,
        httpOnly: true,
        sameSite: 'strict',
        secure,
      };
      break;
    case 'csrf':
      spec = {
        name: `${prefix}bp_csrf`,
        path: '/',
        maxAgeSeconds: opts?.maxAgeSeconds ?? DEFAULT_MAX_AGE_SECONDS,
        httpOnly: false,
        sameSite: 'strict',
        secure,
      };
      break;
  }

  if (prefix === '__Host-' && !spec.secure) {
    throw new Error('__Host- cookies must be Secure');
  }

  return spec;
}

/**
 * The remembered-device cookie. Its path is /api/v1, which is wider than the
 * refresh cookie's so the console device endpoints can read it too. It can never
 * use the `__Host-` prefix (that needs Path=/), so it takes `__Secure-` only when
 * Secure is on. Over plain HTTP in local dev the name is bare, as the spec requires.
 */
function deviceCookieSpec(config: CookieConfig): CookieSpec {
  return {
    name: config.secure ? '__Secure-bp_dev' : 'bp_dev',
    path: '/api/v1',
    maxAgeSeconds: DEVICE_COOKIE_MAX_AGE_SECONDS,
    httpOnly: true,
    sameSite: 'strict',
    secure: config.secure,
  };
}

/** Serializes a Set-Cookie header value. Domain is never set. */
export function serializeCookie(spec: CookieSpec, value: string): string {
  return buildHeader(spec, value, Math.trunc(spec.maxAgeSeconds));
}

/** Set-Cookie value that expires the cookie: same name, Path and flags, Max-Age=0, empty value. */
export function clearCookieHeader(spec: CookieSpec): string {
  return buildHeader(spec, '', 0);
}

function buildHeader(spec: CookieSpec, value: string, maxAge: number): string {
  const parts = [`${spec.name}=${value}`, `Path=${spec.path}`, `Max-Age=${String(maxAge)}`];
  if (spec.httpOnly) {
    parts.push('HttpOnly');
  }
  if (spec.secure) {
    parts.push('Secure');
  }
  parts.push(`SameSite=${spec.sameSite === 'strict' ? 'Strict' : 'Lax'}`);
  return parts.join('; ');
}
