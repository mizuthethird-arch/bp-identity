import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { z } from 'zod';

/** An IP address with an optional CIDR prefix, such as 10.0.0.0/8 or 2001:db8::/32. */
function isAddressOrCidr(entry: string): boolean {
  const [address, prefix, ...rest] = entry.split('/');
  if (address === undefined || rest.length > 0) return false;
  const version = isIP(address);
  if (version === 0) return false;
  if (prefix === undefined) return true;
  return /^\d+$/.test(prefix) && Number(prefix) <= (version === 4 ? 32 : 128);
}

/**
 * TRUST_PROXY is a hop count (how many reverse proxies sit in front of the app) or a
 * comma-separated list of IP addresses and CIDR ranges that are trusted to set X-Forwarded-For.
 * Express reads req.ip through it, so rate limits see the client, not the proxy.
 */
const trustProxy = z
  .string()
  .default('1')
  .transform((raw, ctx) => {
    const value = raw.trim();
    if (/^\d+$/.test(value)) return Number(value);
    const entries = value
      .split(',')
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0);
    if (entries.length === 0 || !entries.every(isAddressOrCidr)) {
      ctx.addIssue({
        code: 'custom',
        message: 'must be a hop count or a list of IP addresses or CIDR ranges',
      });
      return z.NEVER;
    }
    return entries;
  });

/** Comma-separated list, trimmed, with empty entries dropped. Used by CORS_ORIGINS and CSRF_ALLOWED_ORIGINS. */
const commaList = z
  .string()
  .default('')
  .transform((value) =>
    value
      .split(',')
      .map((entry) => entry.trim())
      .filter((entry) => entry.length > 0),
  );

const LOOPBACK_HOSTS: ReadonlyArray<string> = ['127.0.0.1', 'localhost'];
const LOOPBACK_OR_HTTPS_MESSAGE = 'must use https, or a loopback host for local tests';

/** Google's client secret and authorization codes travel to these URLs, so they must be https or loopback. */
function isSecureUrl(value: string): boolean {
  if (!URL.canParse(value)) return false;
  const url = new URL(value);
  return url.protocol === 'https:' || LOOPBACK_HOSTS.includes(url.hostname);
}

/** Boolean that accepts only the exact strings 'true' and 'false'. */
const strictBoolean = z
  .enum(['true', 'false'])
  .default('true')
  .transform((value) => value === 'true');

const signingKeySchema = z.object({
  kid: z.string().min(1),
  kty: z.literal('EC'),
  crv: z.literal('P-256'),
  x: z.string().min(1),
  y: z.string().min(1),
  d: z.string().min(1),
});

const signingKeyListSchema = z
  .array(signingKeySchema)
  .min(1)
  .superRefine((keys, ctx) => {
    const seen = new Set<string>();
    for (const key of keys) {
      if (seen.has(key.kid)) {
        ctx.addIssue({ code: 'custom', message: 'kid values must be unique' });
        return;
      }
      seen.add(key.kid);
    }
  });

/**
 * JWT_SIGNING_KEYS is a JSON string. Parse failures use a static message so that
 * JSON.parse's own error text (which can quote part of the input) never leaves this module.
 */
function isKeySet(value: unknown): value is { keys: unknown } {
  return typeof value === 'object' && value !== null && !Array.isArray(value) && 'keys' in value;
}

const signingKeysVariable = z
  .string()
  .transform((raw, ctx) => {
    try {
      const json: unknown = JSON.parse(raw);
      return isKeySet(json) ? json.keys : json;
    } catch {
      ctx.addIssue({ code: 'custom', message: 'must be a JSON array of EC P-256 JWK objects' });
      return z.NEVER;
    }
  })
  .pipe(signingKeyListSchema);

const envSchema = z
  .object({
    NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    LOG_LEVEL: z
      .enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'])
      .default('info'),
    CORS_ORIGINS: commaList,
    TRUST_PROXY: trustProxy,
    VALKEY_URL: z.url().optional(),
    DB_HOST: z.string().min(1),
    DB_PORT: z.coerce.number().int().min(1).max(65535).default(3306),
    DB_NAME: z.string().min(1),
    DB_USER: z.string().min(1),
    DB_PASSWORD: z.string().min(1),
    DB_CONNECTION_LIMIT: z.coerce.number().int().min(1).max(100).default(10),
    JWT_SIGNING_KEYS: signingKeysVariable,
    JWT_ACTIVE_KID: z.string().min(1),
    JWT_ISSUER: z.string().min(1).default('bar-praza-api'),
    JWT_AUDIENCE_STAFF: z.string().min(1).default('staff'),
    JWT_AUDIENCE_CUSTOMER: z.string().min(1).default('customer'),
    JWT_CLOCK_SKEW_SECONDS: z.coerce.number().int().min(0).max(120).default(30),
    STAFF_ACCESS_TTL_SECONDS: z.coerce.number().int().min(60).max(3600).default(900),
    STAFF_REFRESH_TTL_SECONDS: z.coerce.number().int().min(300).max(604800).default(43200),
    STAFF_REMEMBERED_REFRESH_TTL_SECONDS: z.coerce
      .number()
      .int()
      .min(300)
      .max(7776000)
      .default(604800),
    /** Where notify sends the account mails. */
    NOTIFY_URL: z.url().default('http://notify:3000'),
    /** Secret that keys the six-digit magic-link code hash. Never logged. */
    MAGIC_LINK_CODE_PEPPER: z.string().min(32),
    /** Secret that encrypts the TOTP secrets and keys the hash of the recovery codes. Never logged. */
    MFA_SECRET_KEY: z.string().min(32),
    /** Owners who may sign in without a second factor: emails or "@domain" entries. Only for demos and tests. */
    OWNER_FACTOR_EXEMPT: commaList,
    /** Base URL of the staff panel. Password-reset emails point here, and passkeys belong to its host. */
    PANEL_URL: z.url().default('http://127.0.0.1:5283'),
    /** Base URL of the customer app. Customer mails point here. */
    CUSTOMER_URL: z.url().default('http://127.0.0.1:5284'),
    /** Where customers answers the erasure of an account. */
    CUSTOMERS_URL: z.url().default('http://customers:3000'),
    COOKIE_SECURE: strictBoolean,
    COOKIE_NAME_PREFIX: z.enum(['', '__Host-']).optional(),
    CSRF_ALLOWED_ORIGINS: commaList,
    /** Service clients and their scopes, such as "scheduler=jobs.run,ops=exports.write". */
    SERVICE_CLIENT_SCOPES: commaList,
    /** Folder with one service_client_secret_<client> file per client (Docker secrets). */
    SERVICE_CLIENT_SECRETS_DIR: z.string().min(1).default('/run/secrets'),
    /** Venue of the audit entries that name none, such as a failed sign-in. */
    VENUE_ID: z.guid().default('11111111-1111-1111-1111-111111111111'),
    /** RabbitMQ for the outbox relay. Without it the outbox only fills up (tests). */
    RABBITMQ_URL: z.url().optional(),
    /** Whether old sessions, sign-in links and sign-in attempts are deleted once a day. */
    RETENTION: z.enum(['on', 'off']).default('off'),
    STAFF_NAME_RETENTION_YEARS: z.coerce.number().int().positive().default(4),
    SERVICE_TOKEN_TTL_SECONDS: z.coerce.number().int().min(60).max(3600).default(300),
    /** Google sign-in is on only when all three GOOGLE_* variables are set. */
    GOOGLE_ISSUER: z.url().refine(isSecureUrl, LOOPBACK_OR_HTTPS_MESSAGE).optional(),
    GOOGLE_CLIENT_ID: z.string().min(1).optional(),
    GOOGLE_CLIENT_SECRET: z.string().min(1).optional(),
    /** Sent with the code exchange when set. Must match the redirect URI registered with Google. */
    GOOGLE_REDIRECT_URI: z.url().refine(isSecureUrl, LOOPBACK_OR_HTTPS_MESSAGE).optional(),
  })
  .transform(({ JWT_SIGNING_KEYS, COOKIE_NAME_PREFIX, ...rest }) => ({
    ...rest,
    /** Parsed signing keys. The raw JSON string (which holds private `d` values) is not exposed. */
    signingKeys: JWT_SIGNING_KEYS,
    COOKIE_NAME_PREFIX:
      COOKIE_NAME_PREFIX ?? (rest.NODE_ENV === 'production' ? ('__Host-' as const) : ('' as const)),
  }))
  .superRefine((env, ctx) => {
    if (!env.signingKeys.some((key) => key.kid === env.JWT_ACTIVE_KID)) {
      ctx.addIssue({
        code: 'custom',
        message: 'must match a kid in JWT_SIGNING_KEYS',
        path: ['JWT_ACTIVE_KID'],
      });
    }
    if (env.JWT_AUDIENCE_CUSTOMER === env.JWT_AUDIENCE_STAFF) {
      ctx.addIssue({
        code: 'custom',
        message: 'must differ from JWT_AUDIENCE_STAFF',
        path: ['JWT_AUDIENCE_CUSTOMER'],
      });
    }
    const googleVariables = [env.GOOGLE_ISSUER, env.GOOGLE_CLIENT_ID, env.GOOGLE_CLIENT_SECRET];
    const googleSetCount = googleVariables.filter((value) => value !== undefined).length;
    if (googleSetCount > 0 && googleSetCount < googleVariables.length) {
      ctx.addIssue({
        code: 'custom',
        message: 'GOOGLE_ISSUER, GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET must be set together',
        path: ['GOOGLE_ISSUER'],
      });
    }
    if (env.NODE_ENV === 'production' && !env.COOKIE_SECURE) {
      ctx.addIssue({
        code: 'custom',
        message: 'must be true when NODE_ENV is production',
        path: ['COOKIE_SECURE'],
      });
    } else if (env.COOKIE_NAME_PREFIX === '__Host-' && !env.COOKIE_SECURE) {
      ctx.addIssue({
        code: 'custom',
        message: "the '__Host-' prefix requires COOKIE_SECURE=true",
        path: ['COOKIE_NAME_PREFIX'],
      });
    }
  });

export type Env = z.infer<typeof envSchema>;

export type EnvSource = Record<string, string | undefined>;

const FILE_VARIABLES = [
  'DB_PASSWORD',
  'JWT_SIGNING_KEYS',
  'JWT_ACTIVE_KID',
  'MAGIC_LINK_CODE_PEPPER',
  'MFA_SECRET_KEY',
  'GOOGLE_CLIENT_SECRET',
];

/** Reads <VAR>_FILE (Docker secrets) into <VAR> when <VAR> itself is not set. */
function withFileValues(source: EnvSource): EnvSource {
  const values = { ...source };
  for (const name of FILE_VARIABLES) {
    const path = source[`${name}_FILE`];
    if (path && values[name] === undefined) values[name] = readFileSync(path, 'utf8').trim();
  }
  return values;
}

/**
 * Validates configuration exactly once. The error lists only variable names and
 * failure kinds, never received values, so a secret can never reach a log.
 */
export function parseEnv(source: EnvSource = process.env): Env {
  const parsed = envSchema.safeParse(withFileValues(source));
  if (!parsed.success) {
    const summary = parsed.error.issues
      .map((issue) => {
        const path = issue.path.join('.');
        return issue.code === 'custom'
          ? `${path} (custom: ${issue.message})`
          : `${path} (${issue.code})`;
      })
      .join(', ');
    throw new Error(`Invalid environment configuration: ${summary}`);
  }
  return parsed.data;
}
