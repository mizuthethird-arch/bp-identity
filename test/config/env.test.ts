import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseEnv } from '../../src/config/env.js';

const signingKey = {
  kid: 'k1',
  kty: 'EC',
  crv: 'P-256',
  x: 'x-public-coordinate',
  y: 'y-public-coordinate',
  d: 'private-d-value-do-not-leak',
};

const validSource = {
  MAGIC_LINK_CODE_PEPPER: 'test-pepper-with-at-least-32-characters',
  MFA_SECRET_KEY: Buffer.alloc(32, 1).toString('base64url'),
  DB_HOST: 'db',
  DB_USER: 'app',
  DB_PASSWORD: 'super-secret-value',
  DB_NAME: 'dashboard',
  JWT_SIGNING_KEYS: JSON.stringify([signingKey]),
  JWT_ACTIVE_KID: 'k1',
};

function withKeys(keys: unknown[]): Record<string, string> {
  return { ...validSource, JWT_SIGNING_KEYS: JSON.stringify(keys) };
}

function errorMessageOf(run: () => unknown): string {
  try {
    run();
  } catch (error) {
    return error instanceof Error ? error.message : '';
  }
  throw new Error('expected parseEnv to throw');
}

describe('parseEnv', () => {
  it('boots without JWT_SECRET, which the schema no longer reads', () => {
    expect(() => parseEnv(validSource)).not.toThrow();
    expect(() => parseEnv({ ...validSource, JWT_SECRET: 'short' })).not.toThrow();
    expect(parseEnv(validSource)).not.toHaveProperty('JWT_SECRET');
  });

  it('boots from the .env.example variables once signing keys are generated', () => {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = privateKey.export({ format: 'jwk' });
    const kid = 'generated-1';
    const example = readFileSync(join(import.meta.dirname, '..', '..', '.env.example'), 'utf8');
    const source: Record<string, string> = {};
    for (const line of example.split('\n')) {
      if (line.trim() === '' || line.startsWith('#')) continue;
      const separator = line.indexOf('=');
      const name = line.slice(0, separator);
      if (!name.endsWith('_FILE')) source[name] = line.slice(separator + 1);
    }
    source.DB_PASSWORD = 'from-the-secret-file';
    source.MAGIC_LINK_CODE_PEPPER = 'p'.repeat(32);
    source.MFA_SECRET_KEY = 'm'.repeat(32);
    source.JWT_SIGNING_KEYS = JSON.stringify([{ ...jwk, kid }]);
    source.JWT_ACTIVE_KID = kid;

    const env = parseEnv(source);
    expect(env.JWT_ACTIVE_KID).toBe(kid);
    expect(env.signingKeys).toHaveLength(1);
  });

  it('.env.example no longer lists JWT_SECRET and names every staff session variable', () => {
    const example = readFileSync(join(import.meta.dirname, '..', '..', '.env.example'), 'utf8');
    const names = example
      .split('\n')
      .filter((line) => line.includes('=') && !line.startsWith('#'))
      .map((line) => line.slice(0, line.indexOf('=')));
    expect(names).not.toContain('JWT_SECRET');
    for (const name of [
      'JWT_SIGNING_KEYS_FILE',
      'JWT_ACTIVE_KID_FILE',
      'PANEL_URL',
      'COOKIE_SECURE',
      'COOKIE_NAME_PREFIX',
      'CSRF_ALLOWED_ORIGINS',
    ]) {
      expect(names).toContain(name);
    }
  });

  it('applies defaults for optional variables', () => {
    const env = parseEnv(validSource);
    expect(env.NODE_ENV).toBe('development');
    expect(env.PORT).toBe(3000);
    expect(env.LOG_LEVEL).toBe('info');
    expect(env.DB_PORT).toBe(3306);
    expect(env.DB_CONNECTION_LIMIT).toBe(10);
    expect(env.CORS_ORIGINS).toEqual([]);
  });

  it('coerces numeric strings and splits CORS origins', () => {
    const env = parseEnv({
      ...validSource,
      PORT: '8080',
      DB_PORT: '3307',
      CORS_ORIGINS: 'https://a.example, https://b.example ,',
    });
    expect(env.PORT).toBe(8080);
    expect(env.DB_PORT).toBe(3307);
    expect(env.CORS_ORIGINS).toEqual(['https://a.example', 'https://b.example']);
  });

  it('fails fast when a required variable is missing and names only the key', () => {
    const { DB_HOST: _omit, ...rest } = validSource;
    expect(() => parseEnv(rest)).toThrow(/DB_HOST/);
  });

  it('never echoes the secret value in the error message', () => {
    try {
      parseEnv({ ...validSource, DB_PORT: 'not-a-number', DB_PASSWORD: '' });
      expect.fail('expected parseEnv to throw');
    } catch (error) {
      const message = error instanceof Error ? error.message : '';
      expect(message).toContain('DB_PASSWORD');
      expect(message).not.toContain('super-secret-value');
    }
  });

  it('rejects an out-of-range port', () => {
    expect(() => parseEnv({ ...validSource, PORT: '70000' })).toThrow(/PORT/);
  });

  it('rejects an unknown NODE_ENV value', () => {
    expect(() => parseEnv({ ...validSource, NODE_ENV: 'staging' })).toThrow(/NODE_ENV/);
  });

  describe('JWT and staff session configuration', () => {
    it('requires JWT_SIGNING_KEYS and JWT_ACTIVE_KID', () => {
      const { JWT_SIGNING_KEYS: _keys, ...noKeys } = validSource;
      expect(() => parseEnv(noKeys)).toThrow(/JWT_SIGNING_KEYS/);
      const { JWT_ACTIVE_KID: _kid, ...noKid } = validSource;
      expect(() => parseEnv(noKid)).toThrow(/JWT_ACTIVE_KID/);
    });

    it('parses the signing keys into a signingKeys list', () => {
      const env = parseEnv(validSource);
      expect(env.signingKeys).toEqual([signingKey]);
      expect(env.JWT_ACTIVE_KID).toBe('k1');
    });

    it('sends the account mails to notify by default', () => {
      expect(parseEnv(validSource).NOTIFY_URL).toBe('http://notify:3000');
    });

    describe('TRUST_PROXY', () => {
      it('defaults to one proxy hop', () => {
        expect(parseEnv(validSource).TRUST_PROXY).toBe(1);
      });

      it('accepts a hop count, including zero for no proxy', () => {
        expect(parseEnv({ ...validSource, TRUST_PROXY: '2' }).TRUST_PROXY).toBe(2);
        expect(parseEnv({ ...validSource, TRUST_PROXY: '0' }).TRUST_PROXY).toBe(0);
      });

      it('accepts a list of IP addresses and CIDR ranges, trimmed', () => {
        const env = parseEnv({
          ...validSource,
          TRUST_PROXY: ' 10.0.0.0/8 , 192.168.1.1,2001:db8::/32 ,',
        });
        expect(env.TRUST_PROXY).toEqual(['10.0.0.0/8', '192.168.1.1', '2001:db8::/32']);
      });

      it('rejects anything that is neither a hop count nor a list of addresses', () => {
        for (const value of [
          'yes',
          '-1',
          '1.5',
          'not-an-ip',
          '10.0.0.0/33',
          '2001:db8::/129',
          ' , ',
        ]) {
          expect(() => parseEnv({ ...validSource, TRUST_PROXY: value })).toThrow(/TRUST_PROXY/);
        }
      });

      it('rejects a CIDR with a non-numeric prefix or a second slash', () => {
        expect(() => parseEnv({ ...validSource, TRUST_PROXY: '10.0.0.0/x' })).toThrow(
          /TRUST_PROXY/,
        );
        expect(() => parseEnv({ ...validSource, TRUST_PROXY: '10.0.0.0/8/8' })).toThrow(
          /TRUST_PROXY/,
        );
      });
    });

    it('rejects a NOTIFY_URL that is not a web address', () => {
      expect(() => parseEnv({ ...validSource, NOTIFY_URL: 'notify' })).toThrow(/NOTIFY_URL/);
    });

    it('applies defaults for JWT, staff TTL and cookie variables', () => {
      const env = parseEnv(validSource);
      expect(env.JWT_ISSUER).toBe('bar-praza-api');
      expect(env.JWT_AUDIENCE_STAFF).toBe('staff');
      expect(env.JWT_AUDIENCE_CUSTOMER).toBe('customer');
      expect(env.CUSTOMER_URL).toBe('http://127.0.0.1:5284');
      expect(env.JWT_CLOCK_SKEW_SECONDS).toBe(30);
      expect(env.STAFF_ACCESS_TTL_SECONDS).toBe(900);
      expect(env.STAFF_REFRESH_TTL_SECONDS).toBe(43200);
      expect(env.STAFF_REMEMBERED_REFRESH_TTL_SECONDS).toBe(604800);
      expect(env.COOKIE_SECURE).toBe(true);
      expect(env.COOKIE_NAME_PREFIX).toBe('');
      expect(env.CSRF_ALLOWED_ORIGINS).toEqual([]);
    });

    it('rejects a customer audience equal to the staff audience', () => {
      expect(() =>
        parseEnv({ ...validSource, JWT_AUDIENCE_STAFF: 'shared', JWT_AUDIENCE_CUSTOMER: 'shared' }),
      ).toThrow(/JWT_AUDIENCE_CUSTOMER/);
    });

    it('defaults COOKIE_NAME_PREFIX to __Host- in production', () => {
      const env = parseEnv({ ...validSource, NODE_ENV: 'production' });
      expect(env.COOKIE_NAME_PREFIX).toBe('__Host-');
    });

    it('parses overridden JWT, TTL and cookie values', () => {
      const env = parseEnv({
        ...validSource,
        JWT_ISSUER: 'issuer-x',
        JWT_AUDIENCE_STAFF: 'staff-x',
        JWT_CLOCK_SKEW_SECONDS: '0',
        STAFF_ACCESS_TTL_SECONDS: '60',
        STAFF_REFRESH_TTL_SECONDS: '300',
        STAFF_REMEMBERED_REFRESH_TTL_SECONDS: '7776000',
        COOKIE_NAME_PREFIX: '__Host-',
        CSRF_ALLOWED_ORIGINS: 'https://a.example, https://b.example ,',
      });
      expect(env.COOKIE_NAME_PREFIX).toBe('__Host-');
      expect(env.COOKIE_SECURE).toBe(true);
      expect(env.JWT_ISSUER).toBe('issuer-x');
      expect(env.JWT_AUDIENCE_STAFF).toBe('staff-x');
      expect(env.JWT_CLOCK_SKEW_SECONDS).toBe(0);
      expect(env.STAFF_ACCESS_TTL_SECONDS).toBe(60);
      expect(env.STAFF_REFRESH_TTL_SECONDS).toBe(300);
      expect(env.STAFF_REMEMBERED_REFRESH_TTL_SECONDS).toBe(7776000);
    });

    it('rejects out-of-range TTL and clock skew values', () => {
      expect(() => parseEnv({ ...validSource, JWT_CLOCK_SKEW_SECONDS: '121' })).toThrow(
        /JWT_CLOCK_SKEW_SECONDS/,
      );
      expect(() => parseEnv({ ...validSource, STAFF_ACCESS_TTL_SECONDS: '59' })).toThrow(
        /STAFF_ACCESS_TTL_SECONDS/,
      );
      expect(() => parseEnv({ ...validSource, STAFF_ACCESS_TTL_SECONDS: '3601' })).toThrow(
        /STAFF_ACCESS_TTL_SECONDS/,
      );
      expect(() => parseEnv({ ...validSource, STAFF_REFRESH_TTL_SECONDS: '299' })).toThrow(
        /STAFF_REFRESH_TTL_SECONDS/,
      );
      expect(() =>
        parseEnv({ ...validSource, STAFF_REMEMBERED_REFRESH_TTL_SECONDS: '7776001' }),
      ).toThrow(/STAFF_REMEMBERED_REFRESH_TTL_SECONDS/);
    });

    it('rejects a non-integer TTL', () => {
      expect(() => parseEnv({ ...validSource, STAFF_ACCESS_TTL_SECONDS: '900.5' })).toThrow(
        /STAFF_ACCESS_TTL_SECONDS/,
      );
    });

    it('rejects an invalid JWK entry', () => {
      const missingD = { ...signingKey, d: undefined };
      expect(() => parseEnv(withKeys([missingD]))).toThrow(/JWT_SIGNING_KEYS/);
      expect(() => parseEnv(withKeys([{ ...signingKey, kty: 'RSA' }]))).toThrow(/JWT_SIGNING_KEYS/);
      expect(() => parseEnv(withKeys([{ ...signingKey, crv: 'P-384' }]))).toThrow(
        /JWT_SIGNING_KEYS/,
      );
      expect(() => parseEnv(withKeys([]))).toThrow(/JWT_SIGNING_KEYS/);
    });

    it('rejects JWT_SIGNING_KEYS that is not valid JSON', () => {
      expect(() => parseEnv({ ...validSource, JWT_SIGNING_KEYS: '[{"kid":' })).toThrow(
        /JWT_SIGNING_KEYS/,
      );
    });

    it('rejects duplicate kid values', () => {
      expect(() =>
        parseEnv(withKeys([signingKey, { ...signingKey, x: 'other-x', y: 'other-y' }])),
      ).toThrow(/JWT_SIGNING_KEYS/);
    });

    it('rejects an active kid that is not in the key list', () => {
      expect(() => parseEnv({ ...validSource, JWT_ACTIVE_KID: 'missing' })).toThrow(
        /JWT_ACTIVE_KID/,
      );
    });

    it('never echoes key material or secrets in error messages', () => {
      const secretD = 'private-d-value-do-not-leak-2';
      const messages = [
        errorMessageOf(() =>
          parseEnv({
            ...validSource,
            JWT_SIGNING_KEYS: `[{"kid":"k1","d":"${secretD}"`,
          }),
        ),
        errorMessageOf(() => parseEnv(withKeys([{ ...signingKey, d: secretD, kty: 'RSA' }]))),
        errorMessageOf(() =>
          parseEnv({
            ...validSource,
            JWT_ACTIVE_KID: 'missing',
            DB_PASSWORD: 'super-secret-value',
          }),
        ),
      ];
      for (const message of messages) {
        expect(message).not.toContain(secretD);
        expect(message).not.toContain(signingKey.x);
        expect(message).not.toContain('super-secret-value');
        expect(message).toContain('JWT_');
      }
    });

    it('rejects COOKIE_SECURE=false in production and names only COOKIE_SECURE', () => {
      const message = errorMessageOf(() =>
        parseEnv({ ...validSource, NODE_ENV: 'production', COOKIE_SECURE: 'false' }),
      );
      expect(message).toContain('COOKIE_SECURE');
      expect(message).not.toContain('COOKIE_NAME_PREFIX');
      expect(message).not.toContain('super-secret-value');
    });

    it('accepts COOKIE_SECURE=false outside production', () => {
      const env = parseEnv({ ...validSource, COOKIE_SECURE: 'false' });
      expect(env.COOKIE_SECURE).toBe(false);
    });

    it('rejects a __Host- prefix without COOKIE_SECURE', () => {
      const message = errorMessageOf(() =>
        parseEnv({ ...validSource, COOKIE_NAME_PREFIX: '__Host-', COOKIE_SECURE: 'false' }),
      );
      expect(message).toContain('COOKIE_NAME_PREFIX');
    });

    it('accepts only the booleans true and false for COOKIE_SECURE', () => {
      for (const value of ['1', '0', 'yes', 'TRUE', '']) {
        expect(() => parseEnv({ ...validSource, COOKIE_SECURE: value })).toThrow(/COOKIE_SECURE/);
      }
      expect(parseEnv({ ...validSource, COOKIE_SECURE: 'true' }).COOKIE_SECURE).toBe(true);
    });

    it('accepts only the enum values for COOKIE_NAME_PREFIX', () => {
      expect(() => parseEnv({ ...validSource, COOKIE_NAME_PREFIX: '__host-' })).toThrow(
        /COOKIE_NAME_PREFIX/,
      );
      expect(() => parseEnv({ ...validSource, COOKIE_NAME_PREFIX: 'bp_' })).toThrow(
        /COOKIE_NAME_PREFIX/,
      );
    });

    it('splits CSRF_ALLOWED_ORIGINS like CORS_ORIGINS', () => {
      const env = parseEnv({
        ...validSource,
        CSRF_ALLOWED_ORIGINS: ' https://a.example ,, https://b.example',
      });
      expect(env.CSRF_ALLOWED_ORIGINS).toEqual(['https://a.example', 'https://b.example']);
    });
  });
});

describe('T037 VALKEY_URL', () => {
  it('is optional, so a single instance keeps its limits in memory', () => {
    expect(parseEnv(validSource).VALKEY_URL).toBeUndefined();
  });

  it('reads a redis URL', () => {
    expect(parseEnv({ ...validSource, VALKEY_URL: 'redis://valkey:6379' }).VALKEY_URL).toBe(
      'redis://valkey:6379',
    );
  });

  it('rejects a value that is not a URL', () => {
    expect(() => parseEnv({ ...validSource, VALKEY_URL: 'valkey' })).toThrow();
  });
});

describe('Docker secret files', () => {
  const dir = mkdtempSync(join(tmpdir(), 'identity-env-'));
  const file = (name: string, value: string): string => {
    writeFileSync(join(dir, name), `${value}\n`);
    return join(dir, name);
  };

  it('reads the secrets from <VAR>_FILE and accepts the {"keys": [...]} JWK set of make secrets', () => {
    const {
      DB_PASSWORD: _p,
      JWT_SIGNING_KEYS: _k,
      JWT_ACTIVE_KID: _a,
      MAGIC_LINK_CODE_PEPPER: _m,
      MFA_SECRET_KEY: _f,
      ...rest
    } = validSource;
    const env = parseEnv({
      ...rest,
      DB_PASSWORD_FILE: file('db', 'from-file'),
      JWT_SIGNING_KEYS_FILE: file('keys', JSON.stringify({ keys: [signingKey] })),
      JWT_ACTIVE_KID_FILE: file('kid', 'k1'),
      MAGIC_LINK_CODE_PEPPER_FILE: file('pepper', 'p'.repeat(32)),
      MFA_SECRET_KEY_FILE: file('mfa', 'm'.repeat(32)),
    });
    expect(env.DB_PASSWORD).toBe('from-file');
    expect(env.signingKeys).toHaveLength(1);
    expect(env.JWT_ACTIVE_KID).toBe('k1');
  });

  it('keeps a variable that is set directly over its file', () => {
    const env = parseEnv({ ...validSource, DB_PASSWORD_FILE: join(dir, 'missing') });
    expect(env.DB_PASSWORD).toBe('super-secret-value');
  });
});

describe('parseEnv, Google sign-in', () => {
  const google = {
    GOOGLE_ISSUER: 'https://accounts.google.com',
    GOOGLE_CLIENT_ID: 'client.apps.example',
    GOOGLE_CLIENT_SECRET: 'google-client-secret',
  };

  it('leaves Google sign-in off when none of its variables is set', () => {
    const env = parseEnv(validSource);
    expect(env.GOOGLE_ISSUER).toBeUndefined();
    expect(env.GOOGLE_CLIENT_ID).toBeUndefined();
    expect(env.GOOGLE_CLIENT_SECRET).toBeUndefined();
  });

  it('accepts all three variables together', () => {
    const env = parseEnv({ ...validSource, ...google });
    expect(env.GOOGLE_ISSUER).toBe('https://accounts.google.com');
    expect(env.GOOGLE_CLIENT_ID).toBe('client.apps.example');
  });

  it('reads the client secret from GOOGLE_CLIENT_SECRET_FILE when the value is not set', () => {
    const dir = mkdtempSync(join(tmpdir(), 'google-secret-'));
    const file = join(dir, 'google_client_secret');
    writeFileSync(file, 'secret-from-file\n');
    const env = parseEnv({
      ...validSource,
      ...google,
      GOOGLE_CLIENT_SECRET: undefined,
      GOOGLE_CLIENT_SECRET_FILE: file,
    });
    expect(env.GOOGLE_CLIENT_SECRET).toBe('secret-from-file');
  });

  it('rejects a partial Google configuration and names the variable that is set', () => {
    const { GOOGLE_CLIENT_SECRET: _secret, ...partial } = google;
    expect(() => parseEnv({ ...validSource, ...partial })).toThrow(/GOOGLE_ISSUER.*together/);
  });

  it('rejects a plain http issuer that is not a loopback host', () => {
    expect(() =>
      parseEnv({ ...validSource, ...google, GOOGLE_ISSUER: 'http://accounts.example.test' }),
    ).toThrow(/GOOGLE_ISSUER/);
  });

  it('accepts an http loopback issuer for local tests', () => {
    const env = parseEnv({ ...validSource, ...google, GOOGLE_ISSUER: 'http://127.0.0.1:9000' });
    expect(env.GOOGLE_ISSUER).toBe('http://127.0.0.1:9000');
  });

  it('rejects an issuer that is not a URL', () => {
    expect(() => parseEnv({ ...validSource, ...google, GOOGLE_ISSUER: 'accounts' })).toThrow(
      /GOOGLE_ISSUER/,
    );
  });
});

describe('STAFF_NAME_RETENTION_YEARS', () => {
  it('is 4 years by default and can be changed', () => {
    expect(parseEnv(validSource).STAFF_NAME_RETENTION_YEARS).toBe(4);
    const env = parseEnv({ ...validSource, STAFF_NAME_RETENTION_YEARS: '1' });
    expect(env.STAFF_NAME_RETENTION_YEARS).toBe(1);
  });

  it.each(['0', '-1', '1.5', 'four'])('refuses %s', (value) => {
    expect(() => parseEnv({ ...validSource, STAFF_NAME_RETENTION_YEARS: value })).toThrow(
      /STAFF_NAME_RETENTION_YEARS/,
    );
  });
});
