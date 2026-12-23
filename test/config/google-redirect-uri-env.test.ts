import { readFileSync } from 'node:fs';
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

const google = {
  GOOGLE_ISSUER: 'https://accounts.google.com',
  GOOGLE_CLIENT_ID: 'client.apps.example',
  GOOGLE_CLIENT_SECRET: 'google-client-secret',
};

const REDIRECT_URI = 'https://identity.barpraza.test/api/v1/auth/google/callback';

describe('parseEnv, GOOGLE_REDIRECT_URI', () => {
  it('is optional and stays unset when the variable is absent', () => {
    expect(parseEnv({ ...validSource, ...google }).GOOGLE_REDIRECT_URI).toBeUndefined();
  });

  it('accepts an https redirect URI', () => {
    const env = parseEnv({ ...validSource, ...google, GOOGLE_REDIRECT_URI: REDIRECT_URI });
    expect(env.GOOGLE_REDIRECT_URI).toBe(REDIRECT_URI);
  });

  it('accepts an http loopback redirect URI for local tests', () => {
    const env = parseEnv({
      ...validSource,
      ...google,
      GOOGLE_REDIRECT_URI: 'http://127.0.0.1:5283/api/v1/auth/google/callback',
    });
    expect(env.GOOGLE_REDIRECT_URI).toBe('http://127.0.0.1:5283/api/v1/auth/google/callback');
  });

  it('rejects a plain http redirect URI that is not a loopback host', () => {
    expect(() =>
      parseEnv({
        ...validSource,
        ...google,
        GOOGLE_REDIRECT_URI: 'http://identity.barpraza.test/api/v1/auth/google/callback',
      }),
    ).toThrow(/GOOGLE_REDIRECT_URI/);
  });

  it('rejects a redirect URI that is not a URL', () => {
    expect(() => parseEnv({ ...validSource, ...google, GOOGLE_REDIRECT_URI: 'callback' })).toThrow(
      /GOOGLE_REDIRECT_URI/,
    );
  });

  it('does not require the Google settings to be set with it', () => {
    expect(() => parseEnv({ ...validSource, GOOGLE_REDIRECT_URI: REDIRECT_URI })).not.toThrow();
  });
});

describe('.env.example, GOOGLE_REDIRECT_URI', () => {
  const example = readFileSync(join(import.meta.dirname, '..', '..', '.env.example'), 'utf8');
  const lines = example.split('\n');

  it('lists the variable as a commented line', () => {
    expect(lines).toContain(
      '# GOOGLE_REDIRECT_URI=https://identity.barpraza.test/api/v1/auth/google/callback',
    );
  });

  it('does not set the variable outside a comment', () => {
    expect(lines.some((line) => line.startsWith('GOOGLE_REDIRECT_URI='))).toBe(false);
  });
});
