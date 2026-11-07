import { describe, expect, it } from 'vitest';
import { parseEnv } from '../../src/config/env.js';

const validSource = {
  DB_HOST: 'db',
  DB_USER: 'app',
  DB_PASSWORD: 'super-secret-value',
  DB_NAME: 'dashboard',
  JWT_SECRET: 'j'.repeat(32),
};

describe('parseEnv', () => {
  it('requires a JWT_SECRET of at least 32 characters', () => {
    const { JWT_SECRET: _omit, ...rest } = validSource;
    expect(() => parseEnv(rest)).toThrow(/JWT_SECRET/);
    expect(() => parseEnv({ ...validSource, JWT_SECRET: 'short' })).toThrow(/JWT_SECRET/);
  });

  it('never echoes the JWT_SECRET value in the error message', () => {
    const leaked = 'leaky-short';
    try {
      parseEnv({ ...validSource, JWT_SECRET: leaked, DB_PORT: 'nope' });
      expect.fail('expected parseEnv to throw');
    } catch (error) {
      const message = error instanceof Error ? error.message : '';
      expect(message).toContain('JWT_SECRET');
      expect(message).not.toContain(leaked);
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
});
