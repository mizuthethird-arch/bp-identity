import { describe, expect, it } from 'vitest';
import {
  clearCookieHeader,
  cookieSpec,
  DEVICE_COOKIE_MAX_AGE_SECONDS,
  serializeCookie,
} from '../../src/auth/cookies.js';

describe('device cookie spec', () => {
  it('uses the __Secure- prefix and the blueprint attributes when Secure is on', () => {
    const spec = cookieSpec('device', { prefix: '', secure: true });
    expect(spec).toEqual({
      name: '__Secure-bp_dev',
      path: '/api/v1',
      maxAgeSeconds: DEVICE_COOKIE_MAX_AGE_SECONDS,
      httpOnly: true,
      sameSite: 'strict',
      secure: true,
    });
    expect(serializeCookie(spec, 'v')).toBe(
      '__Secure-bp_dev=v; Path=/api/v1; Max-Age=2592000; HttpOnly; Secure; SameSite=Strict',
    );
  });

  it('uses the bare name over plain HTTP when Secure is off', () => {
    const spec = cookieSpec('device', { prefix: '', secure: false });
    expect(spec.name).toBe('bp_dev');
    expect(spec.secure).toBe(false);
  });

  it('never takes the __Host- prefix, even in production', () => {
    const spec = cookieSpec('device', { prefix: '__Host-', secure: true });
    expect(spec.name).toBe('__Secure-bp_dev');
  });

  it('clears the cookie with Max-Age=0 and the same path and flags', () => {
    const header = clearCookieHeader(cookieSpec('device', { prefix: '', secure: true }));
    expect(header).toBe(
      '__Secure-bp_dev=; Path=/api/v1; Max-Age=0; HttpOnly; Secure; SameSite=Strict',
    );
  });
});
