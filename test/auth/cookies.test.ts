import { describe, expect, it } from 'vitest';
import {
  clearCookieHeader,
  cookieSpec,
  serializeCookie,
  type CookieConfig,
} from '../../src/auth/cookies.js';

const plain = (secure: boolean): CookieConfig => ({ prefix: '', secure });
const hostPrefixed: CookieConfig = { prefix: '__Host-', secure: true };

describe('cookieSpec', () => {
  it('builds the staff access cookie with defaults', () => {
    expect(cookieSpec('staff_access', plain(false))).toEqual({
      name: 'bp_s_at',
      path: '/',
      maxAgeSeconds: 900,
      httpOnly: true,
      sameSite: 'lax',
      secure: false,
    });
  });

  it('uses the caller-provided max age for the staff access cookie', () => {
    const spec = cookieSpec('staff_access', plain(true), { maxAgeSeconds: 120 });
    expect(spec.maxAgeSeconds).toBe(120);
  });

  it('builds the staff refresh cookie with the caller max age and strict scope', () => {
    expect(cookieSpec('staff_refresh', plain(true), { maxAgeSeconds: 43200 })).toEqual({
      name: 'bp_s_rt',
      path: '/api/v1/staff/auth',
      maxAgeSeconds: 43200,
      httpOnly: true,
      sameSite: 'strict',
      secure: true,
    });
  });

  it('requires a max age for the staff refresh cookie', () => {
    expect(() => cookieSpec('staff_refresh', plain(true))).toThrow(/maxAgeSeconds/);
  });

  it('builds the csrf cookie as readable by scripts, with a default max age', () => {
    expect(cookieSpec('csrf', plain(false))).toEqual({
      name: 'bp_csrf',
      path: '/',
      maxAgeSeconds: 43200,
      httpOnly: false,
      sameSite: 'strict',
      secure: false,
    });
  });

  it('applies the __Host- prefix to every cookie name it allows', () => {
    expect(cookieSpec('staff_access', hostPrefixed).name).toBe('__Host-bp_s_at');
    expect(cookieSpec('csrf', hostPrefixed).name).toBe('__Host-bp_csrf');
  });

  it('keeps the refresh cookie name plain under the __Host- prefix because its path is not /', () => {
    expect(cookieSpec('staff_refresh', hostPrefixed, { maxAgeSeconds: 60 })).toMatchObject({
      name: 'bp_s_rt',
      path: '/api/v1/staff/auth',
      secure: true,
    });
  });

  it('throws when a __Host- prefix is combined with secure=false', () => {
    expect(() => cookieSpec('csrf', { prefix: '__Host-', secure: false })).toThrow(/Secure/);
  });

  it('builds the customer access cookie with defaults and the lax same-site mode', () => {
    expect(cookieSpec('customer_access', plain(true))).toEqual({
      name: 'bp_c_at',
      path: '/',
      maxAgeSeconds: 900,
      httpOnly: true,
      sameSite: 'lax',
      secure: true,
    });
  });

  it('applies the __Host- prefix to the customer access cookie only', () => {
    expect(cookieSpec('customer_access', hostPrefixed).name).toBe('__Host-bp_c_at');
    expect(cookieSpec('customer_access', hostPrefixed, { maxAgeSeconds: 60 }).maxAgeSeconds).toBe(
      60,
    );
  });

  it('builds the customer refresh cookie under /api/v1/auth, never prefixed', () => {
    expect(cookieSpec('customer_refresh', hostPrefixed, { maxAgeSeconds: 43200 })).toEqual({
      name: 'bp_c_rt',
      path: '/api/v1/auth',
      maxAgeSeconds: 43200,
      httpOnly: true,
      sameSite: 'strict',
      secure: true,
    });
  });

  it('requires a max age for the customer refresh cookie', () => {
    expect(() => cookieSpec('customer_refresh', plain(true))).toThrow(/maxAgeSeconds/);
  });
});

describe('serializeCookie', () => {
  it('serializes staff_access in both prefixes and both secure values', () => {
    expect(serializeCookie(cookieSpec('staff_access', plain(false)), 'tok')).toBe(
      'bp_s_at=tok; Path=/; Max-Age=900; HttpOnly; SameSite=Lax',
    );
    expect(serializeCookie(cookieSpec('staff_access', plain(true)), 'tok')).toBe(
      'bp_s_at=tok; Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Lax',
    );
    expect(serializeCookie(cookieSpec('staff_access', hostPrefixed), 'tok')).toBe(
      '__Host-bp_s_at=tok; Path=/; Max-Age=900; HttpOnly; Secure; SameSite=Lax',
    );
  });

  it('serializes staff_refresh in both prefixes and both secure values', () => {
    const opts = { maxAgeSeconds: 43200 };
    expect(serializeCookie(cookieSpec('staff_refresh', plain(false), opts), 'rt')).toBe(
      'bp_s_rt=rt; Path=/api/v1/staff/auth; Max-Age=43200; HttpOnly; SameSite=Strict',
    );
    expect(serializeCookie(cookieSpec('staff_refresh', plain(true), opts), 'rt')).toBe(
      'bp_s_rt=rt; Path=/api/v1/staff/auth; Max-Age=43200; HttpOnly; Secure; SameSite=Strict',
    );
  });

  it('serializes csrf without HttpOnly in both prefixes and both secure values', () => {
    expect(serializeCookie(cookieSpec('csrf', plain(false)), 'c')).toBe(
      'bp_csrf=c; Path=/; Max-Age=43200; SameSite=Strict',
    );
    expect(serializeCookie(cookieSpec('csrf', plain(true)), 'c')).toBe(
      'bp_csrf=c; Path=/; Max-Age=43200; Secure; SameSite=Strict',
    );
    expect(serializeCookie(cookieSpec('csrf', hostPrefixed), 'c')).toBe(
      '__Host-bp_csrf=c; Path=/; Max-Age=43200; Secure; SameSite=Strict',
    );
  });

  it('never sets a Domain attribute', () => {
    const header = serializeCookie(cookieSpec('csrf', plain(true)), 'c');
    expect(header).not.toMatch(/Domain=/i);
  });

  it('prints Max-Age as an integer', () => {
    const spec = cookieSpec('staff_access', plain(true), { maxAgeSeconds: 120.9 });
    expect(serializeCookie(spec, 'v')).toContain('Max-Age=120;');
  });
});

describe('clearCookieHeader', () => {
  it('expires the cookie with Max-Age=0 and the same path and flags', () => {
    const spec = cookieSpec('staff_refresh', plain(true), { maxAgeSeconds: 43200 });
    expect(clearCookieHeader(spec)).toBe(
      'bp_s_rt=; Path=/api/v1/staff/auth; Max-Age=0; HttpOnly; Secure; SameSite=Strict',
    );
  });

  it('keeps Path=/ for the access and csrf cookies', () => {
    expect(clearCookieHeader(cookieSpec('staff_access', plain(false)))).toBe(
      'bp_s_at=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax',
    );
    expect(clearCookieHeader(cookieSpec('csrf', plain(true)))).toBe(
      'bp_csrf=; Path=/; Max-Age=0; Secure; SameSite=Strict',
    );
  });
});
