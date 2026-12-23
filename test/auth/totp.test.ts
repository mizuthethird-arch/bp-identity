import { describe, expect, it } from 'vitest';
import {
  matchingStep,
  newTotpSecret,
  otpauthUrl,
  stepAt,
  toBase32,
  totpCode,
} from '../../src/auth/totp.js';

const RFC_SECRET = Buffer.from('12345678901234567890');
const AT = new Date('2026-12-23T10:00:00Z');
const STEP = stepAt(AT);

describe('TOTP', () => {
  it.each([
    [59, '287082'],
    [1111111109, '081804'],
    [1111111111, '050471'],
    [1234567890, '005924'],
    [2000000000, '279037'],
    [20000000000, '353130'],
  ])('gives the RFC 6238 code at %i seconds', (seconds, code) => {
    expect(totpCode(RFC_SECRET, stepAt(new Date(seconds * 1000)))).toBe(code);
  });

  it('writes base32 like RFC 4648', () => {
    expect(toBase32(Buffer.from('foobar'))).toBe('MZXW6YTBOI');
    expect(toBase32(Buffer.alloc(0))).toBe('');
    expect(toBase32(newTotpSecret())).toMatch(/^[A-Z2-7]{32}$/);
  });

  it.each([-1, 0, 1])('accepts a code %i steps away', (drift) => {
    const code = totpCode(RFC_SECRET, STEP + drift);
    expect(matchingStep(RFC_SECRET, code, AT, 0)).toBe(STEP + drift);
  });

  it.each([-2, 2])('refuses a code %i steps away', (drift) => {
    expect(matchingStep(RFC_SECRET, totpCode(RFC_SECRET, STEP + drift), AT, 0)).toBeNull();
  });

  it('refuses a code of the last used step and text of another length', () => {
    expect(matchingStep(RFC_SECRET, totpCode(RFC_SECRET, STEP), AT, STEP)).toBeNull();
    expect(matchingStep(RFC_SECRET, '12', AT, 0)).toBeNull();
  });

  it('escapes the issuer and the account in the address of the QR code', () => {
    expect(otpauthUrl(Buffer.from('foobar'), 'Bar Praza', 'a+b@example.com')).toBe(
      'otpauth://totp/Bar%20Praza:a%2Bb%40example.com?secret=MZXW6YTBOI&issuer=Bar%20Praza',
    );
  });
});
