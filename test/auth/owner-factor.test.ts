import { describe, expect, it } from 'vitest';
import { factorStep, needsOwnerFactor } from '../../src/auth/owner-factor.js';
import { ERROR_CODES } from '../../src/errors.js';

const EMAIL = 'ana@example.com';

describe('who needs a second factor', () => {
  it('is every owner when nobody is exempt', () => {
    expect(needsOwnerFactor('owner', EMAIL, [])).toBe(true);
  });

  it.each(['floor', 'kitchen', 'display', ''])('is never the role "%s"', (role) => {
    expect(needsOwnerFactor(role, EMAIL, [])).toBe(false);
  });

  it.each([
    ['the same email', [EMAIL]],
    ['the email in other letters', ['ANA@Example.COM']],
    ['the domain', ['@example.com']],
    ['the domain in other letters', ['@EXAMPLE.com']],
    ['one entry of several', ['@other.test', EMAIL]],
  ])('leaves out an owner exempt by %s', (_name, exempt) => {
    expect(needsOwnerFactor('owner', EMAIL, exempt)).toBe(false);
    expect(needsOwnerFactor('owner', EMAIL.toUpperCase(), exempt)).toBe(false);
  });

  it.each([
    'a@evil-example.com',
    'a@example.com.evil.test',
    'a@sub.example.com',
    'a@example.co',
    '@example.com@evil.test',
    'example.com',
  ])('does not take %s as part of @example.com', (email) => {
    expect(needsOwnerFactor('owner', email, ['@example.com'])).toBe(true);
  });

  it.each(['ana@example.com.evil.test', 'juana@example.com', 'ana+1@example.com'])(
    'does not take %s as the exempt ana@example.com',
    (email) => {
      expect(needsOwnerFactor('owner', email, [EMAIL])).toBe(true);
    },
  );

  it.each(['', '@', 'example.com', '*', '@*'])('exempts nobody with the entry "%s"', (entry) => {
    expect(needsOwnerFactor('owner', EMAIL, [entry])).toBe(true);
  });
});

describe('the step of an owner', () => {
  it('is the setup without an authenticator and a passkey, even with old recovery codes', () => {
    const setup = { step: 'setup', methods: ['totp', 'passkey'] };
    expect(factorStep({ totpEnabled: false, passkeys: 0, recoveryCodesLeft: 0 })).toEqual(setup);
    expect(factorStep({ totpEnabled: false, passkeys: 0, recoveryCodesLeft: 3 })).toEqual(setup);
  });

  it.each([
    [{ totpEnabled: true, passkeys: 0, recoveryCodesLeft: 0 }, ['totp']],
    [{ totpEnabled: true, passkeys: 0, recoveryCodesLeft: 1 }, ['totp', 'recovery_code']],
    [{ totpEnabled: false, passkeys: 1, recoveryCodesLeft: 0 }, ['passkey']],
    [{ totpEnabled: false, passkeys: 2, recoveryCodesLeft: 9 }, ['passkey', 'recovery_code']],
    [
      { totpEnabled: true, passkeys: 1, recoveryCodesLeft: 10 },
      ['totp', 'passkey', 'recovery_code'],
    ],
  ])('is to verify with what the owner has: %o', (factors, methods) => {
    expect(factorStep(factors)).toEqual({ step: 'verify', methods });
  });
});

describe('the error codes', () => {
  it.each(['second_factor_required', 'last_factor'])('have %s', (code) => {
    expect(ERROR_CODES).toContain(code);
  });
});
