import { describe, expect, it } from 'vitest';
import { checkPasswordPolicy } from '../../src/auth/password-policy.js';

const EMAIL = 'encargado@example.com';

describe('checkPasswordPolicy', () => {
  it('accepts a long, unique password that is not the email', () => {
    expect(checkPasswordPolicy('Brand-New-Pass#2', EMAIL)).toEqual([]);
  });

  it('rejects fewer than eight characters', () => {
    expect(checkPasswordPolicy('Short#1', EMAIL)).toContain('too_short');
  });

  it('accepts exactly eight characters', () => {
    expect(checkPasswordPolicy('Abcde#12', EMAIL)).toEqual([]);
    expect(checkPasswordPolicy('Admin1234$', EMAIL)).toEqual([]);
  });

  it('rejects more than 128 characters', () => {
    expect(checkPasswordPolicy(`${'a'.repeat(120)}Ab1#${'z'.repeat(8)}`, EMAIL)).toContain(
      'too_long',
    );
  });

  it('rejects the email itself, in any letter case and with surrounding spaces', () => {
    expect(checkPasswordPolicy('ENCARGADO@example.com', EMAIL)).toContain('same_as_email');
    expect(checkPasswordPolicy('  encargado@example.com  ', EMAIL)).toContain('same_as_email');
  });

  it('rejects a common password, in any letter case', () => {
    expect(checkPasswordPolicy('password1234', EMAIL)).toContain('too_common');
    expect(checkPasswordPolicy('PASSWORD1234', EMAIL)).toContain('too_common');
  });

  it('reports every reason at once', () => {
    expect(checkPasswordPolicy('short', EMAIL).sort()).toEqual(['too_short']);
    expect(checkPasswordPolicy('password', 'password').sort()).toEqual([
      'same_as_email',
      'too_common',
    ]);
  });
});
