import { describe, expect, it } from 'vitest';
import { checkNewPin } from '../../src/auth/pin-policy.js';

describe('checkNewPin', () => {
  it('accepts a four-digit PIN with no repeat, sequence or common pattern', () => {
    expect(checkNewPin('5837', false)).toEqual([]);
    expect(checkNewPin('7351', false)).toEqual([]);
  });

  it('rejects anything that is not exactly four digits', () => {
    expect(checkNewPin('123', false)).toEqual(['not_four_digits']);
    expect(checkNewPin('12345', false)).toEqual(['not_four_digits']);
    expect(checkNewPin('12a4', false)).toEqual(['not_four_digits']);
    expect(checkNewPin('', false)).toEqual(['not_four_digits']);
  });

  it('rejects a PIN made of one repeated digit', () => {
    expect(checkNewPin('0000', false)).toContain('repeated');
    expect(checkNewPin('7777', false)).toContain('repeated');
  });

  it('rejects an ascending or descending run of digits', () => {
    expect(checkNewPin('1234', false)).toContain('sequential');
    expect(checkNewPin('4321', false)).toContain('sequential');
    expect(checkNewPin('0123', false)).toContain('sequential');
    expect(checkNewPin('9876', false)).toContain('sequential');
  });

  it('rejects a common pattern', () => {
    expect(checkNewPin('1212', false)).toContain('common');
    expect(checkNewPin('2580', false)).toContain('common');
  });

  it('rejects the PIN the person already has', () => {
    expect(checkNewPin('5837', true)).toEqual(['same_as_current']);
  });

  it('reports every reason it finds', () => {
    expect(checkNewPin('1111', true).sort()).toEqual(['repeated', 'same_as_current']);
  });
});
