import { stepAt, totpCode } from '../../src/auth/totp.js';

export function fromBase32(text: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const bits = Array.from(text)
    .map((letter) => alphabet.indexOf(letter).toString(2).padStart(5, '0'))
    .join('');
  return Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)));
}

export const codeNow = (secret: string): string => totpCode(fromBase32(secret), stepAt(new Date()));
/** A code that is wrong now and in the steps around it. */
export function wrongCode(secret: string): string {
  const near = [-1, 0, 1].map((step) => totpCode(fromBase32(secret), stepAt(new Date()) + step));
  return ['000000', '111111', '222222', '333333'].find((code) => !near.includes(code)) ?? '';
}
