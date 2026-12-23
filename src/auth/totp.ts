import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEP_SECONDS = 30;
const DIGITS = 6;
/** Accepts the code before and after the current one, for phones whose clock is a little off. */
const DRIFT_STEPS = [0, -1, 1];

export function toBase32(bytes: Buffer): string {
  const bits = Array.from(bytes, (byte) => byte.toString(2).padStart(8, '0')).join('');
  const groups = bits.match(/.{1,5}/g) ?? [];
  return groups.map((group) => ALPHABET.charAt(parseInt(group.padEnd(5, '0'), 2))).join('');
}

export function newTotpSecret(): Buffer {
  return randomBytes(20);
}

export function stepAt(at: Date): number {
  return Math.floor(at.getTime() / 1000 / STEP_SECONDS);
}

/** The code of one 30-second step (RFC 6238, SHA-1, 6 digits). */
export function totpCode(secret: Buffer, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const mac = createHmac('sha1', secret).update(counter).digest();
  const offset = mac.readUInt8(mac.length - 1) & 15;
  const number = mac.readUInt32BE(offset) & 0x7fffffff;
  return String(number % 10 ** DIGITS).padStart(DIGITS, '0');
}

/** The step a code belongs to, or null when it is wrong or not newer than the last used step. */
export function matchingStep(
  secret: Buffer,
  code: string,
  at: Date,
  lastUsedStep: number,
): number | null {
  const given = Buffer.from(code);
  const steps = DRIFT_STEPS.map((drift) => stepAt(at) + drift);
  const match = steps.find((step) => {
    const expected = Buffer.from(totpCode(secret, step));
    return (
      step > lastUsedStep && given.length === expected.length && timingSafeEqual(given, expected)
    );
  });
  return match ?? null;
}

export function otpauthUrl(secret: Buffer, issuer: string, account: string): string {
  const label = `${encodeURIComponent(issuer)}:${encodeURIComponent(account)}`;
  return `otpauth://totp/${label}?secret=${toBase32(secret)}&issuer=${encodeURIComponent(issuer)}`;
}
