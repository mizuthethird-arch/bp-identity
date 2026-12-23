import { describe, expect, it } from 'vitest';
import { createSecretBox } from '../../src/auth/secret-box.js';

const box = createSecretBox('a'.repeat(32));
const plain = Buffer.from('a secret');

describe('secret box', () => {
  it('opens what it sealed, and never seals the same way twice', () => {
    const sealed = box.seal(plain, 'user-1');
    expect(box.open(sealed, 'user-1')).toEqual(plain);
    expect(sealed.includes(plain)).toBe(false);
    expect(box.seal(plain, 'user-1')).not.toEqual(sealed);
  });

  it('refuses another user, another key and a changed byte', () => {
    const sealed = box.seal(plain, 'user-1');
    expect(() => box.open(sealed, 'user-2')).toThrow();
    expect(() => createSecretBox('b'.repeat(32)).open(sealed, 'user-1')).toThrow();
    sealed.writeUInt8(sealed.readUInt8(30) ^ 1, 30);
    expect(() => box.open(sealed, 'user-1')).toThrow();
  });

  it('hashes with its key', () => {
    expect(box.hash('x')).toEqual(box.hash('x'));
    expect(box.hash('x')).not.toEqual(createSecretBox('b'.repeat(32)).hash('x'));
  });
});
