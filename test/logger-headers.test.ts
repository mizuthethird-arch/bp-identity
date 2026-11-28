import { Writable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { createLogger } from '../src/logger.js';

function capture(): { stream: Writable; output: () => string } {
  const chunks: string[] = [];
  const stream = new Writable({
    write(chunk: Buffer, _encoding, callback) {
      chunks.push(chunk.toString('utf8'));
      callback();
    },
  });
  return { stream, output: () => chunks.join('') };
}

describe('createLogger request headers', () => {
  it.each(['x-forwarded-for', 'x-real-ip', 'x-csrf-token'])('redacts %s', (header) => {
    const { stream, output } = capture();
    createLogger('info', stream).info({ req: { headers: { [header]: 'secret-value-123' } } });
    expect(output()).not.toContain('secret-value-123');
    expect(output()).toContain('[REDACTED]');
  });
});
