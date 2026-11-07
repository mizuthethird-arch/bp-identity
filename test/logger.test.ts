import { Writable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { createLogger } from '../src/logger.js';

function captureStream(): { stream: Writable; output: () => string } {
  const chunks: string[] = [];
  const stream = new Writable({
    write(chunk: Buffer, _encoding, callback) {
      chunks.push(chunk.toString('utf8'));
      callback();
    },
  });
  return { stream, output: () => chunks.join('') };
}

describe('createLogger', () => {
  it('writes structured JSON lines at the configured level', () => {
    const { stream, output } = captureStream();
    const logger = createLogger('info', stream);
    logger.info({ event: 'boot' }, 'started');
    logger.debug('hidden');
    const lines = output().trim().split('\n');
    expect(lines).toHaveLength(1);
    const record = JSON.parse(lines[0] ?? '{}') as { msg: string; event: string };
    expect(record.msg).toBe('started');
    expect(record.event).toBe('boot');
  });

  it('redacts authorization and cookie headers', () => {
    const { stream, output } = captureStream();
    const logger = createLogger('info', stream);
    logger.info({
      req: { headers: { authorization: 'Bearer abc123', cookie: 'sid=xyz' } },
    });
    expect(output()).not.toContain('abc123');
    expect(output()).not.toContain('sid=xyz');
    expect(output()).toContain('[REDACTED]');
  });

  it('redacts password fields at any depth', () => {
    const { stream, output } = captureStream();
    const logger = createLogger('info', stream);
    logger.info({ body: { password: 'hunter2' }, nested: { deep: { password: 'pw-deep' } } });
    expect(output()).not.toContain('hunter2');
    expect(output()).not.toContain('pw-deep');
  });

  it('redacts DB_PASSWORD if it is logged as a top-level field', () => {
    const { stream, output } = captureStream();
    const logger = createLogger('info', stream);
    logger.info({ DB_PASSWORD: 'db-secret' });
    expect(output()).not.toContain('db-secret');
  });
});
