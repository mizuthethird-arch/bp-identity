import { describe, expect, it } from 'vitest';
import { toErrorResponse } from '../src/errors.js';

describe('toErrorResponse', () => {
  it('maps a body-too-large error to 413 with a typed body', () => {
    const result = toErrorResponse({ status: 413, type: 'entity.too.large', expose: true });
    expect(result).toEqual({
      status: 413,
      body: { error: { code: 'payload_too_large', message: 'Request body too large' } },
    });
  });

  it('maps malformed JSON to 400 with a generic message', () => {
    const result = toErrorResponse({ status: 400, type: 'entity.parse.failed', expose: true });
    expect(result.status).toBe(400);
    expect(result.body.error.code).toBe('bad_request');
  });

  it('maps any unknown error to a safe 500 that leaks nothing', () => {
    const result = toErrorResponse(
      new Error('ER_NO_SUCH_TABLE: SELECT * FROM users at /app/x.ts:10'),
    );
    expect(result.status).toBe(500);
    expect(result.body).toEqual({
      error: { code: 'internal', message: 'Internal server error' },
    });
    expect(JSON.stringify(result.body)).not.toMatch(/SELECT|ER_NO_SUCH_TABLE|\.ts:|at /);
  });

  it('treats non-object throwables as internal errors', () => {
    expect(toErrorResponse('boom').status).toBe(500);
    expect(toErrorResponse(null).status).toBe(500);
  });
});
