import express from 'express';
import request from 'supertest';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { PasswordResetService, ResetResult } from '../../src/auth/password-reset.service.js';
import { createPasswordResetRouter } from '../../src/routes/password-reset.js';
import { staffPasswordResetRequest } from '../../src/auth/dto/password-reset.dto.js';
import { createAuthLimits } from '../../src/middleware/auth-limits.js';
import { createMemoryStore } from '../../src/middleware/rate-limit.js';
import { errorHandler } from '@barpraza/service-kit';

// The router with a scripted service: every outcome maps to its status, and an
// unexpected failure reaches the error handler without leaking details.

const ORIGIN = 'http://127.0.0.1:5283';
const CSRF = 'csrf-token-value';
const FORGOT = '/api/v1/staff/auth/password/forgot';
const RESET = '/api/v1/staff/auth/password/reset';
const BODY = { token: 'a'.repeat(43), new_password: 'Brand-New-Pass#2' };

const forgot = vi.fn();
const reset = vi.fn();
const service = { forgot, reset } as unknown as PasswordResetService;

function makeApp(cookiePrefix?: '' | '__Host-'): express.Express {
  const app = express();
  app.use(express.json());
  app.use(
    createPasswordResetRouter({
      basePath: '/api/v1/staff/auth',
      resetRequest: staffPasswordResetRequest,
      limits: createAuthLimits(createMemoryStore(), 'bp_dev'),
      service,
      csrfAllowedOrigins: [ORIGIN],
      cookiePrefix,
    }),
  );
  app.use(errorHandler);
  return app;
}

function post(path: string, body: unknown): request.Test {
  return request(makeApp())
    .post(path)
    .set('Origin', ORIGIN)
    .set('X-CSRF-Token', CSRF)
    .set('Cookie', `bp_csrf=${CSRF}`)
    .send(body as object);
}

describe('POST forgot, scripted outcomes', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it.each(['sent', 'not_sent'])('answers 202 for %s', async (outcome) => {
    forgot.mockResolvedValueOnce(outcome);
    const res = await post(FORGOT, { email: 'owner@example.com' });
    expect(res.status).toBe(202);
  });

  it('answers 429 when the service limits the request', async () => {
    forgot.mockResolvedValueOnce({ outcome: 'rate_limited', retryAfterSeconds: 3600 });
    const res = await post(FORGOT, { email: 'owner@example.com' });
    expect(res.status).toBe(429);
    expect(res.headers['retry-after']).toBe('3600');
    expect(res.body).toHaveProperty('error.code', 'rate_limited');
  });

  it('answers 400 for a malformed email without calling the service', async () => {
    const res = await post(FORGOT, { email: 'not-an-email' });
    expect(res.status).toBe(400);
    expect(res.body).toHaveProperty('error.code', 'validation_error');
    expect(forgot).not.toHaveBeenCalled();
  });

  it('answers 500 without details when the service fails', async () => {
    forgot.mockRejectedValueOnce(new Error('database exploded'));
    const res = await post(FORGOT, { email: 'owner@example.com' });
    expect(res.status).toBe(500);
    expect(res.text).not.toContain('database exploded');
  });
});

describe('POST reset, scripted outcomes', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('answers 204 with no body and no Set-Cookie on success', async () => {
    reset.mockResolvedValueOnce({ ok: true } satisfies ResetResult);
    const res = await post(RESET, BODY);
    expect(res.status).toBe(204);
    expect(res.headers['set-cookie']).toBeUndefined();
  });

  it.each([
    ['invalid_link', 400, 'invalid_link'],
    ['link_expired', 410, 'link_expired'],
    ['no_panel_access', 403, 'no_panel_access'],
    ['rate_limited', 429, 'rate_limited'],
  ])('maps %s to %i', async (reason, status, code) => {
    reset.mockResolvedValueOnce(
      reason === 'rate_limited'
        ? { ok: false, reason, retryAfterSeconds: 900 }
        : { ok: false, reason },
    );
    const res = await post(RESET, BODY);
    expect(res.status).toBe(status);
    expect(res.body).toHaveProperty('error.code', code);
  });

  it('sends the Retry-After of the limit that tripped on reset', async () => {
    reset.mockResolvedValueOnce({ ok: false, reason: 'rate_limited', retryAfterSeconds: 900 });
    const res = await post(RESET, BODY);
    expect(res.headers['retry-after']).toBe('900');
  });

  it('answers 422 weak_password with the reasons', async () => {
    reset.mockResolvedValueOnce({ ok: false, reason: 'weak_password', problems: ['too_short'] });
    const res = await post(RESET, BODY);
    expect(res.status).toBe(422);
    expect(res.body).toEqual({
      error: {
        code: 'weak_password',
        message: 'Password does not meet the rules',
        reasons: ['too_short'],
      },
    });
  });

  it('answers 400 for a body without a new password, without calling the service', async () => {
    const res = await post(RESET, { token: 'a'.repeat(43) });
    expect(res.status).toBe(400);
    expect(res.body).toHaveProperty('error.code', 'validation_error');
    expect(reset).not.toHaveBeenCalled();
  });

  it('answers 500 without details when the service fails', async () => {
    reset.mockRejectedValueOnce(new Error('lock wait timeout'));
    const res = await post(RESET, BODY);
    expect(res.status).toBe(500);
    expect(res.text).not.toContain('lock wait timeout');
  });
});

describe('the csrf cookie name follows the configured prefix', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('reads the __Host- cookie when that prefix is configured', async () => {
    forgot.mockResolvedValueOnce('sent');
    const res = await request(makeApp('__Host-'))
      .post(FORGOT)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', CSRF)
      .set('Cookie', `__Host-bp_csrf=${CSRF}`)
      .send({ email: 'owner@example.com' });
    expect(res.status).toBe(202);
  });

  it('reads the plain bp_csrf cookie when no prefix is configured', async () => {
    forgot.mockResolvedValueOnce('sent');
    const res = await request(makeApp(undefined))
      .post(FORGOT)
      .set('Origin', ORIGIN)
      .set('X-CSRF-Token', CSRF)
      .set('Cookie', `bp_csrf=${CSRF}`)
      .send({ email: 'owner@example.com' });
    expect(res.status).toBe(202);
  });
});
