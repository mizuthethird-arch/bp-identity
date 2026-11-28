import express from 'express';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { errorHandler } from '@barpraza/service-kit';
import { requireCustomer, type CustomerAuthDeps } from '../../src/middleware/require-customer.js';

const COOKIE = 'bp_c_at';

function appWith(deps: CustomerAuthDeps): express.Express {
  const app = express();
  app.get('/me', requireCustomer(deps), (req, res) => {
    const principal = (req as express.Request & { customer?: unknown }).customer;
    res.status(200).json(principal);
  });
  app.use(errorHandler);
  return app;
}

const alwaysActive = (): Promise<boolean> => Promise.resolve(true);

describe('requireCustomer', () => {
  it('answers 401 session_expired without the access cookie', async () => {
    const res = await request(
      appWith({
        accessCookieName: COOKIE,
        verifyAccess: () => Promise.resolve(null),
        isSessionActive: alwaysActive,
      }),
    ).get('/me');

    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: { code: 'session_expired', message: 'Session expired' } });
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('answers 401 when the token does not verify for the customer audience', async () => {
    const res = await request(
      appWith({
        accessCookieName: COOKIE,
        verifyAccess: () => Promise.resolve(null),
        isSessionActive: alwaysActive,
      }),
    )
      .get('/me')
      .set('Cookie', `${COOKIE}=token`);

    expect(res.status).toBe(401);
  });

  it('answers 401 when the session is no longer live for this customer', async () => {
    const res = await request(
      appWith({
        accessCookieName: COOKIE,
        verifyAccess: () => Promise.resolve({ sub: 'user', sid: 'session' }),
        isSessionActive: () => Promise.resolve(false),
      }),
    )
      .get('/me')
      .set('Cookie', `${COOKIE}=token`);

    expect(res.status).toBe(401);
  });

  it('passes the request on with the customer principal when the session is live', async () => {
    const res = await request(
      appWith({
        accessCookieName: COOKIE,
        verifyAccess: () => Promise.resolve({ sub: 'user-1', sid: 'session-1' }),
        isSessionActive: alwaysActive,
      }),
    )
      .get('/me')
      .set('Cookie', `${COOKIE}=token`);

    expect(res.status).toBe(200);
    expect(res.body).toEqual({ userId: 'user-1', sessionId: 'session-1' });
  });

  it('forwards an unexpected dependency failure to the error handler', async () => {
    const res = await request(
      appWith({
        accessCookieName: COOKIE,
        verifyAccess: () => Promise.resolve({ sub: 'user-1', sid: 'session-1' }),
        isSessionActive: () => Promise.reject(new Error('database down')),
      }),
    )
      .get('/me')
      .set('Cookie', `${COOKIE}=token`);

    expect(res.status).toBe(500);
  });
});
