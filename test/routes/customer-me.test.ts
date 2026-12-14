import express, { type RequestHandler } from 'express';
import { errorHandler } from '@barpraza/service-kit';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import type { CustomerAccountService } from '../../src/auth/customer-account.service.js';
import type { CustomerProfileService } from '../../src/auth/customer-profile.service.js';
import type { DbPool } from '../../src/db/pool.js';
import { createCustomerMeRouter } from '../../src/routes/customer-me.js';
import type { CustomerRequest } from '../../src/middleware/require-customer.js';
import { loginCsrf, LOGIN_ORIGIN } from '../helpers/login-csrf.js';

const USER_ID = '29573047-daaf-11f1-a915-f2a356fa560e';
const SESSION_ID = '5c1f0a7e-1b2c-4d3e-8f90-123456789abc';
const OTHER_SESSION = '7d2e1b8f-2c3d-4e5f-9a01-23456789abcd';

const passCustomer: RequestHandler = (req, _res, next) => {
  (req as CustomerRequest).customer = { userId: USER_ID, sessionId: SESSION_ID };
  next();
};

function accountDouble(overrides: Partial<CustomerAccountService> = {}): CustomerAccountService {
  return {
    listSessions: vi.fn(() =>
      Promise.resolve([
        { id: SESSION_ID, createdAt: new Date(0), lastSeenAt: new Date(0) },
        { id: OTHER_SESSION, createdAt: new Date(0), lastSeenAt: new Date(0) },
      ]),
    ),
    endSession: vi.fn(() => Promise.resolve(true)),
    ...overrides,
  };
}

function poolDouble(query: ReturnType<typeof vi.fn>): DbPool {
  return { query } as unknown as DbPool;
}

function profileDouble(overrides: Partial<CustomerProfileService> = {}): CustomerProfileService {
  return { update: vi.fn(), confirmEmail: vi.fn(), ...overrides };
}

function appWith(
  pool: DbPool,
  account: CustomerAccountService,
  profile: CustomerProfileService = profileDouble(),
): express.Express {
  const app = express();
  app.use(express.json());
  app.use(
    createCustomerMeRouter({
      pool,
      requireCustomer: passCustomer,
      account,
      profile,
      erasure: { erase: vi.fn() },
      cookies: { prefix: '', secure: true },
      csrfAllowedOrigins: [LOGIN_ORIGIN],
    }),
  );
  app.use(errorHandler);
  return app;
}

describe('customer profile routes', () => {
  const patch = (profile: CustomerProfileService): request.Test =>
    request(appWith(poolDouble(vi.fn()), accountDouble(), profile))
      .patch('/api/v1/me')
      .use(loginCsrf())
      .send({ display_name: 'Ana' });

  it('answers 401 session_expired when the account is gone', async () => {
    const res = await patch(
      profileDouble({ update: vi.fn(() => Promise.resolve({ kind: 'missing' as const })) }),
    );
    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: { code: 'session_expired', message: 'Session expired' } });
  });

  it('forwards a failed update to the error handler', async () => {
    const res = await patch(
      profileDouble({ update: vi.fn(() => Promise.reject(new Error('database down'))) }),
    );
    expect(res.status).toBe(500);
  });

  it('forwards a failed confirmation to the error handler', async () => {
    const profile = profileDouble({
      confirmEmail: vi.fn(() => Promise.reject(new Error('database down'))),
    });
    const res = await request(appWith(poolDouble(vi.fn()), accountDouble(), profile))
      .post('/api/v1/me/email/confirm')
      .send({ token: 'a'.repeat(43) });
    expect(res.status).toBe(500);
  });
});

describe('customer me routes', () => {
  it('answers 401 session_expired when the customer account no longer exists', async () => {
    const query = vi.fn(() => Promise.resolve([[], []]));

    const res = await request(appWith(poolDouble(query), accountDouble())).get('/api/v1/me');

    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: { code: 'session_expired', message: 'Session expired' } });
  });

  it('forwards a failed profile lookup to the error handler', async () => {
    const query = vi.fn(() => Promise.reject(new Error('database down')));

    const res = await request(appWith(poolDouble(query), accountDouble())).get('/api/v1/me');

    expect(res.status).toBe(500);
  });

  it('forwards a failed session listing to the error handler', async () => {
    const account = accountDouble({
      listSessions: vi.fn(() => Promise.reject(new Error('database down'))),
    });

    const res = await request(appWith(poolDouble(vi.fn()), account)).get('/api/v1/me/sessions');

    expect(res.status).toBe(500);
  });

  it('marks only the caller session as current in the listing', async () => {
    const res = await request(appWith(poolDouble(vi.fn()), accountDouble())).get(
      '/api/v1/me/sessions',
    );

    expect(res.status).toBe(200);
    const sessions = (res.body as { sessions: Array<{ id: string; current: boolean }> }).sessions;
    expect(sessions.map((item) => [item.id, item.current])).toEqual([
      [SESSION_ID, true],
      [OTHER_SESSION, false],
    ]);
  });

  it('forwards a failed session end to the error handler', async () => {
    const account = accountDouble({
      endSession: vi.fn(() => Promise.reject(new Error('database down'))),
    });

    const res = await request(appWith(poolDouble(vi.fn()), account))
      .delete(`/api/v1/me/sessions/${OTHER_SESSION}`)
      .use(loginCsrf());

    expect(res.status).toBe(500);
  });

  it('answers 404 session_not_found when the session does not end', async () => {
    const account = accountDouble({ endSession: vi.fn(() => Promise.resolve(false)) });

    const res = await request(appWith(poolDouble(vi.fn()), account))
      .delete(`/api/v1/me/sessions/${OTHER_SESSION}`)
      .use(loginCsrf());

    expect(res.status).toBe(404);
    expect(res.body).toEqual({
      error: { code: 'session_not_found', message: 'Session not found' },
    });
  });
});
