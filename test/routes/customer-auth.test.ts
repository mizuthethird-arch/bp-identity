import express from 'express';
import { errorHandler } from '@barpraza/service-kit';
import request from 'supertest';
import { describe, expect, it, vi } from 'vitest';
import type { CustomerRegistrationService } from '../../src/auth/customer-registration.service.js';
import type { RefreshTokenService } from '../../src/auth/refresh-token.service.js';
import type { SessionService } from '../../src/auth/session.service.js';
import type { SessionRecord } from '../../src/auth/repositories/session.repository.js';
import { createCustomerAuthRouter } from '../../src/routes/customer-auth.js';
import { createMemoryStore } from '../../src/middleware/rate-limit.js';
import { createAuthLimits } from '../../src/middleware/auth-limits.js';
import type { DbPool } from '../../src/db/pool.js';
import type { AuditLogger } from '../../src/audit/audit-logger.js';
import type { StaffTokenConfig } from '../../src/auth/staff-token.js';
import { loginCsrf, LOGIN_ORIGIN } from '../helpers/login-csrf.js';

const SESSION: SessionRecord = {
  id: '5c1f0a7e-1b2c-4d3e-8f90-123456789abc',
  userId: '29573047-daaf-11f1-a915-f2a356fa560e',
  staffId: null,
  surface: 'customer',
  authMethod: 'password',
  expiresAt: new Date(Date.now() + 60_000),
  lastSeenAt: new Date(),
  revokedAt: null,
  deviceId: null,
};

const signing: StaffTokenConfig = {
  keys: [],
  activeKid: 'unused',
  issuer: 'https://identity.test',
  audience: 'customer',
  clockSkewSeconds: 0,
};

interface Overrides {
  registration?: CustomerRegistrationService;
  sessions?: Partial<SessionService>;
  refreshTokens?: Partial<RefreshTokenService>;
  pool?: Partial<DbPool>;
}

function appWith(overrides: Overrides = {}): express.Express {
  const sessions = {
    findActive: vi.fn(() => Promise.resolve(SESSION)),
    isCustomerActive: vi.fn(() => Promise.resolve(true)),
    ...overrides.sessions,
  } as unknown as SessionService;
  const refreshTokens = {
    findByToken: vi.fn(() => Promise.resolve({ sessionId: SESSION.id, familyId: 'family' })),
    ...overrides.refreshTokens,
  } as unknown as RefreshTokenService;
  const registration = overrides.registration ?? { register: vi.fn(), registerVerified: vi.fn() };
  const pool = { query: vi.fn(), ...overrides.pool } as unknown as DbPool;
  const audit = { record: vi.fn() } as unknown as AuditLogger;

  const app = express();
  app.use(express.json());
  app.use(
    createCustomerAuthRouter({
      limits: createAuthLimits(createMemoryStore(), 'bp_dev'),
      sessions,
      refreshTokens,
      registration,
      loginDeps: { pool, sessions, audit },
      cookies: { prefix: '', secure: true },
      signing,
      accessTtlSeconds: 900,
      refreshTtlSeconds: 43200,
      csrfAllowedOrigins: [LOGIN_ORIGIN],
    }),
  );
  app.use(errorHandler);
  return app;
}

const boom = (): Promise<never> => Promise.reject(new Error('database down'));

describe('customer auth routes, failure paths', () => {
  it('forwards a failed registration to the error handler', async () => {
    const res = await request(
      appWith({ registration: { register: vi.fn(boom), registerVerified: vi.fn(boom) } }),
    )
      .post('/api/v1/auth/register')
      .use(loginCsrf())
      .send({
        email: 'ana@example.com',
        password: 'Str0ng!Pass#1',
        display_name: 'Ana',
        consents: { terms: true },
      });

    expect(res.status).toBe(500);
  });

  it('forwards a failed sign-in lookup to the error handler', async () => {
    const res = await request(appWith({ pool: { query: vi.fn(boom) } }))
      .post('/api/v1/auth/login')
      .use(loginCsrf())
      .send({ email: 'ana@example.com', password: 'Str0ng!Pass#1' });

    expect(res.status).toBe(500);
  });

  it('answers 401 for a refresh token that belongs to no live session', async () => {
    const res = await request(
      appWith({ refreshTokens: { findByToken: vi.fn(() => Promise.resolve(null)) } }),
    )
      .post('/api/v1/auth/refresh')
      .use(loginCsrf('bp_c_rt=unknown'));

    expect(res.status).toBe(401);
    expect(res.body).toEqual({ error: { code: 'session_expired', message: 'Session expired' } });
  });

  it('answers 401 when the session ends between the rotation and its renewal', async () => {
    const res = await request(
      appWith({
        sessions: {
          refresh: vi.fn(() => Promise.resolve(null)),
          findActive: vi.fn(() => Promise.resolve(SESSION)),
        },
        refreshTokens: {
          findByToken: vi.fn(() => Promise.resolve({ sessionId: SESSION.id, familyId: 'family' })),
          rotate: vi.fn(() =>
            Promise.resolve({
              ok: true as const,
              sessionId: SESSION.id,
              issued: {
                token: 'next',
                refreshTokenId: 'r',
                familyId: 'family',
                expiresAt: new Date(),
              },
            }),
          ),
        },
      }),
    )
      .post('/api/v1/auth/refresh')
      .use(loginCsrf('bp_c_rt=current'));

    expect(res.status).toBe(401);
    expect(res.headers['set-cookie']).toEqual(
      expect.arrayContaining([expect.stringContaining('bp_c_at=; Path=/; Max-Age=0')]),
    );
  });

  it('forwards a failed refresh lookup to the error handler', async () => {
    const res = await request(appWith({ refreshTokens: { findByToken: vi.fn(boom) } }))
      .post('/api/v1/auth/refresh')
      .use(loginCsrf('bp_c_rt=current'));

    expect(res.status).toBe(500);
  });

  it('answers 204 on logout with a refresh token that is unknown', async () => {
    const res = await request(
      appWith({ refreshTokens: { findByToken: vi.fn(() => Promise.resolve(null)) } }),
    )
      .post('/api/v1/auth/logout')
      .use(loginCsrf('bp_c_rt=unknown'));

    expect(res.status).toBe(204);
  });

  it('forwards a failed logout lookup to the error handler', async () => {
    const res = await request(appWith({ refreshTokens: { findByToken: vi.fn(boom) } }))
      .post('/api/v1/auth/logout')
      .use(loginCsrf('bp_c_rt=current'));

    expect(res.status).toBe(500);
  });
});
