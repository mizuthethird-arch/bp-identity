import express, { type Express, type RequestHandler } from 'express';
import helmet from 'helmet';
import cors from 'cors';
import { randomUUID } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { pinoHttp } from 'pino-http';
import type { Env } from './config/env.js';
import type { AppLogger } from './logger.js';
import type { DbPool } from './db/pool.js';
import { pingDb } from './db/pool.js';
import { errorHandler, notFoundHandler } from './middleware/error-handler.js';
import { createStaffAuthRouter } from './routes/staff-auth.js';
import { createSessionService } from './auth/session.service.js';
import { createRefreshTokenService } from './auth/refresh-token.service.js';
import { createDeviceTokenService } from './auth/device-token.service.js';
import { createPinService } from './auth/pin.service.js';
import { createMagicLinkService } from './auth/magic-link.service.js';
import { createPasswordResetService } from './auth/password-reset.service.js';
import { createSelfPinService } from './auth/self-pin.service.js';
import { createStaffPasswordRouter } from './routes/staff-password.js';
import { createMailerFromEnv, type Mailer } from './mail/mailer.js';
import { createPermissionCache } from './auth/permissions.js';
import { createAuditLogger } from './audit/audit-logger.js';
import { importSigningKey } from './auth/signing-keys.js';
import { verifyStaffAccessToken } from './auth/staff-token.js';
import { cookieSpec } from './auth/cookies.js';
import { requireStaff, type StaffAuthDeps } from './middleware/require-staff.js';
import { createEventHub } from './realtime/event-hub.js';
import { createConsoleStream } from './realtime/console-stream.js';
import { createVenueStatusService } from './venue/venue-status.service.js';
import { createVenueRouter } from './routes/venue.js';
import { createOrdersService } from './orders/orders.service.js';
import { createOrdersRouter } from './routes/orders.js';
import { createTodayReport } from './reports/today-report.service.js';
import { createReportsRouter } from './routes/reports.js';
import { Redis } from 'ioredis';
import { createAuthLimits } from './middleware/auth-limits.js';
import {
  createMemoryStore,
  createValkeyStore,
  type RateLimitStore,
} from './middleware/rate-limit.js';

export interface AppDeps {
  env: Env;
  logger: AppLogger;
  pool: DbPool;
  /** Defaults to the SMTP mailer built from env. Tests inject a capture. */
  mailer?: Mailer;
  /** Heartbeat interval of the console stream. Defaults to 25 seconds. */
  consoleHeartbeatMs?: number;
  /** Defaults to Valkey at VALKEY_URL, or memory for a single instance. Tests share one between apps. */
  rateLimitStore?: RateLimitStore;
}

interface SerializedRequestInput {
  method: string;
  url: string;
  id: string | number | object;
}

interface SerializedResponseInput {
  statusCode: number;
}

const HEX_UUID = /^[0-9a-f-]{36}$/i;

function isSafeRequestId(value: unknown): value is string {
  return typeof value === 'string' && HEX_UUID.test(value);
}

function defaultRateLimitStore(env: Env): RateLimitStore {
  if (env.VALKEY_URL === undefined) return createMemoryStore();
  return createValkeyStore(new Redis(env.VALKEY_URL));
}

export function createApp({
  env,
  logger,
  pool,
  mailer,
  consoleHeartbeatMs,
  rateLimitStore,
}: AppDeps): Express {
  const app = express();

  app.disable('x-powered-by');
  app.set('trust proxy', env.TRUST_PROXY);

  app.use(
    pinoHttp({
      logger,
      genReqId: (req: IncomingMessage, res: ServerResponse): string => {
        const incoming: unknown = req.headers['x-request-id'];
        const id = isSafeRequestId(incoming) ? incoming : randomUUID();
        res.setHeader('X-Request-Id', id);
        return id;
      },
      serializers: {
        req: (req: SerializedRequestInput) => ({ method: req.method, url: req.url, id: req.id }),
        res: (res: SerializedResponseInput) => ({ statusCode: res.statusCode }),
      },
    }),
  );

  app.use(helmet());

  const allowedOrigins = env.CORS_ORIGINS;
  // CSRF checks Origin against CSRF_ALLOWED_ORIGINS, or the CORS list when that is empty.
  const csrfOrigins =
    env.CSRF_ALLOWED_ORIGINS.length > 0 ? env.CSRF_ALLOWED_ORIGINS : allowedOrigins;
  app.use(
    cors({
      origin: (origin, callback) => {
        if (origin === undefined || allowedOrigins.includes(origin)) {
          callback(null, true);
          return;
        }
        callback(null, false);
      },
      credentials: true,
    }),
  );

  app.use(express.json({ limit: '100kb' }));

  app.get('/healthz', (_req, res) => {
    res.status(200).json({ status: 'ok' });
  });

  app.get('/readyz', async (_req, res) => {
    const ready = await pingDb(pool);
    res.status(ready ? 200 : 503).json({ status: ready ? 'ready' : 'unavailable' });
  });

  app.get('/api/health-check', async (_req, res) => {
    const ready = await pingDb(pool);
    res
      .status(ready ? 200 : 503)
      .json(
        ready ? { status: 'ok', database: 'ok' } : { status: 'degraded', database: 'unavailable' },
      );
  });

  const cookieOptions = { prefix: env.COOKIE_NAME_PREFIX, secure: env.COOKIE_SECURE };
  const limits = createAuthLimits(
    rateLimitStore ?? defaultRateLimitStore(env),
    cookieSpec('device', cookieOptions).name,
  );
  const permissionCache = createPermissionCache({ pool });
  const sessions = createSessionService({
    pool,
    sessionTtlSeconds: env.STAFF_REFRESH_TTL_SECONDS,
  });
  const devices = createDeviceTokenService({
    pool,
    pins: createPinService({ pool }),
    sessionCapMs: env.STAFF_REMEMBERED_REFRESH_TTL_SECONDS * 1000,
  });

  const staffMailer = mailer ?? createMailerFromEnv(env);
  const eventHub = createEventHub({
    onError: (error) => {
      logger.warn({ err: error }, 'console listener failed');
    },
  });
  const signingKeys = env.signingKeys.map(importSigningKey);
  const staffAuth: StaffAuthDeps = {
    accessCookieName: cookieSpec('staff_access', {
      prefix: env.COOKIE_NAME_PREFIX,
      secure: env.COOKIE_SECURE,
    }).name,
    verifyAccess: (token) =>
      verifyStaffAccessToken(token, {
        keys: signingKeys,
        activeKid: env.JWT_ACTIVE_KID,
        issuer: env.JWT_ISSUER,
        audience: env.JWT_AUDIENCE_STAFF,
        clockSkewSeconds: env.JWT_CLOCK_SKEW_SECONDS,
      }),
    isSessionAndStaffActive: (sid, stf) => sessions.isActive(sid, stf),
    permissionsForRole: (roleKey) => permissionCache.get(roleKey),
  };
  app.set(
    'consoleStream',
    createConsoleStream({
      ...staffAuth,
      allowedOrigins,
      hub: eventHub,
      heartbeatMs: consoleHeartbeatMs ?? 25_000,
    }),
  );
  const staffAudit = createAuditLogger(logger);

  const selfPins = createSelfPinService({ pool, audit: staffAudit });

  app.use(
    createStaffAuthRouter({
      limits,
      selfPins,
      pool,
      sessions,
      refreshTokens: createRefreshTokenService({ pool }),
      devices,
      magicLinks: createMagicLinkService({
        pool,
        mailer: staffMailer,
        codePepper: env.MAGIC_LINK_CODE_PEPPER,
        sessions,
        devices,
      }),
      audit: staffAudit,
      cookies: { prefix: env.COOKIE_NAME_PREFIX, secure: env.COOKIE_SECURE },
      signing: {
        keys: env.signingKeys.map(importSigningKey),
        activeKid: env.JWT_ACTIVE_KID,
        issuer: env.JWT_ISSUER,
        audience: env.JWT_AUDIENCE_STAFF,
        clockSkewSeconds: env.JWT_CLOCK_SKEW_SECONDS,
      },
      accessTtlSeconds: env.STAFF_ACCESS_TTL_SECONDS,
      refreshTtlSeconds: env.STAFF_REFRESH_TTL_SECONDS,
      csrfAllowedOrigins: csrfOrigins,
      permissionsForRole: (roleKey: string) => permissionCache.get(roleKey),
    }),
  );

  app.use(
    createStaffPasswordRouter({
      limits,
      service: createPasswordResetService({
        pool,
        mailer: staffMailer,
        panelUrl: env.PANEL_URL,
        audit: staffAudit,
      }),
      csrfAllowedOrigins: csrfOrigins,
      cookiePrefix: env.COOKIE_NAME_PREFIX,
    }),
  );

  app.use(
    createVenueRouter({
      service: createVenueStatusService({ pool, hub: eventHub, audit: staffAudit }),
      guard: (permission) => requireStaff(staffAuth, permission),
      csrfAllowedOrigins: csrfOrigins,
      cookiePrefix: env.COOKIE_NAME_PREFIX,
    }),
  );

  const staffGuard = (permission?: string): RequestHandler => requireStaff(staffAuth, permission);

  app.use(
    createOrdersRouter({
      service: createOrdersService({ pool }),
      guard: staffGuard,
    }),
    createReportsRouter({
      report: createTodayReport({ pool }),
      guard: staffGuard,
    }),
  );

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}
