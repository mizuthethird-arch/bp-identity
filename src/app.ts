import { createService, pingDb, type DbPool } from '@barpraza/service-kit';
import cors from 'cors';
import type { Express } from 'express';
import type { AppLogger } from './logger.js';
import type { Env } from './config/env.js';
import { createStaffAuthRouter } from './routes/staff-auth.js';
import { createStaffAdminRouter } from './routes/staff-admin.js';
import { createDevicesRouter } from './routes/devices.js';
import { createStaffPasswordRouter } from './routes/staff-password.js';
import { createKeysRouter } from './routes/keys.js';
import { createSessionService } from './auth/session.service.js';
import { createRefreshTokenService } from './auth/refresh-token.service.js';
import { createDeviceTokenService } from './auth/device-token.service.js';
import { createPinService } from './auth/pin.service.js';
import { createMagicLinkService } from './auth/magic-link.service.js';
import { createPasswordResetService } from './auth/password-reset.service.js';
import { createSelfPinService } from './auth/self-pin.service.js';
import { createStaffInvitationService } from './auth/staff-invitation.service.js';
import { createStaffAdminService } from './auth/staff-admin.service.js';
import { createRoleAdminService } from './auth/role-admin.service.js';
import { createDevicePairingService } from './auth/device-pairing.service.js';
import { createDeviceAdminService } from './auth/device-admin.service.js';
import { createMailerFromEnv, type Mailer } from './mail/mailer.js';
import { createPermissionCache } from './auth/permissions.js';
import { createAuditLogger } from './audit/audit-logger.js';
import { importSigningKey } from './auth/signing-keys.js';
import { cookieSpec } from './auth/cookies.js';
import type { ServiceClient } from './auth/service-token.service.js';
import { createAuthLimits } from './middleware/auth-limits.js';
import { createMemoryStore, type RateLimitStore } from './middleware/rate-limit.js';

export interface AppDeps {
  env: Env;
  logger: AppLogger;
  pool: DbPool;
  /** Defaults to the SMTP mailer built from env. Tests inject a capture. */
  mailer?: Mailer;
  /** Valkey store from main.ts; defaults to memory for a single instance. Tests share one between apps. */
  rateLimitStore?: RateLimitStore;
  /** Clients allowed to ask for service tokens. Defaults to none. */
  serviceClients?: ServiceClient[];
}

/** Builds the identity service: staff sign-in, sessions, devices, PINs, password reset, JWKS and service tokens. */
export function createApp({
  env,
  logger,
  pool,
  mailer,
  rateLimitStore,
  serviceClients = [],
}: AppDeps): Express {
  const cookieOptions = { prefix: env.COOKIE_NAME_PREFIX, secure: env.COOKIE_SECURE };
  const csrfOrigins =
    env.CSRF_ALLOWED_ORIGINS.length > 0 ? env.CSRF_ALLOWED_ORIGINS : env.CORS_ORIGINS;
  const limits = createAuthLimits(
    rateLimitStore ?? createMemoryStore(),
    cookieSpec('device', cookieOptions).name,
  );
  const permissionCache = createPermissionCache({ pool });
  const sessions = createSessionService({ pool, sessionTtlSeconds: env.STAFF_REFRESH_TTL_SECONDS });
  const pins = createPinService({ pool });
  const devices = createDeviceTokenService({
    pool,
    pins,
    sessionCapMs: env.STAFF_REMEMBERED_REFRESH_TTL_SECONDS * 1000,
  });
  const staffMailer = mailer ?? createMailerFromEnv(env);
  const audit = createAuditLogger(logger, env.VENUE_ID);
  const keys = env.signingKeys.map(importSigningKey);
  const signing = {
    keys,
    activeKid: env.JWT_ACTIVE_KID,
    issuer: env.JWT_ISSUER,
    audience: env.JWT_AUDIENCE_STAFF,
    clockSkewSeconds: env.JWT_CLOCK_SKEW_SECONDS,
  };

  return createService({
    serviceName: 'bp-identity',
    logger,
    trustProxy: env.TRUST_PROXY,
    ping: () => pingDb(pool),
    routes: (app) => {
      app.use(
        cors({
          origin: (origin, callback) => {
            callback(null, origin === undefined || env.CORS_ORIGINS.includes(origin));
          },
          credentials: true,
        }),
      );
      app.use(
        createKeysRouter(keys, {
          clients: serviceClients,
          keys,
          activeKid: env.JWT_ACTIVE_KID,
          issuer: env.JWT_ISSUER,
          ttlSeconds: env.SERVICE_TOKEN_TTL_SECONDS,
        }),
      );
      app.use(
        createStaffAuthRouter({
          limits,
          selfPins: createSelfPinService({ pool, audit }),
          pins,
          invitations: createStaffInvitationService({
            pool,
            mailer: staffMailer,
            panelUrl: env.PANEL_URL,
            audit,
          }),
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
          audit,
          cookies: cookieOptions,
          signing,
          accessTtlSeconds: env.STAFF_ACCESS_TTL_SECONDS,
          refreshTtlSeconds: env.STAFF_REFRESH_TTL_SECONDS,
          csrfAllowedOrigins: csrfOrigins,
          permissionsForRole: (roleKey: string) => permissionCache.get(roleKey),
        }),
      );
      app.use(
        createStaffAdminRouter({
          cookies: cookieOptions,
          signing,
          sessions,
          permissionsForRole: (roleKey: string) => permissionCache.get(roleKey),
          csrfAllowedOrigins: csrfOrigins,
          staff: createStaffAdminService({ pool, audit }),
          roles: createRoleAdminService({
            pool,
            audit,
            invalidate: (roleKey: string) => {
              permissionCache.invalidate(roleKey);
            },
          }),
        }),
      );
      app.use(
        createDevicesRouter({
          cookies: cookieOptions,
          signing,
          sessions,
          permissionsForRole: (roleKey: string) => permissionCache.get(roleKey),
          csrfAllowedOrigins: csrfOrigins,
          pairLimit: limits.pair,
          pairing: createDevicePairingService({
            pool,
            audit,
            codePepper: env.MAGIC_LINK_CODE_PEPPER,
          }),
          devices: createDeviceAdminService({ pool, audit }),
        }),
      );
      app.use(
        createStaffPasswordRouter({
          limits,
          service: createPasswordResetService({
            pool,
            mailer: staffMailer,
            panelUrl: env.PANEL_URL,
            audit,
          }),
          csrfAllowedOrigins: csrfOrigins,
          cookiePrefix: env.COOKIE_NAME_PREFIX,
        }),
      );
    },
  });
}
