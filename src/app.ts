import { useSessionDenylist } from './auth/repositories/end-sessions.js';
import { findStaffName } from './auth/repositories/staff.repository.js';
import { createService, pingDb, type DbPool, type SessionDenylist } from '@barpraza/service-kit';
import cors from 'cors';
import type { Express } from 'express';
import type { AppLogger } from './logger.js';
import type { Env } from './config/env.js';
import { createStaffAuthRouter } from './routes/staff-auth.js';
import { createStaffAdminRouter } from './routes/staff-admin.js';
import { createDevicesRouter } from './routes/devices.js';
import { createPasswordResetRouter } from './routes/password-reset.js';
import {
  customerPasswordResetRequest,
  staffPasswordResetRequest,
} from './auth/dto/password-reset.dto.js';
import { createCustomerAuthRouter } from './routes/customer-auth.js';
import { createCustomerErasureService } from './auth/customer-erasure.service.js';
import { createCustomerProfileService } from './auth/customer-profile.service.js';
import { createCustomerInternalRouter } from './routes/customer-internal.js';
import { createStaffInternalRouter } from './routes/staff-internal.js';
import { createCustomerMeRouter } from './routes/customer-me.js';
import { createMeSecurityRouter } from './routes/me-security.js';
import { createPasskeyAuthRouter } from './routes/passkey-auth.js';
import { createOwnerFactorService, type OwnerFactorService } from './auth/owner-factor.js';
import { createSecondFactorRouter } from './routes/second-factor.js';
import { createMfaService } from './auth/mfa.service.js';
import { createPasskeyService } from './auth/passkey.service.js';
import { createSecretBox } from './auth/secret-box.js';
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
import { createCustomerRegistrationService } from './auth/customer-registration.service.js';
import { createGoogleSignInService } from './auth/google-sign-in.service.js';
import { createGoogleOidcProvider, googleOidcConfig } from './auth/google-oidc.js';
import { createGoogleAuthRouter } from './routes/google-auth.js';
import { createCustomerAccountService } from './auth/customer-account.service.js';
import { createNotifyMailer, type Mailer } from './mail/mailer.js';
import { createPermissionCache } from './auth/permissions.js';
import { createAuditLogger } from './audit/audit-logger.js';
import { importSigningKey } from './auth/signing-keys.js';
import { verifyCustomerAccessToken } from './auth/staff-token.js';
import { requireCustomer } from './middleware/require-customer.js';
import { cookieSpec } from './auth/cookies.js';
import { issueServiceToken, type ServiceClient } from './auth/service-token.service.js';
import { createAuthLimits } from './middleware/auth-limits.js';
import { createMemoryStore, type RateLimitStore } from './middleware/rate-limit.js';
import { createAdminLimits } from './middleware/admin-limits.js';

export interface AppDeps {
  env: Env;
  logger: AppLogger;
  pool: DbPool;
  /** Defaults to bp-notify. Tests inject a capture. */
  mailer?: Mailer;
  /** Valkey store from main.ts; defaults to memory for a single instance. Tests share one between apps. */
  rateLimitStore?: RateLimitStore;
  /** Clients allowed to ask for service tokens. Defaults to none. */
  serviceClients?: ServiceClient[];
  /** Where ended sessions are announced to the other services. */
  denylist?: Pick<SessionDenylist, 'add'>;
}

/** Builds the identity service: staff sign-in, sessions, devices, PINs, password reset, JWKS and service tokens. */
export function createApp({
  env,
  logger,
  pool,
  mailer,
  rateLimitStore,
  serviceClients = [],
  denylist,
}: AppDeps): Express {
  useSessionDenylist(denylist);
  const cookieOptions = { prefix: env.COOKIE_NAME_PREFIX, secure: env.COOKIE_SECURE };
  const csrfOrigins =
    env.CSRF_ALLOWED_ORIGINS.length > 0 ? env.CSRF_ALLOWED_ORIGINS : env.CORS_ORIGINS;
  const rateStore = rateLimitStore ?? createMemoryStore();
  const limits = createAuthLimits(rateStore, cookieSpec('device', cookieOptions).name);
  const adminLimits = createAdminLimits(rateStore);
  const permissionCache = createPermissionCache({ pool });
  const sessions = createSessionService({ pool, sessionTtlSeconds: env.STAFF_REFRESH_TTL_SECONDS });
  const pins = createPinService({ pool });
  const devices = createDeviceTokenService({
    pool,
    pins,
    sessionCapMs: env.STAFF_REMEMBERED_REFRESH_TTL_SECONDS * 1000,
  });
  const audit = createAuditLogger(logger, env.VENUE_ID);
  const mfa = createMfaService({
    pool,
    audit,
    box: createSecretBox(env.MFA_SECRET_KEY),
    limits: rateStore,
  });
  const passkeys = createPasskeyService({ pool, sessions, audit, mfa, panelUrl: env.PANEL_URL });
  const ownerFactor = createOwnerFactorService({
    pool,
    exempt: env.OWNER_FACTOR_EXEMPT,
    permissionsForRole: (roleKey) => permissionCache.get(roleKey),
  });
  const permissionsForRole: OwnerFactorService['permissionsFor'] = (role, session) =>
    ownerFactor.permissionsFor(role, session);
  const keys = env.signingKeys.map(importSigningKey);
  const signing = {
    keys,
    activeKid: env.JWT_ACTIVE_KID,
    issuer: env.JWT_ISSUER,
    audience: env.JWT_AUDIENCE_STAFF,
    clockSkewSeconds: env.JWT_CLOCK_SKEW_SECONDS,
  };
  const customerSigning = { ...signing, audience: env.JWT_AUDIENCE_CUSTOMER };
  const serviceTokens = {
    clients: serviceClients,
    keys,
    activeKid: env.JWT_ACTIVE_KID,
    issuer: env.JWT_ISSUER,
    ttlSeconds: env.SERVICE_TOKEN_TTL_SECONDS,
  };
  /** A token for the calls of identity itself, or null when it has no client for the scope. */
  const mintToken = async (scope: string): Promise<string | null> => {
    const self = serviceClients.find((client) => client.id === 'identity');
    if (self === undefined) return null;
    const issued = await issueServiceToken(self.id, self.secret, scope, serviceTokens);
    return issued === null ? null : issued.access_token;
  };
  const outboundMailer =
    mailer ??
    createNotifyMailer({
      notifyUrl: env.NOTIFY_URL,
      mintToken: () => mintToken('notifications.send'),
    });
  const customerAccount = createCustomerAccountService({ pool, sessions });
  const customerRegistration = createCustomerRegistrationService({
    pool,
    mailer: outboundMailer,
    sessions,
    venueId: env.VENUE_ID,
    customerUrl: env.CUSTOMER_URL,
  });
  const googleConfig = googleOidcConfig(env);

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
      app.use(createKeysRouter(keys, serviceTokens, limits.serviceToken));
      app.use(
        createCustomerInternalRouter({ pool, serviceSigning: { ...signing, audience: 'service' } }),
      );
      app.use(
        createStaffInternalRouter({
          pool,
          pins,
          venueId: env.VENUE_ID,
          serviceSigning: { ...signing, audience: 'service' },
        }),
      );
      app.use(
        createStaffAuthRouter({
          limits,
          adminLimits,
          selfPins: createSelfPinService({ pool, audit }),
          pins,
          mfa,
          ownerFactor,
          invitations: createStaffInvitationService({
            pool,
            mailer: outboundMailer,
            panelUrl: env.PANEL_URL,
            audit,
          }),
          pool,
          sessions,
          refreshTokens: createRefreshTokenService({ pool }),
          devices,
          magicLinks: createMagicLinkService({
            pool,
            mailer: outboundMailer,
            codePepper: env.MAGIC_LINK_CODE_PEPPER,
            sessions,
            devices,
            ownerFactor,
          }),
          audit,
          cookies: cookieOptions,
          signing,
          accessTtlSeconds: env.STAFF_ACCESS_TTL_SECONDS,
          refreshTtlSeconds: env.STAFF_REFRESH_TTL_SECONDS,
          csrfAllowedOrigins: csrfOrigins,
          permissionsForRole,
        }),
      );
      app.use(
        createStaffAdminRouter({
          adminLimits,
          cookies: cookieOptions,
          signing,
          sessions,
          permissionsForRole,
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
        createMeSecurityRouter({
          pool,
          mfa,
          passkeys,
          ownerFactor,
          cookies: cookieOptions,
          signing,
          sessions,
          permissionsForRole,
          csrfAllowedOrigins: csrfOrigins,
          editLimit: adminLimits.edit,
        }),
      );
      app.use(
        createPasskeyAuthRouter({
          limits,
          passkeys,
          devices,
          refreshTokens: createRefreshTokenService({ pool }),
          permissionsForRole,
          staffName: (staffId: string) => findStaffName(pool, staffId),
          signing,
          cookies: cookieOptions,
          accessTtlSeconds: env.STAFF_ACCESS_TTL_SECONDS,
          refreshTtlSeconds: env.STAFF_REFRESH_TTL_SECONDS,
          csrfAllowedOrigins: csrfOrigins,
        }),
      );
      app.use(
        createSecondFactorRouter({
          limits,
          pool,
          sessions,
          audit,
          devices,
          mfa,
          passkeys,
          ownerFactor,
          refreshTokens: createRefreshTokenService({ pool }),
          permissionsForRole,
          staffName: (staffId: string) => findStaffName(pool, staffId),
          signing,
          cookies: cookieOptions,
          accessTtlSeconds: env.STAFF_ACCESS_TTL_SECONDS,
          refreshTtlSeconds: env.STAFF_REFRESH_TTL_SECONDS,
          csrfAllowedOrigins: csrfOrigins,
        }),
      );
      app.use(
        createDevicesRouter({
          cookies: cookieOptions,
          signing,
          accessTtlSeconds: env.STAFF_ACCESS_TTL_SECONDS,
          sessions,
          permissionsForRole,
          csrfAllowedOrigins: csrfOrigins,
          pairLimit: limits.pair,
          adminLimits,
          pairing: createDevicePairingService({
            pool,
            audit,
            codePepper: env.MAGIC_LINK_CODE_PEPPER,
          }),
          devices: createDeviceAdminService({ pool, audit }),
        }),
      );
      app.use(
        createPasswordResetRouter({
          basePath: '/api/v1/staff/auth',
          resetRequest: staffPasswordResetRequest,
          limits,
          service: createPasswordResetService({
            pool,
            mailer: outboundMailer,
            appUrl: env.PANEL_URL,
            audit,
          }),
          csrfAllowedOrigins: csrfOrigins,
          cookiePrefix: env.COOKIE_NAME_PREFIX,
        }),
      );
      app.use(
        createCustomerAuthRouter({
          limits,
          sessions,
          refreshTokens: createRefreshTokenService({ pool }),
          registration: customerRegistration,
          loginDeps: { pool, sessions, audit },
          cookies: cookieOptions,
          signing: customerSigning,
          accessTtlSeconds: env.STAFF_ACCESS_TTL_SECONDS,
          refreshTtlSeconds: env.STAFF_REFRESH_TTL_SECONDS,
          csrfAllowedOrigins: csrfOrigins,
        }),
      );
      app.use(
        createGoogleAuthRouter({
          limits,
          signIn:
            googleConfig === null
              ? null
              : createGoogleSignInService({
                  pool,
                  provider: createGoogleOidcProvider(googleConfig),
                  sessions,
                  audit,
                  devices,
                  registration: customerRegistration,
                  ownerFactor,
                }),
          refreshTokens: createRefreshTokenService({ pool }),
          permissionsForRole,
          staffSigning: signing,
          staffName: (staffId: string) => findStaffName(pool, staffId),
          customerSigning,
          cookies: cookieOptions,
          accessTtlSeconds: env.STAFF_ACCESS_TTL_SECONDS,
          refreshTtlSeconds: env.STAFF_REFRESH_TTL_SECONDS,
          csrfAllowedOrigins: csrfOrigins,
        }),
      );
      app.use(
        createPasswordResetRouter({
          basePath: '/api/v1/auth',
          resetRequest: customerPasswordResetRequest,
          limits: { forgot: limits.customerForgot, reset: limits.reset },
          service: createPasswordResetService({
            pool,
            mailer: outboundMailer,
            appUrl: env.CUSTOMER_URL,
            audience: 'customer',
            audit,
          }),
          csrfAllowedOrigins: csrfOrigins,
          cookiePrefix: env.COOKIE_NAME_PREFIX,
        }),
      );
      app.use(
        createCustomerMeRouter({
          pool,
          requireCustomer: requireCustomer({
            accessCookieName: cookieSpec('customer_access', cookieOptions).name,
            verifyAccess: (token) => verifyCustomerAccessToken(token, customerSigning),
            isSessionActive: (sessionId, userId) => sessions.isCustomerActive(sessionId, userId),
          }),
          account: customerAccount,
          profile: createCustomerProfileService({
            pool,
            mailer: outboundMailer,
            appUrl: env.CUSTOMER_URL,
          }),
          erasure: createCustomerErasureService({
            pool,
            customersUrl: env.CUSTOMERS_URL,
            mintToken: () => mintToken('customers.erase'),
          }),
          cookies: cookieOptions,
          csrfAllowedOrigins: csrfOrigins,
        }),
      );
    },
  });
}
