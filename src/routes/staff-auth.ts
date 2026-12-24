import { staffAccessClaims } from '../auth/access-claims.js';
import { findStaffName } from '../auth/repositories/staff.repository.js';
import { findDeviceName } from '../auth/repositories/device.repository.js';
import { randomBytes } from 'node:crypto';
import { Router, type NextFunction, type Request, type Response } from 'express';
import type { AuditLogger } from '../audit/audit-logger.js';
import type { DbPool } from '../db/pool.js';
import { loginStaff, type LoginError, type PasswordLoginDeps } from '../auth/login.service.js';
import {
  loginRequestSchema,
  LOGIN_VALIDATION_MESSAGE,
  type LoginRequestDto,
} from '../auth/dto/login-request.dto.js';
import { toLoginResponseDto, type SessionGrant } from '../auth/dto/login-response.dto.js';
import type { SessionService } from '../auth/session.service.js';
import type { RefreshTokenService } from '../auth/refresh-token.service.js';
import { sendRateLimited } from '../middleware/rate-limit.js';
import type { AuthLimits } from '../middleware/auth-limits.js';
import type { AdminLimits } from '../middleware/admin-limits.js';
import { requestContext, type RequestContext } from '../middleware/request-context.js';
import {
  requireStaff,
  type StaffAuthDeps,
  type StaffPrincipal,
} from '../middleware/require-staff.js';
import { createOutbox } from '@barpraza/service-kit';
import { decodeJwt } from 'jose';
import { parseCookies } from '../middleware/cookies.js';
import { csrfProtection } from '../middleware/csrf.js';
import {
  cookieSpec,
  serializeCookie,
  clearCookieHeader,
  type CookieConfig,
  type CookieSpec,
} from '../auth/cookies.js';
import {
  signPinConfirmation,
  signStaffAccessToken,
  verifyStaffAccessToken,
  type SigningKey,
  type StaffAccessClaims,
} from '../auth/staff-token.js';
import { findUserById } from '../auth/repositories/user.repository.js';
import { withTransaction } from '../db/transaction.js';
import { findSessionById, findSessionStaffById } from '../auth/repositories/session.repository.js';
import { findStaffById, markStaffAccess } from '../auth/repositories/staff.repository.js';
import { findVenueById } from '../auth/repositories/venue.repository.js';
import type { DeviceTokenService, DeviceUnlockResult } from '../auth/device-token.service.js';
import { toDeviceViewDto } from '../auth/dto/device-view.dto.js';
import { pinRequestSchema, PIN_VALIDATION_MESSAGE } from '../auth/dto/pin-request.dto.js';
import { switchRequestSchema, SWITCH_VALIDATION_MESSAGE } from '../auth/dto/switch-request.dto.js';
import type { MfaService, SecondFactor } from '../auth/mfa.service.js';
import type { PinService } from '../auth/pin.service.js';
import {
  acceptInvitationSchema,
  inviteStaffSchema,
  invitationDetailsSchema,
  DETAILS_VALIDATION_MESSAGE,
  ACCEPT_VALIDATION_MESSAGE,
  INVITE_VALIDATION_MESSAGE,
} from '../auth/dto/staff-invitation.dto.js';
import type { StaffInvitationService } from '../auth/staff-invitation.service.js';
import { toMeViewDto } from '../auth/dto/me-view.dto.js';
import {
  magicLinkRequestSchema,
  magicLinkVerifySchema,
  MAGIC_LINK_VALIDATION_MESSAGE,
  MAGIC_LINK_VERIFY_VALIDATION_MESSAGE,
} from '../auth/dto/magic-link-request.dto.js';
import type { OwnerFactorService, PermissionSession } from '../auth/owner-factor.js';
import { askSecondFactor } from './staff-session.js';
import type { MagicLinkService } from '../auth/magic-link.service.js';
import { pickLocale } from '../mail/mailer.js';
import { selfPinSchema, SELF_PIN_VALIDATION_MESSAGE } from '../auth/dto/self-pin.dto.js';
import type { SelfPinService } from '../auth/self-pin.service.js';
import { findStaffPin } from '../auth/repositories/staff-pin.repository.js';

export interface StaffSigningConfig {
  keys: ReadonlyArray<SigningKey>;
  activeKid: string;
  issuer: string;
  audience: string;
  clockSkewSeconds: number;
}

export interface StaffAuthRouterDeps {
  limits: AuthLimits;
  adminLimits: AdminLimits;
  pool: DbPool;
  sessions: SessionService;
  refreshTokens: RefreshTokenService;
  devices: DeviceTokenService;
  magicLinks: MagicLinkService;
  audit: AuditLogger;
  cookies: CookieConfig;
  signing: StaffSigningConfig;
  accessTtlSeconds: number;
  refreshTtlSeconds: number;
  csrfAllowedOrigins: ReadonlyArray<string>;
  /** Used by requireStaff to resolve the role name into permissions. */
  permissionsForRole: StaffAuthDeps['permissionsForRole'];
  selfPins: SelfPinService;
  pins: PinService;
  mfa: MfaService;
  ownerFactor: OwnerFactorService;
  invitations: StaffInvitationService;
}

/** Every route below mounts requestContext() or requireStaff() before its handler. */
type ContextRequest = Request & { context: RequestContext };
type AuthenticatedRequest = Request & { staff: StaffPrincipal };

interface AuthCookieValues {
  access: string;
  refresh: string;
  csrf: string;
  /** Raw remembered-device token. Set only when the login asked to remember the device. */
  device?: string | undefined;
}

function verifyConfig(deps: StaffAuthRouterDeps): StaffSigningConfig {
  return deps.signing;
}

function randomToken(): string {
  return randomBytes(32).toString('base64url');
}

const ERROR_SESSION_EXPIRED = { error: { code: 'session_expired', message: 'Session expired' } };
const DEVICE_NOT_REMEMBERED = {
  error: { code: 'device_not_remembered', message: 'This device is not remembered' },
};
const WRONG_PIN = { error: { code: 'wrong_pin', message: 'Wrong PIN' } };
const DEVICE_REVOKED = { error: { code: 'device_revoked', message: 'Device is no longer valid' } };

function secondFactorOf(body: LoginRequestDto): SecondFactor | null {
  if (body.code !== undefined) return { code: body.code };
  if (body.recovery_code !== undefined) return { recoveryCode: body.recovery_code };
  return null;
}

function sendLoginError(
  res: Response,
  error: Exclude<LoginError, { kind: 'second_factor_required' }>,
): void {
  switch (error.kind) {
    case 'no_staff_access':
      res.status(403).json({
        error: { code: 'no_panel_access', message: 'No panel access for this account' },
      });
      return;
    case 'mfa_required':
      res.locals['notAFailure'] = true;
      res.status(401).json({ error: { code: 'mfa_required', message: 'A code is needed' } });
      return;
    case 'invalid_code':
      res.status(401).json({ error: { code: 'invalid_code', message: 'Wrong or used code' } });
      return;
    case 'rate_limited':
      sendRateLimited(res, error.retryAfterSeconds);
      return;
    case 'invalid_credentials':
      res
        .status(401)
        .json({ error: { code: 'invalid_credentials', message: 'Invalid credentials' } });
  }
}

export function createStaffAuthRouter(deps: StaffAuthRouterDeps): Router {
  const router = Router();
  const loginDeps: PasswordLoginDeps = {
    pool: deps.pool,
    sessions: deps.sessions,
    audit: deps.audit,
    mfa: deps.mfa,
    ownerFactor: deps.ownerFactor,
  };
  const accessSpec: CookieSpec = cookieSpec('staff_access', deps.cookies, {
    maxAgeSeconds: deps.accessTtlSeconds,
  });
  const refreshSpec: CookieSpec = cookieSpec('staff_refresh', deps.cookies, {
    maxAgeSeconds: deps.refreshTtlSeconds,
  });
  const csrfSpec: CookieSpec = cookieSpec('csrf', deps.cookies, {
    maxAgeSeconds: deps.refreshTtlSeconds,
  });
  const deviceSpec: CookieSpec = cookieSpec('device', deps.cookies);
  const csrfCookieName = `${deps.cookies.prefix}bp_csrf`;
  const csrf = csrfProtection({
    allowedOrigins: deps.csrfAllowedOrigins,
    csrfCookieName,
  });
  const staffAuthDeps: StaffAuthDeps = {
    accessCookieName: accessSpec.name,
    verifyAccess: async (token) => verifyStaffAccessToken(token, verifyConfig(deps)),
    isSessionAndStaffActive: (sid, stf) => deps.sessions.isActive(sid, stf),
    isStaffDeactivated: (sid: string, stf: string) => deps.sessions.isStaffDeactivated(sid, stf),
    permissionsForRole: deps.permissionsForRole,
  };
  const requireAuth = requireStaff(staffAuthDeps);
  const requireStaffManager = requireStaff(staffAuthDeps, 'staff.manage');
  const requireAuthOrNoPanelAccess = requireStaff(staffAuthDeps, undefined, {
    deactivatedStaffIs403: true,
  });

  /** Sets the access, refresh and CSRF cookies in one header. CSRF is readable by JS. */
  function setAuthCookies(res: Response, values: AuthCookieValues): void {
    res.setHeader('Cache-Control', 'no-store');
    const lines = [
      serializeCookie(accessSpec, values.access),
      serializeCookie(refreshSpec, values.refresh),
      serializeCookie(csrfSpec, values.csrf),
    ];
    if (values.device !== undefined) {
      lines.push(serializeCookie(deviceSpec, values.device));
    }
    res.setHeader('Set-Cookie', lines);
  }

  function clearAuthCookies(res: Response): void {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Set-Cookie', [
      clearCookieHeader(accessSpec),
      clearCookieHeader(refreshSpec),
      clearCookieHeader(csrfSpec),
    ]);
  }

  /** Expiry of the access token the guard already verified. */
  function accessExpiry(req: Request): Date {
    const token = String(parseCookies(req.headers.cookie).get(accessSpec.name));
    return new Date(Number(decodeJwt(token).exp) * 1000);
  }

  async function grantFor(role: string, session: PermissionSession): Promise<SessionGrant> {
    return {
      permissions: await deps.permissionsForRole(role, session),
      expiresAt: new Date(Date.now() + deps.accessTtlSeconds * 1000),
    };
  }

  async function issueAccessToken(claims: StaffAccessClaims): Promise<string> {
    const full = await staffAccessClaims(claims, {
      permissionsForRole: deps.permissionsForRole,
      staffName: (staffId) => findStaffName(deps.pool, staffId),
    });
    const deviceName =
      claims.dev === undefined ? null : await findDeviceName(deps.pool, claims.dev);
    if (deviceName !== null) full.device_name = deviceName;
    return signStaffAccessToken(full, verifyConfig(deps), deps.accessTtlSeconds);
  }

  /** Maps a failed PIN unlock to its status and body. Attempt counts sit at the top level. */
  function sendUnlockFailure(
    res: Response,
    failure: Exclude<DeviceUnlockResult, { ok: true }>,
  ): void {
    switch (failure.reason) {
      case 'not_remembered':
        res.status(404).json(DEVICE_NOT_REMEMBERED);
        return;
      case 'revoked':
        res.setHeader('Set-Cookie', clearCookieHeader(deviceSpec));
        res.status(401).json(DEVICE_REVOKED);
        return;
      case 'locked':
        res.status(423).json({
          error: {
            code: 'locked',
            message: 'PIN temporarily locked',
            locked_until: failure.lockedUntil.toISOString(),
          },
        });
        return;
      case 'no_pin':
        res
          .status(404)
          .json({ error: { code: 'pin_not_set', message: 'No PIN is set for this person' } });
        return;
      case 'wrong_pin':
        res.status(401).json({
          error: { code: 'wrong_pin', message: 'Wrong PIN', attempts_left: failure.attemptsLeft },
        });
        return;
    }
  }

  // ── POST /api/v1/staff/auth/login ─────────────────────────────────────────
  router.post(
    '/api/v1/staff/auth/login',
    csrf,
    deps.limits.login,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const parsed = loginRequestSchema.safeParse(req.body);
        if (!parsed.success) {
          res
            .status(400)
            .json({ error: { code: 'validation_error', message: LOGIN_VALIDATION_MESSAGE } });
          return;
        }

        const result = await loginStaff(
          loginDeps,
          parsed.data.email,
          parsed.data.password,
          (req as ContextRequest).context,
          secondFactorOf(parsed.data),
        );
        if (!result.ok) {
          if (result.error.kind === 'second_factor_required') {
            const rememberDevice = parsed.data.remember_device === true;
            await askSecondFactor(
              res,
              result.error.owed,
              { amr: 'password', rememberDevice },
              deps,
            );
          } else {
            sendLoginError(res, result.error);
          }
          return;
        }

        const refresh = await deps.refreshTokens.issue({
          sessionId: result.sessionId,
          ttlSeconds: deps.refreshTtlSeconds,
        });

        // A password sign-in proves the person, so it clears a PIN lock on this device.
        const deviceToken = parseCookies(req.headers.cookie).get(deviceSpec.name);
        if (deviceToken !== undefined && deviceToken !== '') {
          await deps.devices.clearPinLock(deviceToken, result.staff.id);
        }

        let device: string | undefined;
        let deviceId: string | null = null;
        if (parsed.data.remember_device === true) {
          const remembered = await deps.devices.remember({
            venueId: result.staff.venueId,
            staffId: result.staff.id,
            sessionId: result.sessionId,
            existingToken: parseCookies(req.headers.cookie).get(deviceSpec.name) ?? null,
          });
          device = remembered.token;
          deviceId = remembered.deviceId;
        }

        const access = await issueAccessToken({
          sub: result.user.id,
          sid: result.sessionId,
          stf: result.staff.id,
          vid: result.staff.venueId,
          rol: result.staff.role,
          ...(deviceId === null ? {} : { dev: deviceId }),
          amr: 'password',
        });
        await publishSignedIn(result.staff.venueId, result.staff.id, deviceId, 'password');
        setAuthCookies(res, { access, refresh: refresh.token, csrf: randomToken(), device });
        res
          .status(200)
          .json(
            toLoginResponseDto(
              result.user,
              result.staff,
              await grantFor(result.staff.role, { userId: result.user.id, amr: 'password' }),
            ),
          );
      } catch (error) {
        next(error);
      }
    },
  );

  // ── GET /api/v1/staff/auth/me ──────────────────────────────────────────────
  router.get(
    '/api/v1/staff/auth/me',
    requireAuthOrNoPanelAccess,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const principal = (req as AuthenticatedRequest).staff;
        const user = await findUserById(deps.pool, principal.userId);
        const staff = await findStaffById(deps.pool, principal.staffId);
        const venue = await findVenueById(deps.pool, principal.venueId);
        if (!user || !staff || !venue) {
          res.status(403).json({
            error: { code: 'no_panel_access', message: 'No panel access for this account' },
          });
          return;
        }
        res.setHeader('Cache-Control', 'no-store');
        res.status(200).json(
          toMeViewDto({
            staffId: staff.id,
            displayName: user.displayName,
            roleKey: staff.roleKey,
            roleLabel: staff.roleLabel,
            permissions: principal.permissions,
            hasPin: (await findStaffPin(deps.pool, principal.staffId)) !== null,
            expiresAt: accessExpiry(req),
          }),
        );
      } catch (error) {
        next(error);
      }
    },
  );

  // ── GET /api/v1/staff/auth/device ──────────────────────────────────────────
  // Reads only the bp_dev cookie. Never returns the token, device id or staff id.
  router.get(
    '/api/v1/staff/auth/device',
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const token = parseCookies(req.headers.cookie).get(deviceSpec.name);
        if (token === undefined || token === '') {
          res.status(404).json(DEVICE_NOT_REMEMBERED);
          return;
        }

        const lookup = await deps.devices.lookup(token);
        if (!lookup.ok && lookup.reason === 'not_remembered') {
          res.status(404).json(DEVICE_NOT_REMEMBERED);
          return;
        }
        if (!lookup.ok) {
          res.setHeader('Set-Cookie', clearCookieHeader(deviceSpec));
          res.status(401).json(DEVICE_REVOKED);
          return;
        }

        // The PIN screen runs before any login, so no csrf cookie exists yet.
        // Issue one here so the unlock POST can pass the double-submit check.
        res.setHeader('Set-Cookie', serializeCookie(csrfSpec, randomToken()));
        res.status(200).json(toDeviceViewDto(lookup.device, new Date()));
      } catch (error) {
        next(error);
      }
    },
  );

  // ── DELETE /api/v1/staff/auth/device ───────────────────────────────────────
  // "Forget this device": revokes the device and its sessions, then clears the
  // cookie. Needs no login, so the PIN screen can call it. Always 204, so a repeat
  // is harmless.
  router.delete(
    '/api/v1/staff/auth/device',
    csrf,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const token = parseCookies(req.headers.cookie).get(deviceSpec.name);
        if (token !== undefined && token !== '') {
          await deps.devices.forget(token);
        }
        res.setHeader('Set-Cookie', clearCookieHeader(deviceSpec));
        res.status(204).end();
      } catch (error) {
        next(error);
      }
    },
  );

  // ── GET /api/v1/staff/auth/csrf ────────────────────────────────────────────
  // Issues the bp_csrf cookie for pages that run before any sign-in, such as the
  // magic-link request form. Safe method, so no CSRF header is needed.
  router.get('/api/v1/staff/auth/csrf', (_req: Request, res: Response): void => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Set-Cookie', serializeCookie(csrfSpec, randomToken()));
    res.status(204).end();
  });

  // ── POST /api/v1/staff/auth/magic-link ─────────────────────────────────────
  // Always 202 for a well-formed request, whether or not the email has an account,
  // so the response reveals nothing about accounts. Only rate limiting differs.
  router.post(
    '/api/v1/staff/auth/magic-link',
    csrf,
    deps.limits.magicLink,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const parsed = magicLinkRequestSchema.safeParse(req.body);
        if (!parsed.success) {
          res
            .status(400)
            .json({ error: { code: 'validation_error', message: MAGIC_LINK_VALIDATION_MESSAGE } });
          return;
        }

        const context = (req as ContextRequest).context;
        const outcome = await deps.magicLinks.request({
          email: parsed.data.email,
          ipHash: context.ipHash,
          locale: pickLocale(req.headers['accept-language']),
          rememberDevice: parsed.data.remember_device === true,
        });
        if (typeof outcome !== 'string') {
          res.setHeader('Retry-After', String(outcome.retryAfterSeconds));
          res.status(429).json({
            error: { code: 'rate_limited', message: 'Too many requests. Try again later.' },
          });
          return;
        }
        res.status(202).end();
      } catch (error) {
        next(error);
      }
    },
  );

  // ── POST /api/v1/staff/auth/magic-link/verify ──────────────────────────────
  // POST, not GET, so email link scanners that open URLs do not spend the link.
  // The token travels in the body, never in the URL, so it is not logged.
  router.post(
    '/api/v1/staff/auth/magic-link/verify',
    csrf,
    deps.limits.magicLinkVerify,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const parsed = magicLinkVerifySchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({
            error: { code: 'validation_error', message: MAGIC_LINK_VERIFY_VALIDATION_MESSAGE },
          });
          return;
        }

        const context = (req as ContextRequest).context;
        const existing = parseCookies(req.headers.cookie).get(deviceSpec.name);
        const signInInput = {
          ipHash: context.ipHash,
          userAgent: context.userAgent,
          existingDeviceToken: existing === undefined || existing === '' ? null : existing,
        };
        const body = parsed.data;
        const result =
          'token' in body
            ? await deps.magicLinks.verify(body.token, signInInput)
            : await deps.magicLinks.verifyCode({
                ...signInInput,
                email: body.email,
                code: body.code,
              });
        if (!result.ok) {
          if (result.reason === 'second_factor_required') {
            const { owed, rememberDevice } = result;
            await askSecondFactor(res, owed, { amr: 'magic_link', rememberDevice }, deps);
          } else if (result.reason === 'invalid_link') {
            res.status(400).json({ error: { code: 'invalid_link', message: 'Link is not valid' } });
          } else if (result.reason === 'invalid_code') {
            res.status(400).json({
              error: {
                code: 'invalid_code',
                message: 'Code is not valid',
                attempts_left: result.attemptsLeft ?? 0,
              },
            });
          } else if (result.reason === 'rate_limited') {
            res.setHeader('Retry-After', String(result.retryAfterSeconds));
            res.status(429).json({
              error: { code: 'rate_limited', message: 'Too many attempts. Try again later.' },
            });
          } else if (result.reason === 'link_expired') {
            res
              .status(410)
              .json({ error: { code: 'link_expired', message: 'Link expired or already used' } });
          } else {
            res.status(403).json({
              error: { code: 'no_panel_access', message: 'No panel access for this account' },
            });
          }
          return;
        }

        const { signIn } = result;
        const access = await issueAccessToken({
          sub: signIn.user.id,
          sid: signIn.sessionId,
          stf: signIn.staff.id,
          vid: signIn.staff.venueId,
          rol: signIn.staff.roleKey,
          amr: 'magic_link',
        });
        const refresh = await deps.refreshTokens.issue({
          sessionId: signIn.sessionId,
          ttlSeconds: deps.refreshTtlSeconds,
        });
        await publishSignedIn(signIn.staff.venueId, signIn.staff.id, signIn.deviceId, 'magic_link');
        setAuthCookies(res, {
          access,
          refresh: refresh.token,
          csrf: randomToken(),
          device: signIn.deviceToken,
        });
        // Same body as a password sign-in, which the staff app already reads.
        res.status(200).json(
          toLoginResponseDto(
            signIn.user,
            {
              id: signIn.staff.id,
              venueId: signIn.staff.venueId,
              role: signIn.staff.roleKey,
            },
            await grantFor(signIn.staff.roleKey, { userId: signIn.user.id, amr: 'magic_link' }),
          ),
        );
      } catch (error) {
        next(error);
      }
    },
  );

  // ── PUT /api/v1/staff/me/pin ───────────────────────────────────────────────
  // Forgot PIN: the person sets their own new PIN. Needs a full sign-in (password,
  // Google or magic link), never a PIN session. Clears the staff and device lock.
  router.put(
    '/api/v1/staff/me/pin',
    csrf,
    requestContext(),
    requireAuth,
    deps.adminLimits.pin,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const principal = (req as AuthenticatedRequest).staff;
        if (principal.amr === 'pin') {
          res.status(403).json({
            error: {
              code: 'pin_session_not_allowed',
              message: 'A PIN session cannot set a PIN. Sign in with your password or a link.',
            },
          });
          return;
        }

        const parsed = selfPinSchema.safeParse(req.body);
        if (!parsed.success) {
          res
            .status(400)
            .json({ error: { code: 'validation_error', message: SELF_PIN_VALIDATION_MESSAGE } });
          return;
        }

        // Only the device this person remembered is unlocked, never another person's.
        const context = (req as ContextRequest).context;
        const token = parseCookies(req.headers.cookie).get(deviceSpec.name);
        const lookup =
          token === undefined || token === '' ? null : await deps.devices.lookup(token);
        const deviceId =
          lookup?.ok === true && lookup.device.rememberedStaffId === principal.staffId
            ? lookup.device.deviceId
            : null;

        const result = await deps.selfPins.setOwnPin({
          userId: principal.userId,
          staffId: principal.staffId,
          pin: parsed.data.new_pin,
          ipHash: context.ipHash,
          deviceId,
        });
        if (!result.ok && result.reason === 'rate_limited') {
          res.setHeader('Retry-After', String(result.retryAfterSeconds));
          res.status(429).json({
            error: { code: 'rate_limited', message: 'Too many attempts. Try again later.' },
          });
          return;
        }
        if (!result.ok) {
          res.status(422).json({
            error: {
              code: 'weak_pin',
              message: 'PIN does not meet the rules',
              reasons: result.problems,
            },
          });
          return;
        }
        res.status(204).end();
      } catch (error) {
        next(error);
      }
    },
  );

  // ── POST /api/v1/staff/auth/pin ────────────────────────────────────────────
  // Unlocks the person remembered on this device. The device comes from the
  // bp_dev cookie only, never from a header.
  router.post(
    '/api/v1/staff/auth/pin',
    csrf,
    deps.limits.pin,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const parsed = pinRequestSchema.safeParse(req.body);
        if (!parsed.success) {
          res
            .status(400)
            .json({ error: { code: 'validation_error', message: PIN_VALIDATION_MESSAGE } });
          return;
        }

        const token = parseCookies(req.headers.cookie).get(deviceSpec.name);
        if (token === undefined || token === '') {
          res.status(404).json(DEVICE_NOT_REMEMBERED);
          return;
        }

        const result = await deps.devices.unlock(token, parsed.data.pin);
        if (!result.ok) {
          sendUnlockFailure(res, result);
          return;
        }

        const { device } = result;
        const staff = await findStaffById(deps.pool, device.rememberedStaffId);
        const user = staff === null ? null : await findUserById(deps.pool, staff.userId);
        if (staff === null || user === null) {
          res.setHeader('Set-Cookie', clearCookieHeader(deviceSpec));
          res.status(401).json(DEVICE_REVOKED);
          return;
        }

        const context = (req as ContextRequest).context;
        const created = await deps.sessions.create({
          userId: user.id,
          staffId: staff.id,
          ipHash: context.ipHash,
          userAgent: context.userAgent,
          authMethod: 'pin',
        });
        await deps.devices.bindSession(created.sessionId, device.deviceId);
        await markStaffAccess(deps.pool, staff.id, new Date(), 'panel');

        const access = await issueAccessToken({
          sub: user.id,
          sid: created.sessionId,
          stf: staff.id,
          vid: staff.venueId,
          rol: staff.roleKey,
          dev: device.deviceId,
          amr: 'pin',
        });
        const refresh = await deps.refreshTokens.issue({
          sessionId: created.sessionId,
          ttlSeconds: deps.refreshTtlSeconds,
        });

        await publishSignedIn(staff.venueId, staff.id, device.deviceId, 'pin');
        setAuthCookies(res, {
          access,
          refresh: refresh.token,
          csrf: randomToken(),
          device: result.token,
        });
        res
          .status(200)
          .json(
            toLoginResponseDto(
              { id: user.id, email: user.email, displayName: user.displayName },
              { id: staff.id, venueId: staff.venueId, role: staff.roleKey },
              await grantFor(staff.roleKey, { userId: user.id, amr: 'pin' }),
            ),
          );
      } catch (error) {
        next(error);
      }
    },
  );

  // ── POST /api/v1/staff/auth/refresh ────────────────────────────────────────
  router.post(
    '/api/v1/staff/auth/refresh',
    csrf,
    deps.limits.refresh,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const token = parseCookies(req.headers.cookie).get(refreshSpec.name);
        if (!token) {
          clearAuthCookies(res);
          res.status(401).json(ERROR_SESSION_EXPIRED);
          return;
        }

        const rotated = await deps.refreshTokens.rotate(token, deps.refreshTtlSeconds);
        if (!rotated.ok) {
          clearAuthCookies(res);
          if (rotated.reason === 'reuse_detected') {
            await deps.sessions.revoke(rotated.sessionId);
          }
          const code = rotated.reason === 'reuse_detected' ? 'refresh_reuse' : 'session_expired';
          const message =
            rotated.reason === 'reuse_detected' ? 'Refresh token reused' : 'Session expired';
          res.status(401).json({ error: { code, message } });
          return;
        }

        const staff = await findSessionStaffById(deps.pool, rotated.sessionId);
        if (!staff) {
          clearAuthCookies(res);
          res.status(401).json(ERROR_SESSION_EXPIRED);
          return;
        }

        const extendedUntil = await deps.sessions.refresh(rotated.sessionId);
        if (extendedUntil === null) {
          clearAuthCookies(res);
          res.status(401).json(ERROR_SESSION_EXPIRED);
          return;
        }

        const access = await issueAccessToken({
          sub: staff.userId,
          sid: rotated.sessionId,
          stf: staff.staffId,
          vid: staff.venueId,
          rol: staff.role,
          amr: staff.amr,
        });
        setAuthCookies(res, {
          access,
          refresh: rotated.issued.token,
          csrf: randomToken(),
        });
        res.status(204).end();
      } catch (error) {
        next(error);
      }
    },
  );

  /** Writes staff.signed_in to the outbox so ops knows who signed in where. */
  async function publishSignedIn(
    venueId: string,
    staffId: string,
    deviceId: string | null,
    method: string,
  ): Promise<void> {
    await withTransaction(deps.pool, (conn) =>
      createOutbox({ producer: 'identity', venueId }).enqueue(conn, 'staff.signed_in', {
        staff_id: staffId,
        device_id: deviceId,
        method,
        surface: 'panel',
      }),
    );
  }

  /** Ends every session and refresh token of the person who owns the given session. */
  async function revokeEverywhere(sessionId: string): Promise<void> {
    const session = await findSessionById(deps.pool, sessionId);
    if (session === null) return;
    const count = await deps.sessions.revokeAllForUser(session.userId);
    await deps.refreshTokens.revokeAllForUser(session.userId);
    await withTransaction(deps.pool, (conn) =>
      deps.audit.record({ type: 'session.revoked_all', userId: session.userId, count }, conn),
    );
  }

  // ── POST /api/v1/staff/auth/logout ─────────────────────────────────────────
  // Needs a session cookie, the access or the refresh one, so a client whose access
  // token expired can still end its session. Without either, 401.
  router.post(
    '/api/v1/staff/auth/logout',
    csrf,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const cookies = parseCookies(req.headers.cookie);
        const accessToken = cookies.get(accessSpec.name) ?? '';
        const refreshToken = cookies.get(refreshSpec.name) ?? '';
        if (accessToken === '' && refreshToken === '') {
          res.status(401).json(ERROR_SESSION_EXPIRED);
          return;
        }
        if (refreshToken !== '') {
          // Look the token up without consuming it: logout must not trip the
          // reuse detector for the client's next request.
          const record = await deps.refreshTokens.findByToken(refreshToken);
          if (record !== null) {
            await deps.sessions.revoke(record.sessionId);
            await deps.refreshTokens.revokeFamily(record.familyId);
            if (req.query.all === 'true') {
              await revokeEverywhere(record.sessionId);
            }
          }
        } else {
          const claims = await verifyStaffAccessToken(accessToken, verifyConfig(deps));
          if (claims !== null) {
            await deps.sessions.revoke(claims.sid);
            if (req.query.all === 'true') {
              await revokeEverywhere(claims.sid);
            }
          }
        }
        clearAuthCookies(res);
        res.status(204).end();
      } catch (error) {
        next(error);
      }
    },
  );

  // ── POST /api/v1/staff/auth/switch ─────────────────────────────────────────
  // On a shared tablet a signed-in person hands the device to a colleague of the
  // same venue, who proves it with their own PIN. The old session ends.
  router.post(
    '/api/v1/staff/auth/switch',
    csrf,
    deps.limits.pin,
    requireAuth,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const parsed = switchRequestSchema.safeParse(req.body);
        if (!parsed.success) {
          res
            .status(400)
            .json({ error: { code: 'validation_error', message: SWITCH_VALIDATION_MESSAGE } });
          return;
        }

        const current = (req as AuthenticatedRequest).staff;
        const target = await findStaffById(deps.pool, parsed.data.staff_id);
        const user = target === null ? null : await findUserById(deps.pool, target.userId);
        if (target === null || user === null || target.venueId !== current.venueId) {
          res.status(401).json(WRONG_PIN);
          return;
        }

        const verdict = await deps.pins.verify(target.id, parsed.data.pin);
        if (!verdict.ok) {
          if (verdict.reason === 'locked') {
            res.status(423).json({
              error: {
                code: 'locked',
                message: 'PIN temporarily locked',
                locked_until: verdict.lockedUntil.toISOString(),
              },
            });
            return;
          }
          const attemptsLeft = verdict.reason === 'wrong_pin' ? verdict.attemptsLeft : undefined;
          res.status(401).json({
            error: {
              ...WRONG_PIN.error,
              ...(attemptsLeft === undefined ? {} : { attempts_left: attemptsLeft }),
            },
          });
          return;
        }

        const context = (req as ContextRequest).context;
        const created = await deps.sessions.create({
          userId: user.id,
          staffId: target.id,
          ipHash: context.ipHash,
          userAgent: context.userAgent,
          authMethod: 'pin',
        });
        if (current.deviceId !== null) {
          await deps.devices.bindSession(created.sessionId, current.deviceId);
        }
        await markStaffAccess(deps.pool, target.id, new Date(), 'panel');

        await deps.sessions.revoke(current.sessionId);
        const oldRefresh = parseCookies(req.headers.cookie).get(refreshSpec.name);
        const oldRecord =
          oldRefresh === undefined ? null : await deps.refreshTokens.findByToken(oldRefresh);
        if (oldRecord !== null && oldRecord.sessionId === current.sessionId) {
          await deps.refreshTokens.revokeFamily(oldRecord.familyId);
        }

        await withTransaction(deps.pool, (conn) =>
          deps.audit.record(
            {
              type: 'session.switched',
              sessionId: created.sessionId,
              userId: user.id,
              staffId: target.id,
              fromStaffId: current.staffId,
            },
            conn,
          ),
        );

        const access = await issueAccessToken({
          sub: user.id,
          sid: created.sessionId,
          stf: target.id,
          vid: target.venueId,
          rol: target.roleKey,
          ...(current.deviceId === null ? {} : { dev: current.deviceId }),
          amr: 'pin',
        });
        const refresh = await deps.refreshTokens.issue({
          sessionId: created.sessionId,
          ttlSeconds: deps.refreshTtlSeconds,
        });
        await publishSignedIn(target.venueId, target.id, current.deviceId, 'switch');
        setAuthCookies(res, { access, refresh: refresh.token, csrf: randomToken() });
        res
          .status(200)
          .json(
            toLoginResponseDto(
              { id: user.id, email: user.email, displayName: user.displayName },
              { id: target.id, venueId: target.venueId, role: target.roleKey },
              await grantFor(target.roleKey, { userId: user.id, amr: 'pin' }),
            ),
          );
      } catch (error) {
        next(error);
      }
    },
  );

  // ── POST /api/v1/staff ─────────────────────────────────────────────────────
  // "Añadir persona": creates an inactive staff member and emails a 48 h link.
  /** Checks the PIN of the signed-in person before a sensitive change. Needs settings.manage. */
  router.post(
    '/api/v1/staff/auth/confirm-pin',
    csrf,
    deps.limits.pin,
    requireStaff(staffAuthDeps, 'settings.manage'),
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const parsed = pinRequestSchema.safeParse(req.body);
        if (!parsed.success) {
          res
            .status(400)
            .json({ error: { code: 'validation_error', message: PIN_VALIDATION_MESSAGE } });
          return;
        }

        const current = (req as AuthenticatedRequest).staff;
        const verdict = await deps.pins.verify(current.staffId, parsed.data.pin);
        if (verdict.ok) {
          const proof = await signPinConfirmation(
            { stf: current.staffId, sid: current.sessionId },
            verifyConfig(deps),
          );
          res.setHeader('X-Pin-Confirmation', proof);
          res.status(204).end();
          return;
        }
        if (verdict.reason === 'locked') {
          res.status(423).json({
            error: {
              code: 'locked',
              message: 'PIN temporarily locked',
              locked_until: verdict.lockedUntil.toISOString(),
            },
          });
          return;
        }
        const attemptsLeft = verdict.reason === 'wrong_pin' ? verdict.attemptsLeft : undefined;
        res.status(401).json({
          error: {
            ...WRONG_PIN.error,
            ...(attemptsLeft === undefined ? {} : { attempts_left: attemptsLeft }),
          },
        });
      } catch (error) {
        next(error);
      }
    },
  );

  router.post(
    '/api/v1/staff',
    csrf,
    requestContext(),
    requireStaffManager,
    deps.adminLimits.invite,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const parsed = inviteStaffSchema.safeParse(req.body);
        if (!parsed.success) {
          res
            .status(400)
            .json({ error: { code: 'validation_error', message: INVITE_VALIDATION_MESSAGE } });
          return;
        }

        const principal = (req as AuthenticatedRequest).staff;
        const result = await deps.invitations.invite({
          venueId: principal.venueId,
          invitedBy: principal.staffId,
          actorRoleKey: principal.role,
          displayName: parsed.data.display_name,
          email: parsed.data.email,
          roleId: parsed.data.role_id,
          locale: pickLocale(req.headers['accept-language']),
        });
        if (!result.ok && result.reason === 'role_not_found') {
          res.status(422).json({ error: { code: 'role_not_found', message: 'Unknown role' } });
          return;
        }
        if (!result.ok && result.reason === 'forbidden') {
          res
            .status(403)
            .json({ error: { code: 'forbidden', message: 'Insufficient permissions' } });
          return;
        }
        if (!result.ok) {
          res
            .status(409)
            .json({ error: { code: 'already_staff', message: 'This person already has access' } });
          return;
        }
        res
          .status(201)
          .json({ staff_id: result.staffId, expires_at: result.expiresAt.toISOString() });
      } catch (error) {
        next(error);
      }
    },
  );

  // ── POST /api/v1/staff/auth/invite/details ─────────────────────────────────
  // What the invitation page shows before the person chooses a password.
  router.post(
    '/api/v1/staff/auth/invite/details',
    csrf,
    deps.limits.inviteAccept,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const parsed = invitationDetailsSchema.safeParse(req.body);
        if (!parsed.success) {
          res
            .status(400)
            .json({ error: { code: 'validation_error', message: DETAILS_VALIDATION_MESSAGE } });
          return;
        }
        const found = await deps.invitations.details(parsed.data.token);
        if (!found) {
          res.status(400).json({ error: { code: 'invalid_link', message: 'Link is not valid' } });
          return;
        }
        res.json({
          state: found.state,
          display_name: found.displayName,
          email: found.email,
          role_name: found.roleName,
          invited_by_name: found.invitedByName,
          sent_at: found.sentAt.toISOString(),
          expires_at: found.expiresAt.toISOString(),
        });
      } catch (error) {
        next(error);
      }
    },
  );

  // ── POST /api/v1/staff/auth/invite/accept ──────────────────────────────────
  // The invited person chooses a password and a PIN, becomes active and is signed in.
  router.post(
    '/api/v1/staff/auth/invite/accept',
    csrf,
    deps.limits.inviteAccept,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const parsed = acceptInvitationSchema.safeParse(req.body);
        if (!parsed.success) {
          res
            .status(400)
            .json({ error: { code: 'validation_error', message: ACCEPT_VALIDATION_MESSAGE } });
          return;
        }

        const result = await deps.invitations.accept({
          token: parsed.data.token,
          password: parsed.data.password,
          pin: parsed.data.pin,
          displayName: parsed.data.display_name,
        });
        if (!result.ok) {
          if (result.reason === 'weak_password') {
            res.status(422).json({
              error: {
                code: 'weak_password',
                message: 'Password does not meet the rules',
                reasons: result.problems,
              },
            });
          } else if (result.reason === 'weak_pin') {
            res.status(422).json({
              error: {
                code: 'weak_pin',
                message: 'PIN does not meet the rules',
                reasons: result.problems,
              },
            });
          } else if (result.reason === 'invalid_link') {
            res.status(400).json({ error: { code: 'invalid_link', message: 'Link is not valid' } });
          } else {
            res
              .status(410)
              .json({ error: { code: 'link_expired', message: 'Link expired or already used' } });
          }
          return;
        }

        const { user, staff } = result;
        const owed = await deps.ownerFactor.owed(user.id, staff);
        if (owed !== null) {
          await askSecondFactor(res, owed, { amr: 'password', rememberDevice: false }, deps);
          return;
        }
        const context = (req as ContextRequest).context;
        const created = await deps.sessions.create({
          userId: user.id,
          staffId: staff.id,
          ipHash: context.ipHash,
          userAgent: context.userAgent,
        });
        await markStaffAccess(deps.pool, staff.id, new Date(), 'panel');
        const access = await issueAccessToken({
          sub: user.id,
          sid: created.sessionId,
          stf: staff.id,
          vid: staff.venueId,
          rol: staff.roleKey,
          amr: 'password',
        });
        const refresh = await deps.refreshTokens.issue({
          sessionId: created.sessionId,
          ttlSeconds: deps.refreshTtlSeconds,
        });
        await publishSignedIn(staff.venueId, staff.id, null, 'invite');
        setAuthCookies(res, { access, refresh: refresh.token, csrf: randomToken() });
        res
          .status(200)
          .json(
            toLoginResponseDto(
              { id: user.id, email: user.email, displayName: user.displayName },
              { id: staff.id, venueId: staff.venueId, role: staff.roleKey },
              await grantFor(staff.roleKey, { userId: user.id, amr: 'password' }),
            ),
          );
      } catch (error) {
        next(error);
      }
    },
  );

  return router;
}
