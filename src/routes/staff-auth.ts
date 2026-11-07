import { randomBytes } from 'node:crypto';
import { Router, type NextFunction, type Request, type Response } from 'express';
import type { AuditLogger } from '../audit/audit-logger.js';
import type { DbPool } from '../db/pool.js';
import { loginStaff, type LoginDeps } from '../auth/login.service.js';
import { loginRequestSchema, LOGIN_VALIDATION_MESSAGE } from '../auth/dto/login-request.dto.js';
import { toLoginResponseDto } from '../auth/dto/login-response.dto.js';
import type { SessionService } from '../auth/session.service.js';
import type { RefreshTokenService } from '../auth/refresh-token.service.js';
import { createLoginLimiter } from '../middleware/rate-limit.js';
import { requestContext } from '../middleware/request-context.js';
import { requireStaff, type StaffAuthDeps } from '../middleware/require-staff.js';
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
  signStaffAccessToken,
  verifyStaffAccessToken,
  type SigningKey,
  type StaffAccessClaims,
} from '../auth/staff-token.js';
import { findUserById } from '../auth/repositories/user.repository.js';
import { findSessionById } from '../auth/repositories/session.repository.js';
import { findStaffById } from '../auth/repositories/staff.repository.js';
import { findVenueById } from '../auth/repositories/venue.repository.js';

export interface StaffSigningConfig {
  keys: ReadonlyArray<SigningKey>;
  activeKid: string;
  issuer: string;
  audience: string;
  clockSkewSeconds: number;
}

export interface StaffAuthRouterDeps {
  pool: DbPool;
  sessions: SessionService;
  refreshTokens: RefreshTokenService;
  audit: AuditLogger;
  cookies: CookieConfig;
  signing: StaffSigningConfig;
  accessTtlSeconds: number;
  refreshTtlSeconds: number;
  csrfAllowedOrigins: ReadonlyArray<string>;
  /** Used by requireStaff to resolve the role name into permissions. */
  permissionsForRole: StaffAuthDeps['permissionsForRole'];
}

function verifyConfig(deps: StaffAuthRouterDeps): StaffSigningConfig {
  return deps.signing;
}

function randomToken(): string {
  return randomBytes(32).toString('base64url');
}

const ERROR_SESSION_EXPIRED = { error: { code: 'session_expired', message: 'Session expired' } };
interface SessionStaff {
  userId: string;
  staffId: string;
  venueId: string;
  role: string;
  amr: 'password' | 'pin' | 'google';
}

export function createStaffAuthRouter(deps: StaffAuthRouterDeps): Router {
  const router = Router();
  const loginLimiter = createLoginLimiter();
  const loginDeps: LoginDeps = { pool: deps.pool, sessions: deps.sessions, audit: deps.audit };
  const accessSpec: CookieSpec = cookieSpec('staff_access', deps.cookies, {
    maxAgeSeconds: deps.accessTtlSeconds,
  });
  const refreshSpec: CookieSpec = cookieSpec('staff_refresh', deps.cookies, {
    maxAgeSeconds: deps.refreshTtlSeconds,
  });
  const csrfSpec: CookieSpec = cookieSpec('csrf', deps.cookies, {
    maxAgeSeconds: deps.refreshTtlSeconds,
  });
  const csrfCookieName = `${deps.cookies.prefix}bp_csrf`;
  const csrf = csrfProtection({
    allowedOrigins: deps.csrfAllowedOrigins,
    csrfCookieName,
  });
  const requireAuth = requireStaff({
    accessCookieName: accessSpec.name,
    verifyAccess: async (token) => verifyStaffAccessToken(token, verifyConfig(deps)),
    isSessionAndStaffActive: (sid, stf) => deps.sessions.isActive(sid, stf),
    permissionsForRole: deps.permissionsForRole,
  });

  async function findSessionStaff(sessionId: string): Promise<SessionStaff | null> {
    const session = await findSessionById(deps.pool, sessionId);
    if (!session) return null;
    const staff = await findStaffById(deps.pool, session.staffId);
    if (!staff) return null;
    return {
      userId: session.userId,
      staffId: staff.id,
      venueId: staff.venueId,
      role: staff.roleName,
      amr: session.authMethod,
    };
  }

  function setAuthCookies(res: Response, access: string, refresh: string): void {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Set-Cookie', [
      serializeCookie(accessSpec, access),
      serializeCookie(refreshSpec, refresh),
    ]);
  }

  /** Issues a fresh CSRF token; readable by JS so the client can echo it back. */
  function setCsrfCookie(res: Response): string {
    const token = randomToken();
    const existing = res.getHeader('Set-Cookie');
    const lines = Array.isArray(existing)
      ? existing.map(String)
      : typeof existing === 'string'
        ? [existing]
        : [];
    res.setHeader('Set-Cookie', [...lines, serializeCookie(csrfSpec, token)]);
    return token;
  }

  function clearAuthCookies(res: Response): void {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Set-Cookie', [
      clearCookieHeader(accessSpec),
      clearCookieHeader(refreshSpec),
      clearCookieHeader(csrfSpec),
    ]);
  }

  function issueAccessToken(claims: StaffAccessClaims): Promise<string> {
    return signStaffAccessToken(claims, verifyConfig(deps), deps.accessTtlSeconds);
  }

  // ── POST /api/v1/staff/auth/login ─────────────────────────────────────────
  router.post(
    '/api/v1/staff/auth/login',
    loginLimiter,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const parsed = loginRequestSchema.safeParse(req.body);
        if (!parsed.success) {
          res
            .status(400)
            .json({ error: { code: 'VALIDATION_ERROR', message: LOGIN_VALIDATION_MESSAGE } });
          return;
        }
        const context = req.context;
        if (!context) {
          throw new Error('requestContext middleware not mounted');
        }

        const result = await loginStaff(
          loginDeps,
          parsed.data.email,
          parsed.data.password,
          context,
        );
        if (!result.ok) {
          if (result.error.kind === 'no_staff_access') {
            res
              .status(403)
              .json({ error: { code: 'FORBIDDEN', message: 'No panel access for this account' } });
            return;
          }
          res
            .status(401)
            .json({ error: { code: 'INVALID_CREDENTIALS', message: 'Invalid credentials' } });
          return;
        }

        const access = await issueAccessToken({
          sub: result.user.id,
          sid: result.sessionId,
          stf: result.staff.id,
          vid: result.staff.venueId,
          rol: result.staff.role,
          amr: 'password',
        });
        const refresh = await deps.refreshTokens.issue({
          sessionId: result.sessionId,
          ttlSeconds: deps.refreshTtlSeconds,
        });

        setAuthCookies(res, access, refresh.token);
        setCsrfCookie(res);
        res.status(200).json(toLoginResponseDto(result.user, result.staff));
      } catch (error) {
        next(error);
      }
    },
  );

  // ── GET /api/v1/staff/auth/me ──────────────────────────────────────────────
  router.get(
    '/api/v1/staff/auth/me',
    requireAuth,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const principal = req.staff;
        if (!principal) {
          throw new Error('requireStaff did not attach a principal');
        }
        const user = await findUserById(deps.pool, principal.userId);
        const staff = await findStaffById(deps.pool, principal.staffId);
        const venue = await findVenueById(deps.pool, principal.venueId);
        if (!user || !staff) {
          // The token is structurally valid but no longer maps to a live staff
          // member: this is a dead session, not a permission problem.
          res.status(401).json(ERROR_SESSION_EXPIRED);
          return;
        }
        res.setHeader('Cache-Control', 'no-store');
        res.status(200).json({
          user: { id: user.id, email: user.email, displayName: user.displayName },
          staff_member: { id: staff.id, venueId: staff.venueId },
          role: staff.roleName,
          permissions: principal.permissions,
          venue: venue ? { id: venue.id, name: venue.name } : null,
          device: principal.deviceId === null ? null : { id: principal.deviceId },
          session: {
            id: principal.sessionId,
            surface: 'panel',
            auth_method: principal.amr,
          },
        });
      } catch (error) {
        next(error);
      }
    },
  );

  // ── POST /api/v1/staff/auth/refresh ────────────────────────────────────────
  router.post(
    '/api/v1/staff/auth/refresh',
    csrf,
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
          const code = rotated.reason === 'reuse_detected' ? 'refresh_reuse' : 'session_expired';
          const message =
            rotated.reason === 'reuse_detected' ? 'Refresh token reused' : 'Session expired';
          if (rotated.reason === 'reuse_detected' && rotated.sessionId) {
            await deps.sessions.revoke(rotated.sessionId);
          }
          res.status(401).json({ error: { code, message } });
          return;
        }

        const session = await deps.sessions.refresh(rotated.sessionId);
        if (session === null) {
          clearAuthCookies(res);
          res.status(401).json(ERROR_SESSION_EXPIRED);
          return;
        }

        const staffRecord = await findSessionStaff(rotated.sessionId);
        if (!staffRecord) {
          clearAuthCookies(res);
          res.status(401).json(ERROR_SESSION_EXPIRED);
          return;
        }

        const access = await issueAccessToken({
          sub: staffRecord.userId,
          sid: rotated.sessionId,
          stf: staffRecord.staffId,
          vid: staffRecord.venueId,
          rol: staffRecord.role,
          amr: staffRecord.amr,
        });
        setAuthCookies(res, access, rotated.issued.token);
        setCsrfCookie(res);
        res.status(204).end();
      } catch (error) {
        next(error);
      }
    },
  );

  // ── POST /api/v1/staff/auth/logout ─────────────────────────────────────────
  // Accepts either a live access cookie or only the refresh cookie, so a client
  // whose access token expired can still end its session.
  router.post(
    '/api/v1/staff/auth/logout',
    csrf,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const cookies = parseCookies(req.headers.cookie);
        const refreshToken = cookies.get(refreshSpec.name);
        if (refreshToken !== undefined && refreshToken !== '') {
          // Look the token up without consuming it: logout must not trip the
          // reuse detector for the client's next request.
          const record = await deps.refreshTokens.findByToken(refreshToken);
          if (record !== null) {
            await deps.sessions.revoke(record.sessionId);
            await deps.refreshTokens.revokeFamily(record.familyId);
          }
        }
        clearAuthCookies(res);
        res.status(204).end();
      } catch (error) {
        next(error);
      }
    },
  );

  return router;
}
