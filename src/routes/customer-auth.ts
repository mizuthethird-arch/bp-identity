import { randomBytes } from 'node:crypto';
import { Router, type NextFunction, type Request, type Response } from 'express';
import type { RefreshTokenService } from '../auth/refresh-token.service.js';
import type { SessionService } from '../auth/session.service.js';
import type { SessionRecord } from '../auth/repositories/session.repository.js';
import type { CustomerRegistrationService } from '../auth/customer-registration.service.js';
import { loginCustomer, type CustomerLoginDeps } from '../auth/customer-login.service.js';
import {
  customerLoginSchema,
  customerRegisterSchema,
  CUSTOMER_LOGIN_VALIDATION_MESSAGE,
  CUSTOMER_REGISTER_VALIDATION_MESSAGE,
} from '../auth/dto/customer-auth.dto.js';
import { toCustomerProfileDto } from '../auth/dto/customer-view.dto.js';
import {
  clearCookieHeader,
  cookieSpec,
  serializeCookie,
  type CookieConfig,
  type CookieSpec,
} from '../auth/cookies.js';
import { signCustomerAccessToken, type StaffTokenConfig } from '../auth/staff-token.js';
import type { AuthLimits } from '../middleware/auth-limits.js';
import { csrfProtection } from '../middleware/csrf.js';
import { parseCookies } from '../middleware/cookies.js';
import { requestContext, type RequestContext } from '../middleware/request-context.js';
import { pickLocale } from '../mail/templates/layout.js';
import { SESSION_EXPIRED_BODY } from '../middleware/require-staff.js';

export interface CustomerAuthRouterDeps {
  limits: Pick<AuthLimits, 'customerRegister' | 'customerLogin' | 'refresh'>;
  sessions: SessionService;
  refreshTokens: RefreshTokenService;
  registration: CustomerRegistrationService;
  loginDeps: CustomerLoginDeps;
  cookies: CookieConfig;
  /** Customer audience: its keys are shared with staff, its audience is not. */
  signing: StaffTokenConfig;
  accessTtlSeconds: number;
  refreshTtlSeconds: number;
  csrfAllowedOrigins: ReadonlyArray<string>;
}

type ContextRequest = Request & { context: RequestContext };

const INVALID_CREDENTIALS = {
  error: { code: 'invalid_credentials', message: 'Invalid credentials' },
};

function randomToken(): string {
  return randomBytes(32).toString('base64url');
}

/**
 * Customer register, sign-in, refresh and sign-out. Every answer that sets cookies sets
 * the customer access and refresh cookies, which never reach the staff routes.
 */
export function createCustomerAuthRouter(deps: CustomerAuthRouterDeps): Router {
  const router = Router();
  const accessSpec: CookieSpec = cookieSpec('customer_access', deps.cookies, {
    maxAgeSeconds: deps.accessTtlSeconds,
  });
  const refreshSpec: CookieSpec = cookieSpec('customer_refresh', deps.cookies, {
    maxAgeSeconds: deps.refreshTtlSeconds,
  });
  const csrfSpec: CookieSpec = cookieSpec('csrf', deps.cookies, {
    maxAgeSeconds: deps.refreshTtlSeconds,
  });
  const csrf = csrfProtection({
    allowedOrigins: deps.csrfAllowedOrigins,
    csrfCookieName: `${deps.cookies.prefix}bp_csrf`,
  });

  function setSessionCookies(res: Response, values: { access: string; refresh: string }): void {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Set-Cookie', [
      serializeCookie(accessSpec, values.access),
      serializeCookie(refreshSpec, values.refresh),
      serializeCookie(csrfSpec, randomToken()),
    ]);
  }

  function clearSessionCookies(res: Response): void {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Set-Cookie', [clearCookieHeader(accessSpec), clearCookieHeader(refreshSpec)]);
  }

  function expire(res: Response): void {
    clearSessionCookies(res);
    res.status(401).json(SESSION_EXPIRED_BODY);
  }

  /** The session behind a session of this (customer) audience, or null when it is not live. */
  async function liveCustomerSession(sessionId: string): Promise<SessionRecord | null> {
    const session = await deps.sessions.findActive(sessionId);
    return session?.surface === 'customer' ? session : null;
  }

  /** A live customer session whose account is open, not locked or deleted, or null. */
  async function openCustomerSession(sessionId: string): Promise<SessionRecord | null> {
    const session = await liveCustomerSession(sessionId);
    if (session === null) return null;
    return (await deps.sessions.isCustomerActive(session.id, session.userId)) ? session : null;
  }

  /** The open customer session that a refresh token belongs to, read without consuming the token. */
  async function sessionOfRefreshToken(token: string): Promise<SessionRecord | null> {
    const lookup = await deps.refreshTokens.findByToken(token);
    return lookup === null ? null : openCustomerSession(lookup.sessionId);
  }

  async function issueTokens(
    sessionId: string,
    userId: string,
  ): Promise<{ access: string; refresh: string }> {
    const access = await signCustomerAccessToken(
      { sub: userId, sid: sessionId },
      deps.signing,
      deps.accessTtlSeconds,
    );
    const refresh = await deps.refreshTokens.issue({
      sessionId,
      ttlSeconds: deps.refreshTtlSeconds,
    });
    return { access, refresh: refresh.token };
  }

  router.post(
    '/api/v1/auth/register',
    csrf,
    deps.limits.customerRegister,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const parsed = customerRegisterSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({
            error: { code: 'validation_error', message: CUSTOMER_REGISTER_VALIDATION_MESSAGE },
          });
          return;
        }

        const context = (req as ContextRequest).context;
        const result = await deps.registration.register({
          email: parsed.data.email,
          password: parsed.data.password,
          displayName: parsed.data.display_name,
          consents: parsed.data.consents,
          locale: parsed.data.locale ?? pickLocale(req.headers['accept-language']),
          ipHash: context.ipHash,
          userAgent: context.userAgent,
        });
        if (result.outcome === 'weak_password') {
          res.status(422).json({
            error: {
              code: 'weak_password',
              message: 'Password does not meet the rules',
              reasons: result.problems,
            },
          });
          return;
        }
        if (result.outcome === 'created') {
          const tokens = await issueTokens(result.sessionId, result.account.id);
          setSessionCookies(res, tokens);
        }
        res.status(201).json({ user: toCustomerProfileDto(result.account) });
      } catch (error) {
        next(error);
      }
    },
  );

  router.post(
    '/api/v1/auth/login',
    csrf,
    deps.limits.customerLogin,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const parsed = customerLoginSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({
            error: { code: 'validation_error', message: CUSTOMER_LOGIN_VALIDATION_MESSAGE },
          });
          return;
        }

        const context = (req as ContextRequest).context;
        const result = await loginCustomer(
          deps.loginDeps,
          parsed.data.email,
          parsed.data.password,
          context,
        );
        if (!result.ok) {
          res.status(401).json(INVALID_CREDENTIALS);
          return;
        }

        setSessionCookies(res, await issueTokens(result.sessionId, result.user.id));
        res.status(200).json({ user: toCustomerProfileDto(result.user) });
      } catch (error) {
        next(error);
      }
    },
  );

  /** Rotates the refresh token. Presenting a token that was already rotated revokes its session. */
  router.post(
    '/api/v1/auth/refresh',
    csrf,
    deps.limits.refresh,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const token = parseCookies(req.headers.cookie).get(refreshSpec.name);
        if (token === undefined || token === '') {
          expire(res);
          return;
        }
        const session = await sessionOfRefreshToken(token);
        if (session === null) {
          expire(res);
          return;
        }

        const rotated = await deps.refreshTokens.rotate(token, deps.refreshTtlSeconds);
        if (!rotated.ok) {
          if (rotated.reason === 'reuse_detected') {
            await deps.sessions.revoke(rotated.sessionId);
          }
          expire(res);
          return;
        }

        const extendedUntil = await deps.sessions.refresh(rotated.sessionId);
        if (extendedUntil === null) {
          expire(res);
          return;
        }
        const access = await signCustomerAccessToken(
          { sub: session.userId, sid: rotated.sessionId },
          deps.signing,
          deps.accessTtlSeconds,
        );
        setSessionCookies(res, { access, refresh: rotated.issued.token });
        res.status(204).end();
      } catch (error) {
        next(error);
      }
    },
  );

  /** Ends the session of the refresh cookie, if it is live, and clears both cookies. 401 without either cookie. */
  router.post(
    '/api/v1/auth/logout',
    csrf,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const cookies = parseCookies(req.headers.cookie);
        const access = cookies.get(accessSpec.name) ?? '';
        const token = cookies.get(refreshSpec.name) ?? '';
        if (access === '' && token === '') {
          res.status(401).json(SESSION_EXPIRED_BODY);
          return;
        }
        const lookup = token === '' ? null : await deps.refreshTokens.findByToken(token);
        if (lookup !== null && (await liveCustomerSession(lookup.sessionId)) !== null) {
          await deps.sessions.revoke(lookup.sessionId);
          await deps.refreshTokens.revokeFamily(lookup.familyId);
        }
        clearSessionCookies(res);
        res.status(204).end();
      } catch (error) {
        next(error);
      }
    },
  );

  return router;
}
