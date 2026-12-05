import { staffAccessClaims } from '../auth/access-claims.js';
import { randomBytes } from 'node:crypto';
import { Router, type NextFunction, type Request, type Response } from 'express';
import type { GoogleSignInResult, GoogleSignInService } from '../auth/google-sign-in.service.js';
import {
  googleSignInSchema,
  GOOGLE_SIGN_IN_VALIDATION_MESSAGE,
} from '../auth/dto/google-sign-in.dto.js';
import { toCustomerProfileDto } from '../auth/dto/customer-view.dto.js';
import { toLoginResponseDto, type SessionGrant } from '../auth/dto/login-response.dto.js';
import {
  cookieSpec,
  serializeCookie,
  type CookieConfig,
  type CookieSpec,
} from '../auth/cookies.js';
import type { RefreshTokenService } from '../auth/refresh-token.service.js';
import {
  signCustomerAccessToken,
  signStaffAccessToken,
  type StaffTokenConfig,
} from '../auth/staff-token.js';
import type { AuthLimits } from '../middleware/auth-limits.js';
import { parseCookies } from '../middleware/cookies.js';
import { csrfProtection } from '../middleware/csrf.js';
import { requestContext, type RequestContext } from '../middleware/request-context.js';
import { pickLocale } from '../mail/templates/layout.js';
import { OidcUnavailableError } from '../ports/oidc.js';

export interface GoogleAuthRouterDeps {
  limits: Pick<AuthLimits, 'google'>;
  /** Null when Google sign-in is not configured. The route then answers not_found. */
  signIn: GoogleSignInService | null;
  refreshTokens: RefreshTokenService;
  permissionsForRole: (roleKey: string) => Promise<ReadonlyArray<string>>;
  staffSigning: StaffTokenConfig;
  staffName: (staffId: string) => Promise<string>;
  customerSigning: StaffTokenConfig;
  cookies: CookieConfig;
  accessTtlSeconds: number;
  refreshTtlSeconds: number;
  csrfAllowedOrigins: ReadonlyArray<string>;
}

type ContextRequest = Request & { context: RequestContext };

const NOT_FOUND_BODY = { error: { code: 'not_found', message: 'Not found' } };
const INVALID_BODY = { error: { code: 'oidc_invalid', message: 'Google sign-in failed' } };
const UNAVAILABLE_BODY = {
  error: { code: 'oidc_unavailable', message: 'Google sign-in is unavailable' },
};
/** The same body the password sign-in of the panel answers, so the two paths look alike. */
const NO_PANEL_ACCESS_BODY = {
  error: { code: 'no_panel_access', message: 'No panel access for this account' },
};

function randomToken(): string {
  return randomBytes(32).toString('base64url');
}

/** Google sign-in for the customer app and the staff panel. Every refusal is one fixed body. */
export function createGoogleAuthRouter(deps: GoogleAuthRouterDeps): Router {
  const router = Router();
  const customerAccessSpec: CookieSpec = cookieSpec('customer_access', deps.cookies, {
    maxAgeSeconds: deps.accessTtlSeconds,
  });
  const customerRefreshSpec: CookieSpec = cookieSpec('customer_refresh', deps.cookies, {
    maxAgeSeconds: deps.refreshTtlSeconds,
  });
  const staffAccessSpec: CookieSpec = cookieSpec('staff_access', deps.cookies, {
    maxAgeSeconds: deps.accessTtlSeconds,
  });
  const staffRefreshSpec: CookieSpec = cookieSpec('staff_refresh', deps.cookies, {
    maxAgeSeconds: deps.refreshTtlSeconds,
  });
  const csrfSpec: CookieSpec = cookieSpec('csrf', deps.cookies, {
    maxAgeSeconds: deps.refreshTtlSeconds,
  });
  const deviceSpec: CookieSpec = cookieSpec('device', deps.cookies);
  const csrf = csrfProtection({
    allowedOrigins: deps.csrfAllowedOrigins,
    csrfCookieName: `${deps.cookies.prefix}bp_csrf`,
  });

  function setCookies(res: Response, lines: string[]): void {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Set-Cookie', [...lines, serializeCookie(csrfSpec, randomToken())]);
  }

  function deviceTokenOf(req: Request): string | null {
    const token = parseCookies(req.headers.cookie).get(deviceSpec.name);
    return token === undefined || token === '' ? null : token;
  }

  async function answerCustomer(
    res: Response,
    result: Extract<GoogleSignInResult, { outcome: 'customer' }>,
  ): Promise<void> {
    const access = await signCustomerAccessToken(
      { sub: result.account.id, sid: result.sessionId },
      deps.customerSigning,
      deps.accessTtlSeconds,
    );
    const refresh = await deps.refreshTokens.issue({
      sessionId: result.sessionId,
      ttlSeconds: deps.refreshTtlSeconds,
    });
    setCookies(res, [
      serializeCookie(customerAccessSpec, access),
      serializeCookie(customerRefreshSpec, refresh.token),
    ]);
    res.status(200).json({ user: toCustomerProfileDto(result.account) });
  }

  async function answerStaff(
    res: Response,
    result: Extract<GoogleSignInResult, { outcome: 'staff' }>,
  ): Promise<void> {
    const claims = await staffAccessClaims(
      {
        sub: result.user.id,
        sid: result.sessionId,
        stf: result.staff.id,
        vid: result.staff.venueId,
        rol: result.staff.role,
        amr: 'google',
      },
      deps,
    );
    const access = await signStaffAccessToken(claims, deps.staffSigning, deps.accessTtlSeconds);
    const refresh = await deps.refreshTokens.issue({
      sessionId: result.sessionId,
      ttlSeconds: deps.refreshTtlSeconds,
    });
    setCookies(res, [
      serializeCookie(staffAccessSpec, access),
      serializeCookie(staffRefreshSpec, refresh.token),
    ]);
    const grant: SessionGrant = {
      permissions: await deps.permissionsForRole(result.staff.role),
      expiresAt: new Date(Date.now() + deps.accessTtlSeconds * 1000),
    };
    res.status(200).json(toLoginResponseDto(result.user, result.staff, grant));
  }

  async function answer(res: Response, result: GoogleSignInResult): Promise<void> {
    switch (result.outcome) {
      case 'customer':
        return answerCustomer(res, result);
      case 'staff':
        return answerStaff(res, result);
      case 'no_panel_access':
        res.status(403).json(NO_PANEL_ACCESS_BODY);
        return;
      case 'invalid':
        res.status(401).json(INVALID_BODY);
        return;
    }
  }

  router.post(
    '/api/v1/auth/google',
    csrf,
    deps.limits.google,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        if (deps.signIn === null) {
          res.status(404).json(NOT_FOUND_BODY);
          return;
        }
        const parsed = googleSignInSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({
            error: { code: 'validation_error', message: GOOGLE_SIGN_IN_VALIDATION_MESSAGE },
          });
          return;
        }

        const context = (req as ContextRequest).context;
        const result = await deps.signIn.signIn({
          code: parsed.data.code,
          codeVerifier: parsed.data.code_verifier,
          nonce: parsed.data.nonce,
          surface: parsed.data.surface,
          ipHash: context.ipHash,
          userAgent: context.userAgent,
          locale: pickLocale(req.headers['accept-language']),
          existingDeviceToken: deviceTokenOf(req),
        });
        await answer(res, result);
      } catch (error) {
        if (error instanceof OidcUnavailableError) {
          res.status(502).json(UNAVAILABLE_BODY);
          return;
        }
        next(error);
      }
    },
  );

  return router;
}
