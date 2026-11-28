import { Router, type NextFunction, type Request, type Response } from 'express';
import { requestContext, type RequestContext } from '../middleware/request-context.js';
import { csrfProtection } from '../middleware/csrf.js';
import {
  passwordForgotSchema,
  PASSWORD_FORGOT_VALIDATION_MESSAGE,
  PASSWORD_RESET_VALIDATION_MESSAGE,
} from '../auth/dto/password-reset.dto.js';
import type { z } from 'zod';
import type { PasswordResetService } from '../auth/password-reset.service.js';
import { pickLocale } from '../mail/templates/layout.js';
import type { AuthLimits } from '../middleware/auth-limits.js';

/** The audience-neutral reset request, produced by each audience's body schema. */
export type ResetRequestSchema = z.ZodType<{ token: string; newPassword: string }>;

export interface PasswordResetRouterDeps {
  /** Mount path of the audience, such as /api/v1/staff/auth or /api/v1/auth. */
  basePath: string;
  /** Parses the reset body of this audience: the staff field is new_password, the customer one password. */
  resetRequest: ResetRequestSchema;
  limits: Pick<AuthLimits, 'forgot' | 'reset'>;
  service: PasswordResetService;
  csrfAllowedOrigins: ReadonlyArray<string>;
  /** Prefix of the bp_csrf cookie: '' or '__Host-'. */
  cookiePrefix: '' | '__Host-' | undefined;
}

type ContextRequest = Request & { context: RequestContext };

/**
 * Forgot and reset password for one audience. Neither route sets a cookie and neither signs the
 * person in: the reset ends every open session, and a new login is needed.
 */
export function createPasswordResetRouter(deps: PasswordResetRouterDeps): Router {
  const router = Router();
  const csrf = csrfProtection({
    allowedOrigins: deps.csrfAllowedOrigins,
    csrfCookieName: `${deps.cookiePrefix ?? ''}bp_csrf`,
  });

  // ── POST {basePath}/password/forgot ───────────────────────────────────────
  // Always 202 for a well-formed request, whether or not the email has access.
  router.post(
    `${deps.basePath}/password/forgot`,
    csrf,
    deps.limits.forgot,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const parsed = passwordForgotSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({
            error: { code: 'validation_error', message: PASSWORD_FORGOT_VALIDATION_MESSAGE },
          });
          return;
        }

        const context = (req as ContextRequest).context;
        const outcome = await deps.service.forgot({
          email: parsed.data.email,
          ipHash: context.ipHash,
          locale: pickLocale(req.headers['accept-language']),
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

  // ── POST {basePath}/password/reset ────────────────────────────────────────
  router.post(
    `${deps.basePath}/password/reset`,
    csrf,
    deps.limits.reset,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const parsed = deps.resetRequest.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({
            error: { code: 'validation_error', message: PASSWORD_RESET_VALIDATION_MESSAGE },
          });
          return;
        }

        const context = (req as ContextRequest).context;
        const result = await deps.service.reset({
          token: parsed.data.token,
          newPassword: parsed.data.newPassword,
          ipHash: context.ipHash,
          locale: pickLocale(req.headers['accept-language']),
        });

        if (result.ok) {
          res.status(204).end();
          return;
        }
        switch (result.reason) {
          case 'invalid_link':
            res.status(400).json({ error: { code: 'invalid_link', message: 'Link is not valid' } });
            return;
          case 'link_expired':
            res
              .status(410)
              .json({ error: { code: 'link_expired', message: 'Link expired or already used' } });
            return;
          case 'no_panel_access':
            res.status(403).json({
              error: { code: 'no_panel_access', message: 'No panel access for this account' },
            });
            return;
          case 'rate_limited':
            res.setHeader('Retry-After', String(result.retryAfterSeconds));
            res.status(429).json({
              error: { code: 'rate_limited', message: 'Too many attempts. Try again later.' },
            });
            return;
          case 'weak_password':
            res.status(422).json({
              error: {
                code: 'weak_password',
                message: 'Password does not meet the rules',
                reasons: result.problems,
              },
            });
            return;
        }
      } catch (error) {
        next(error);
      }
    },
  );

  return router;
}
