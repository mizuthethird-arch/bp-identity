import {
  Router,
  type NextFunction,
  type Request,
  type RequestHandler,
  type Response,
} from 'express';
import { z } from 'zod';
import type { DbPool } from '../db/pool.js';
import type { CustomerAccountService } from '../auth/customer-account.service.js';
import type { CustomerErasureService } from '../auth/customer-erasure.service.js';
import type { CustomerProfileService } from '../auth/customer-profile.service.js';
import { readCustomerProfile } from '../auth/repositories/customer-profile.repository.js';
import { toCustomerProfileDto, toCustomerSessionDto } from '../auth/dto/customer-view.dto.js';
import type { CookieConfig } from '../auth/cookies.js';
import { csrfProtection } from '../middleware/csrf.js';
import type { CustomerPrincipal } from '../middleware/require-customer.js';
import { SESSION_EXPIRED_BODY } from '../middleware/require-staff.js';

export interface CustomerMeRouterDeps {
  pool: DbPool;
  /** Resolves the customer principal, so every route below needs a live customer session. */
  requireCustomer: RequestHandler;
  account: CustomerAccountService;
  profile: CustomerProfileService;
  erasure: CustomerErasureService;
  cookies: CookieConfig;
  csrfAllowedOrigins: ReadonlyArray<string>;
}

type AuthenticatedCustomerRequest = Request & { customer: CustomerPrincipal };

const sessionIdSchema = z.uuid();
const profileInput = z
  .strictObject({
    display_name: z.string().trim().min(1).max(80),
    phone: z
      .string()
      .transform((value) => value.replace(/[\s-]/g, ''))
      .pipe(z.string().regex(/^\+[1-9]\d{7,14}$/))
      .nullable(),
    email: z.email().max(254),
  })
  .partial()
  .refine((value) => Object.keys(value).length > 0);
const confirmInput = z.strictObject({ token: z.string().min(20).max(100) });
const VALIDATION = {
  error: {
    code: 'validation_error',
    message: 'Send a name, a phone like +34986123456 or an email.',
  },
};
const EMAIL_TAKEN = { error: { code: 'email_taken', message: 'Another account uses that email.' } };
const SESSION_NOT_FOUND = {
  error: { code: 'session_not_found', message: 'Session not found' },
};

/** The signed-in customer's own profile and sessions. */
export function createCustomerMeRouter(deps: CustomerMeRouterDeps): Router {
  const router = Router();
  const csrf = csrfProtection({
    allowedOrigins: deps.csrfAllowedOrigins,
    csrfCookieName: `${deps.cookies.prefix}bp_csrf`,
  });

  router.get(
    '/api/v1/me',
    deps.requireCustomer,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const principal = (req as AuthenticatedCustomerRequest).customer;
        const profile = await readCustomerProfile(deps.pool, principal.userId);
        if (profile === null) {
          res.status(401).json(SESSION_EXPIRED_BODY);
          return;
        }
        res.status(200).json(toCustomerProfileDto(profile));
      } catch (error) {
        next(error);
      }
    },
  );

  router.patch(
    '/api/v1/me',
    csrf,
    deps.requireCustomer,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const parsed = profileInput.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json(VALIDATION);
          return;
        }
        const principal = (req as AuthenticatedCustomerRequest).customer;
        const { display_name: displayName, phone, email } = parsed.data;
        const outcome = await deps.profile.update(principal.userId, { displayName, phone, email });
        res.setHeader('Cache-Control', 'no-store');
        if (outcome.kind === 'missing') res.status(401).json(SESSION_EXPIRED_BODY);
        else if (outcome.kind === 'email_taken') res.status(409).json(EMAIL_TAKEN);
        else if (outcome.kind === 'pending') {
          res
            .status(202)
            .json({ status: 'pending_confirmation', pending_email: outcome.pendingEmail });
        } else res.status(200).json(toCustomerProfileDto(outcome.profile));
      } catch (error) {
        next(error);
      }
    },
  );

  router.delete(
    '/api/v1/me',
    csrf,
    deps.requireCustomer,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const principal = (req as AuthenticatedCustomerRequest).customer;
        const outcome = await deps.erasure.erase(principal.userId, principal.sessionId);
        res.setHeader('Cache-Control', 'no-store');
        if (outcome.kind === 'accepted') res.status(202).json(outcome.request);
        else if (outcome.kind === 'recent_signin_required') {
          res
            .status(403)
            .json({
              error: {
                code: 'recent_signin_required',
                message: 'Sign in again to delete the account.',
              },
            });
        } else
          res
            .status(502)
            .json({
              error: {
                code: 'erasure_unavailable',
                message: 'The erasure could not be opened. Nothing was changed.',
              },
            });
      } catch (error) {
        next(error);
      }
    },
  );

  router.post(
    '/api/v1/me/email/confirm',
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const parsed = confirmInput.safeParse(req.body);
        const outcome = parsed.success
          ? await deps.profile.confirmEmail(parsed.data.token)
          : { kind: 'invalid_token' as const };
        res.setHeader('Cache-Control', 'no-store');
        if (outcome.kind === 'confirmed')
          res.status(200).json(toCustomerProfileDto(outcome.profile));
        else if (outcome.kind === 'email_taken') res.status(409).json(EMAIL_TAKEN);
        else
          res.status(400).json({
            error: { code: 'invalid_token', message: 'The link is not valid or has expired.' },
          });
      } catch (error) {
        next(error);
      }
    },
  );

  router.get(
    '/api/v1/me/sessions',
    deps.requireCustomer,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const principal = (req as AuthenticatedCustomerRequest).customer;
        const sessions = await deps.account.listSessions(principal.userId);
        res.status(200).json({
          sessions: sessions.map((session) =>
            toCustomerSessionDto({ ...session, current: session.id === principal.sessionId }),
          ),
        });
      } catch (error) {
        next(error);
      }
    },
  );

  /** Ends one live session of this customer. Any other id, including another customer's, answers the same 404. */
  router.delete(
    '/api/v1/me/sessions/:id',
    csrf,
    deps.requireCustomer,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const sessionId = sessionIdSchema.safeParse(req.params.id);
        if (!sessionId.success) {
          res.status(400).json({
            error: { code: 'validation_error', message: 'id must be a session uuid' },
          });
          return;
        }

        const principal = (req as AuthenticatedCustomerRequest).customer;
        const ended = await deps.account.endSession(principal.userId, sessionId.data);
        if (!ended) {
          res.status(404).json(SESSION_NOT_FOUND);
          return;
        }
        res.status(204).end();
      } catch (error) {
        next(error);
      }
    },
  );

  return router;
}
