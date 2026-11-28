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
import { toCustomerProfileDto, toCustomerSessionDto } from '../auth/dto/customer-view.dto.js';
import { findUserById } from '../auth/repositories/user.repository.js';
import type { CookieConfig } from '../auth/cookies.js';
import { csrfProtection } from '../middleware/csrf.js';
import type { CustomerPrincipal } from '../middleware/require-customer.js';

export interface CustomerMeRouterDeps {
  pool: DbPool;
  /** Resolves the customer principal, so every route below needs a live customer session. */
  requireCustomer: RequestHandler;
  account: CustomerAccountService;
  cookies: CookieConfig;
  csrfAllowedOrigins: ReadonlyArray<string>;
}

type AuthenticatedCustomerRequest = Request & { customer: CustomerPrincipal };

const sessionIdSchema = z.uuid();
const SESSION_NOT_FOUND = {
  error: { code: 'session_not_found', message: 'Session not found' },
};
const SESSION_EXPIRED = { error: { code: 'session_expired', message: 'Session expired' } };

/** The signed-in customer's own profile and sessions. */
export function createCustomerMeRouter(deps: CustomerMeRouterDeps): Router {
  const router = Router();
  const csrf = csrfProtection({
    allowedOrigins: deps.csrfAllowedOrigins,
    csrfCookieName: `${deps.cookies.prefix}bp_csrf`,
  });

  // ── GET /api/v1/me ─────────────────────────────────────────────────────────
  router.get(
    '/api/v1/me',
    deps.requireCustomer,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const principal = (req as AuthenticatedCustomerRequest).customer;
        const user = await findUserById(deps.pool, principal.userId);
        if (user === null) {
          res.status(401).json(SESSION_EXPIRED);
          return;
        }
        res.status(200).json(toCustomerProfileDto(user));
      } catch (error) {
        next(error);
      }
    },
  );

  // ── GET /api/v1/me/sessions ────────────────────────────────────────────────
  router.get(
    '/api/v1/me/sessions',
    deps.requireCustomer,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const principal = (req as AuthenticatedCustomerRequest).customer;
        const sessions = await deps.account.listSessions(principal.userId, principal.sessionId);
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

  // ── DELETE /api/v1/me/sessions/:id ─────────────────────────────────────────
  // Only a live session of this customer ends. Any other id answers the same 404.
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
