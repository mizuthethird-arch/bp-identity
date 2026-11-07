import { Router, type Request, type Response, type NextFunction } from 'express';
import type { AuditLogger } from '../audit/audit-logger.js';
import type { DbPool } from '../db/pool.js';
import { loginStaff, type LoginDeps } from '../auth/login.service.js';
import { loginRequestSchema, LOGIN_VALIDATION_MESSAGE } from '../auth/dto/login-request.dto.js';
import { toLoginResponseDto } from '../auth/dto/login-response.dto.js';
import type { SessionService } from '../auth/session.service.js';
import { createLoginLimiter } from '../middleware/rate-limit.js';
import { requestContext } from '../middleware/request-context.js';

export interface LoginRouterDeps {
  pool: DbPool;
  sessions: SessionService;
  audit: AuditLogger;
}

const SESSION_COOKIE_MAX_AGE_MS = 24 * 60 * 60 * 1000;

export function createLoginRouter(deps: LoginRouterDeps): Router {
  const router = Router();
  const loginLimiter = createLoginLimiter();
  const loginDeps: LoginDeps = { pool: deps.pool, sessions: deps.sessions, audit: deps.audit };

  router.post(
    '/api/v1/staff/auth/login',
    loginLimiter,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const parsed = loginRequestSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({
            error: { code: 'VALIDATION_ERROR', message: LOGIN_VALIDATION_MESSAGE },
          });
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

        res.cookie('sid', result.sessionToken, {
          httpOnly: true,
          secure: process.env['NODE_ENV'] === 'production',
          sameSite: 'strict',
          maxAge: SESSION_COOKIE_MAX_AGE_MS,
          path: '/',
        });

        res.status(200).json(toLoginResponseDto(result.user, result.staff));
      } catch (error) {
        next(error);
      }
    },
  );

  return router;
}
