import { Router, type Request, type Response, type NextFunction } from 'express';
import { z } from 'zod';
import type { DbPool } from '../db/pool.js';
import { loginStaff } from '../auth/login.service.js';
import { createLoginLimiter } from '../middleware/rate-limit.js';

const loginBody = z.object({
  email: z
    .email()
    .max(254)
    .transform((value) => value.trim().toLowerCase()),
  password: z.string().min(1).max(1024),
});

export function createLoginRouter(pool: DbPool, jwtSecret: string): Router {
  const router = Router();
  const loginLimiter = createLoginLimiter();

  router.post(
    '/api/v1/staff/auth/login',
    loginLimiter,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const parsed = loginBody.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({
            error: {
              code: 'VALIDATION_ERROR',
              message: 'email must be a valid address and password must not be empty',
            },
          });
          return;
        }

        const result = await loginStaff(pool, parsed.data.email, parsed.data.password, jwtSecret);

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
          maxAge: 24 * 60 * 60 * 1000,
          path: '/',
        });

        res.status(200).json({
          user: result.user,
          staff: result.staff,
        });
      } catch (error) {
        next(error);
      }
    },
  );

  return router;
}
