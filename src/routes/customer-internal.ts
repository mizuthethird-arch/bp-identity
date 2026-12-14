import { Router, type NextFunction, type Request, type Response } from 'express';
import { readCustomerProfile } from '../auth/repositories/customer-profile.repository.js';
import { toCustomerProfileDto } from '../auth/dto/customer-view.dto.js';
import { verifyServiceAccessToken, type StaffTokenConfig } from '../auth/staff-token.js';
import type { DbPool } from '../db/pool.js';
import { SESSION_EXPIRED_BODY } from '../middleware/require-staff.js';

const NOT_FOUND = { error: { code: 'not_found', message: 'Customer not found' } };

/** GET /internal/customers/{id}: the profile of one account, for a service token with customers.read. */
export function createCustomerInternalRouter(deps: {
  pool: DbPool;
  serviceSigning: StaffTokenConfig;
}): Router {
  const router = Router();

  router.get(
    '/internal/customers/:id',
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        res.setHeader('Cache-Control', 'no-store');
        const header = req.headers.authorization ?? '';
        const token = header.startsWith('Bearer ') ? header.slice(7) : '';
        const caller =
          token === '' ? null : await verifyServiceAccessToken(token, deps.serviceSigning);
        if (caller === null) {
          res.status(401).json(SESSION_EXPIRED_BODY);
          return;
        }
        if (!caller.scopes.includes('customers.read')) {
          res.status(403).json({ error: { code: 'forbidden', message: 'Forbidden' } });
          return;
        }
        const profile = await readCustomerProfile(deps.pool, String(req.params['id']).slice(0, 36));
        if (profile === null) {
          res.status(404).json(NOT_FOUND);
          return;
        }
        res.status(200).json(toCustomerProfileDto(profile));
      } catch (error) {
        next(error);
      }
    },
  );

  return router;
}
