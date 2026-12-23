import { Router, type Request, type RequestHandler } from 'express';
import { z } from 'zod';
import type { PinService, PinVerifyResult } from '../auth/pin.service.js';
import {
  listActiveStaffWith,
  listStaffNames,
} from '../auth/repositories/staff-directory.repository.js';
import { verifyServiceAccessToken, type StaffTokenConfig } from '../auth/staff-token.js';
import type { DbPool } from '../db/pool.js';
import { SESSION_EXPIRED_BODY } from '../middleware/require-staff.js';

interface PinCheck {
  result: 'ok' | 'wrong_pin' | 'locked' | 'no_pin';
  attempts_left: number | null;
  locked_until: string | null;
}

const pinBody = z.strictObject({ pin: z.string().regex(/^\d{4,8}$/) });

const staffQuery = z.object({
  permission: z
    .string()
    .regex(/^[a-z]+\.[a-z]+$/)
    .optional(),
});

function toPinCheck(result: PinVerifyResult): PinCheck {
  return {
    result: result.ok ? 'ok' : result.reason,
    attempts_left: 'attemptsLeft' in result ? result.attemptsLeft : null,
    locked_until: 'lockedUntil' in result ? result.lockedUntil.toISOString() : null,
  };
}

/** GET /internal/staff (staff.read) and POST /internal/staff/{id}/pin-check (staff.pin), for service tokens only. */
export function createStaffInternalRouter(deps: {
  pool: DbPool;
  pins: PinService;
  venueId: string;
  serviceSigning: StaffTokenConfig;
}): Router {
  const router = Router();

  const requireScope =
    (scope: string): RequestHandler =>
    async (req, res, next) => {
      res.setHeader('Cache-Control', 'no-store');
      const header = req.headers.authorization ?? '';
      const token = header.startsWith('Bearer ') ? header.slice(7) : '';
      const caller =
        token === '' ? null : await verifyServiceAccessToken(token, deps.serviceSigning);
      if (caller === null) {
        res.status(401).json(SESSION_EXPIRED_BODY);
      } else if (!caller.scopes.includes(scope)) {
        res.status(403).json({ error: { code: 'forbidden', message: 'Forbidden' } });
      } else {
        next();
      }
    };

  router.get('/internal/staff', requireScope('staff.read'), async (req, res) => {
    const query = staffQuery.safeParse(req.query);
    if (!query.success) {
      res.status(400).json({ error: { code: 'validation_error', message: 'Invalid permission' } });
      return;
    }
    const { permission } = query.data;
    const staff =
      permission === undefined
        ? await listStaffNames(deps.pool, deps.venueId)
        : await listActiveStaffWith(deps.pool, deps.venueId, permission);
    res.json({ staff });
  });

  router.post(
    '/internal/staff/:id/pin-check',
    requireScope('staff.pin'),
    async (req: Request, res) => {
      const body = pinBody.safeParse(req.body);
      if (!body.success) {
        res.status(400).json({ error: { code: 'validation_error', message: 'Invalid PIN' } });
        return;
      }
      const people = await listStaffNames(deps.pool, deps.venueId);
      const person = people.find(({ id, is_active }) => is_active && id === req.params['id']);
      if (!person) {
        res.status(404).json({ error: { code: 'not_found', message: 'Person not found' } });
        return;
      }
      res.json(toPinCheck(await deps.pins.verify(person.id, body.data.pin)));
    },
  );

  return router;
}
