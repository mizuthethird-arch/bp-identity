import type { NextFunction, Request, Response } from 'express';
import { isPinConfirmedBy, type StaffTokenConfig } from '../auth/staff-token.js';
import type { StaffPrincipal } from './require-staff.js';

const PIN_REQUIRED = {
  error: { code: 'pin_required', message: 'Confirm your PIN to make this change' },
};

/** Use after requireStaff: lets a sensitive change through only with a fresh PIN confirmation. */
export function requirePin(signing: StaffTokenConfig) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const { staffId } = (req as Request & { staff: StaffPrincipal }).staff;
    const token = req.get('X-Pin-Confirmation') ?? '';
    if (await isPinConfirmedBy(token, staffId, signing)) next();
    else res.status(403).json(PIN_REQUIRED);
  };
}
