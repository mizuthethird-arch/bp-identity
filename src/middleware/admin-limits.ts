import type { RequestHandler } from 'express';
import { byIp, byStaff, rateLimit, type RateLimitStore } from './rate-limit.js';

const MINUTE_MS = 60 * 1000;
const FIFTEEN_MINUTES_MS = 15 * MINUTE_MS;
const HOUR_MS = 60 * MINUTE_MS;

export interface AdminLimits {
  invite: RequestHandler;
  edit: RequestHandler;
  pin: RequestHandler;
  pairingCodes: RequestHandler;
}

/** Counts each acting staff member, and each address, in its own window. */
function perStaffAndAddress(
  store: RateLimitStore,
  name: string,
  perStaff: number,
  perAddress: number,
  windowMs: number,
): RequestHandler {
  return rateLimit(store, [
    { name: `${name}-staff`, limit: perStaff, windowMs, key: byStaff },
    { name: `${name}-ip`, limit: perAddress, windowMs, key: byIp },
  ]);
}

/**
 * Limits on the signed-in admin mutations. Mount each one after requireStaff, so only
 * authenticated requests count. Per staff member, then per address:
 * - invite: 20 an hour, 100 an hour (it sends mail)
 * - edit: 60 in 15 minutes, 300 in 15 minutes (edit or remove a person, role permissions, revoke a device)
 * - pin: 30 in 15 minutes, 120 in 15 minutes (each PIN set costs an argon2 hash; also the own-PIN change)
 * - pairingCodes: 20 an hour, 100 an hour
 */
export function createAdminLimits(store: RateLimitStore): AdminLimits {
  return {
    invite: perStaffAndAddress(store, 'admin-invite', 20, 100, HOUR_MS),
    edit: perStaffAndAddress(store, 'admin-edit', 60, 300, FIFTEEN_MINUTES_MS),
    pin: perStaffAndAddress(store, 'admin-pin', 30, 120, FIFTEEN_MINUTES_MS),
    pairingCodes: perStaffAndAddress(store, 'admin-pairing-codes', 20, 100, HOUR_MS),
  };
}
