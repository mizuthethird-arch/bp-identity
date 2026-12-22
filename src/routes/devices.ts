import { randomBytes } from 'node:crypto';
import {
  Router,
  type NextFunction,
  type Request,
  type Response,
  type RequestHandler,
} from 'express';
import {
  cookieSpec,
  clearCookieHeader,
  serializeCookie,
  type CookieConfig,
  type CookieSpec,
} from '../auth/cookies.js';
import {
  createPairingCodeSchema,
  deviceIdSchema,
  DEVICE_CONFIG,
  DEVICE_ID_VALIDATION_MESSAGE,
  pairRequestSchema,
  PAIR_VALIDATION_MESSAGE,
  PAIRING_CODE_VALIDATION_MESSAGE,
  toListedDeviceDto,
  toPairedDeviceDto,
  toPairingCodeDto,
} from '../auth/dto/devices.dto.js';
import type { DeviceAdminService } from '../auth/device-admin.service.js';
import type { DevicePairingService } from '../auth/device-pairing.service.js';
import type { SessionService } from '../auth/session.service.js';
import type { AdminLimits } from '../middleware/admin-limits.js';
import { signDisplayToken, verifyStaffAccessToken } from '../auth/staff-token.js';
import type { StaffSigningConfig } from './staff-auth.js';
import { csrfProtection } from '../middleware/csrf.js';
import { parseCookies } from '../middleware/cookies.js';
import { requestContext } from '../middleware/request-context.js';
import {
  requireStaff,
  type StaffAuthDeps,
  type StaffPrincipal,
} from '../middleware/require-staff.js';
import { requirePin } from '../middleware/require-pin.js';

export interface DevicesRouterDeps {
  cookies: CookieConfig;
  signing: StaffSigningConfig;
  accessTtlSeconds: number;
  sessions: SessionService;
  permissionsForRole: StaffAuthDeps['permissionsForRole'];
  csrfAllowedOrigins: ReadonlyArray<string>;
  pairLimit: RequestHandler;
  adminLimits: AdminLimits;
  pairing: DevicePairingService;
  devices: DeviceAdminService;
}

type AuthenticatedRequest = Request & { staff: StaffPrincipal };

const DEVICE_REVOKED = { error: { code: 'device_revoked', message: 'Device is no longer valid' } };
const DEVICE_NOT_FOUND = { error: { code: 'device_not_found', message: 'Device not found' } };
const CODE_EXPIRED = {
  error: { code: 'code_expired', message: 'Pairing code is invalid or expired' },
};

function sendValidationError(res: Response, message: string): void {
  res.status(400).json({ error: { code: 'validation_error', message } });
}

function randomToken(): string {
  return randomBytes(32).toString('base64url');
}

/**
 * Pairing codes, paired devices and the device heartbeat. Every route except pair and
 * heartbeat needs devices.manage. Pair is public and limited per address. Heartbeat
 * answers only to the device cookie, never to a staff session, and renews the access of a TV.
 */
export function createDevicesRouter(deps: DevicesRouterDeps): Router {
  const router = Router();
  const deviceSpec: CookieSpec = cookieSpec('device', deps.cookies);
  const csrfSpec: CookieSpec = cookieSpec('csrf', deps.cookies);
  const accessSpec: CookieSpec = cookieSpec('staff_access', deps.cookies, {
    maxAgeSeconds: deps.accessTtlSeconds,
  });
  const csrf = csrfProtection({
    allowedOrigins: deps.csrfAllowedOrigins,
    csrfCookieName: `${deps.cookies.prefix}bp_csrf`,
  });
  const staffAuthDeps: StaffAuthDeps = {
    accessCookieName: accessSpec.name,
    verifyAccess: async (token) => verifyStaffAccessToken(token, deps.signing),
    isSessionAndStaffActive: (sid, stf) => deps.sessions.isActive(sid, stf),
    permissionsForRole: deps.permissionsForRole,
  };
  const requireDeviceManager = requireStaff(staffAuthDeps, 'devices.manage');

  router.get(
    '/api/v1/devices',
    requireDeviceManager,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const principal = (req as AuthenticatedRequest).staff;
        const devices = await deps.devices.list(principal.venueId);
        const at = new Date();
        res.status(200).json({ devices: devices.map((device) => toListedDeviceDto(device, at)) });
      } catch (error) {
        next(error);
      }
    },
  );

  router.post(
    '/api/v1/devices/pairing-codes',
    csrf,
    requestContext(),
    requireDeviceManager,
    deps.adminLimits.pairingCodes,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const body = createPairingCodeSchema.safeParse(req.body);
        if (!body.success) {
          sendValidationError(res, PAIRING_CODE_VALIDATION_MESSAGE);
          return;
        }

        const principal = (req as AuthenticatedRequest).staff;
        const issued = await deps.pairing.createCode({
          venueId: principal.venueId,
          staffId: principal.staffId,
          kind: body.data.kind,
          name: body.data.name,
        });
        res.status(201).json(toPairingCodeDto(issued));
      } catch (error) {
        next(error);
      }
    },
  );

  router.post(
    '/api/v1/devices/pair',
    csrf,
    deps.pairLimit,
    requestContext(),
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const body = pairRequestSchema.safeParse(req.body);
        if (!body.success) {
          sendValidationError(res, PAIR_VALIDATION_MESSAGE);
          return;
        }

        const result = await deps.pairing.pair(body.data.code);
        if (!result.ok) {
          res.status(410).json(CODE_EXPIRED);
          return;
        }
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Set-Cookie', [
          serializeCookie(deviceSpec, result.token),
          serializeCookie(csrfSpec, randomToken()),
        ]);
        res.status(201).json(toPairedDeviceDto(result.device));
      } catch (error) {
        next(error);
      }
    },
  );

  router.post(
    '/api/v1/devices/heartbeat',
    csrf,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const token = parseCookies(req.headers.cookie).get(deviceSpec.name) ?? '';
        const device = await deps.devices.heartbeat(token);
        if (!device) {
          res.setHeader('Set-Cookie', clearCookieHeader(deviceSpec));
          res.status(401).json(DEVICE_REVOKED);
          return;
        }
        res.setHeader('Cache-Control', 'no-store');
        if (device.kind === 'display_screen') {
          const access = await signDisplayToken(device, deps.signing, deps.accessTtlSeconds);
          res.setHeader('Set-Cookie', [
            serializeCookie(accessSpec, access),
            serializeCookie(deviceSpec, token),
          ]);
        }
        res.status(200).json({ config: DEVICE_CONFIG, commands: [] });
      } catch (error) {
        next(error);
      }
    },
  );

  router.delete(
    '/api/v1/devices/:id',
    csrf,
    requestContext(),
    requireDeviceManager,
    requirePin(deps.signing),
    deps.adminLimits.edit,
    async (req: Request, res: Response, next: NextFunction): Promise<void> => {
      try {
        const deviceId = deviceIdSchema.safeParse(req.params.id);
        if (!deviceId.success) {
          sendValidationError(res, DEVICE_ID_VALIDATION_MESSAGE);
          return;
        }

        const principal = (req as AuthenticatedRequest).staff;
        const revoked = await deps.devices.revoke({
          venueId: principal.venueId,
          actorStaffId: principal.staffId,
          deviceId: deviceId.data,
        });
        if (!revoked) {
          res.status(404).json(DEVICE_NOT_FOUND);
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
