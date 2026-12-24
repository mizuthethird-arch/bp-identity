import type { Request, RequestHandler, Response } from 'express';
import type { PermissionSession } from '../auth/owner-factor.js';
import { parseCookies } from './cookies.js';

export interface StaffPrincipal {
  userId: string;
  staffId: string;
  venueId: string;
  sessionId: string;
  role: string;
  deviceId: string | null;
  amr: 'password' | 'google' | 'pin' | 'magic_link' | 'passkey';
  permissions: ReadonlyArray<string>;
}

export interface StaffAccessClaimsLike {
  sub: string;
  sid: string;
  stf: string;
  vid: string;
  rol: string;
  dev?: string;
  amr: 'password' | 'google' | 'pin' | 'magic_link' | 'passkey';
}

export interface StaffAuthDeps {
  accessCookieName: string;
  /** Verifies the token and its staff audience; resolves null when invalid. */
  verifyAccess(token: string): Promise<StaffAccessClaimsLike | null>;
  /** Should be cached by the caller for 60 s. */
  isSessionAndStaffActive(sessionId: string, staffId: string): Promise<boolean>;
  /** True when the session is live but its staff member was deactivated. Optional. */
  isStaffDeactivated?(sessionId: string, staffId: string): Promise<boolean>;
  /** Cached by the caller. */
  permissionsForRole(roleKey: string, session: PermissionSession): Promise<ReadonlyArray<string>>;
  now?: () => number;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace -- Express augments its global Request type this way.
  namespace Express {
    interface Request {
      staff?: StaffPrincipal;
    }
  }
}

export const SESSION_EXPIRED_BODY = {
  error: { code: 'session_expired', message: 'Session expired' },
} as const;

const NO_PANEL_ACCESS_BODY = {
  error: { code: 'no_panel_access', message: 'No panel access for this account' },
} as const;

export const FORBIDDEN_BODY = {
  error: { code: 'forbidden', message: 'Insufficient permissions' },
} as const;

/**
 * Resolves the request's staff principal. Returns true when the request may
 * continue; false after a response has already been written.
 */
async function authorize(
  deps: StaffAuthDeps,
  permission: string | undefined,
  deactivatedStaffIs403: boolean,
  req: Request,
  res: Response,
): Promise<boolean> {
  const token = parseCookies(req.headers.cookie).get(deps.accessCookieName);
  if (token === undefined || token === '') {
    res.status(401).json(SESSION_EXPIRED_BODY);
    return false;
  }

  const claims = await deps.verifyAccess(token);
  if (!claims || !claims.sub) {
    res.status(401).json(SESSION_EXPIRED_BODY);
    return false;
  }

  // A revoked session or deactivated staff must look like an expired session
  // so the client calls refresh (which then fails for deactivated staff).
  const active = await deps.isSessionAndStaffActive(claims.sid, claims.stf);
  if (!active) {
    if (deactivatedStaffIs403 && (await deps.isStaffDeactivated?.(claims.sid, claims.stf))) {
      res.status(403).json(NO_PANEL_ACCESS_BODY);
      return false;
    }
    res.status(401).json(SESSION_EXPIRED_BODY);
    return false;
  }

  const permissions = await deps.permissionsForRole(claims.rol, {
    userId: claims.sub,
    amr: claims.amr,
  });
  if (permission !== undefined && !permissions.includes(permission)) {
    res.status(403).json(FORBIDDEN_BODY);
    return false;
  }

  req.staff = {
    userId: claims.sub,
    staffId: claims.stf,
    venueId: claims.vid,
    sessionId: claims.sid,
    role: claims.rol,
    deviceId: claims.dev ?? null,
    amr: claims.amr,
    permissions,
  };
  return true;
}

/**
 * Authenticates a staff request from the access cookie and optionally checks
 * a permission. Every response carries `Cache-Control: no-store`. Unexpected
 * failures (for example a dependency outage) are forwarded to the error
 * handler rather than reported as 401.
 */
export function requireStaff(
  deps: StaffAuthDeps,
  permission?: string,
  options: { deactivatedStaffIs403: boolean } = { deactivatedStaffIs403: false },
): RequestHandler {
  return (req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    authorize(deps, permission, options.deactivatedStaffIs403, req, res).then(
      (passed) => {
        if (passed) {
          next();
        }
      },
      (error: unknown) => {
        next(error);
      },
    );
  };
}
