import type { Request, RequestHandler, Response } from 'express';
import { parseCookies } from './cookies.js';
import { SESSION_EXPIRED_BODY } from './require-staff.js';

export interface CustomerPrincipal {
  userId: string;
  sessionId: string;
}

export interface CustomerAccessClaimsLike {
  sub: string;
  sid: string;
}

export interface CustomerAuthDeps {
  accessCookieName: string;
  /** Verifies the token and its customer audience; resolves null when invalid. */
  verifyAccess(token: string): Promise<CustomerAccessClaimsLike | null>;
  /** True while the session is live and belongs to this customer. */
  isSessionActive(sessionId: string, userId: string): Promise<boolean>;
}

export type CustomerRequest = Request & { customer?: CustomerPrincipal };

/** Resolves the customer principal from the customer access cookie. Writes 401 and returns false when it fails. */
async function authorize(deps: CustomerAuthDeps, req: Request, res: Response): Promise<boolean> {
  const token = parseCookies(req.headers.cookie).get(deps.accessCookieName);
  if (token === undefined || token === '') {
    res.status(401).json(SESSION_EXPIRED_BODY);
    return false;
  }

  const claims = await deps.verifyAccess(token);
  if (claims === null || !(await deps.isSessionActive(claims.sid, claims.sub))) {
    res.status(401).json(SESSION_EXPIRED_BODY);
    return false;
  }

  (req as CustomerRequest).customer = { userId: claims.sub, sessionId: claims.sid };
  return true;
}

/**
 * Authenticates a customer request from the customer access cookie. A staff token never passes:
 * it fails the customer audience check. Every response carries `Cache-Control: no-store`.
 */
export function requireCustomer(deps: CustomerAuthDeps): RequestHandler {
  return (req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    authorize(deps, req, res).then(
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
