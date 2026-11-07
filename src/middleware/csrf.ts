import { timingSafeEqual } from 'node:crypto';
import type { Request, RequestHandler } from 'express';
import { parseCookies } from './cookies.js';

export interface CsrfOptions {
  allowedOrigins: ReadonlyArray<string>;
  csrfCookieName: string;
}

const UNSAFE_METHODS: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/** Uniform body: never reveals which check failed. */
const BLOCKED_BODY = { error: { code: 'csrf', message: 'Request blocked' } } as const;

/**
 * Origin check. An explicit Origin header wins and must match exactly; without
 * it, the Referer origin is used. Malformed Referer values are a failure, never
 * an exception.
 */
function originAllowed(req: Request, allowed: ReadonlySet<string>): boolean {
  const origin = req.headers.origin;
  if (origin !== undefined) {
    return allowed.has(origin);
  }

  const referer = req.headers.referer;
  if (referer === undefined) {
    return false;
  }
  try {
    return allowed.has(new URL(referer).origin);
  } catch {
    return false;
  }
}

/**
 * Double-submit check: the csrf cookie and X-CSRF-Token header must both be
 * non-empty and equal. Lengths are compared first because timingSafeEqual
 * throws on unequal lengths.
 */
function doubleSubmitMatches(req: Request, cookieName: string): boolean {
  const cookieToken = parseCookies(req.headers.cookie).get(cookieName);
  const headerToken = req.headers['x-csrf-token'];
  if (
    cookieToken === undefined ||
    cookieToken === '' ||
    typeof headerToken !== 'string' ||
    headerToken === ''
  ) {
    return false;
  }

  const cookieBytes = Buffer.from(cookieToken, 'utf8');
  const headerBytes = Buffer.from(headerToken, 'utf8');
  if (cookieBytes.length !== headerBytes.length) {
    return false;
  }
  return timingSafeEqual(cookieBytes, headerBytes);
}

/**
 * CSRF protection for state-changing methods (POST, PUT, PATCH, DELETE).
 * Safe methods pass through untouched. Any failure responds 403 with a uniform
 * body.
 */
export function csrfProtection(options: CsrfOptions): RequestHandler {
  // 'null' is the opaque origin of sandboxed/file contexts and must never match.
  const allowed: ReadonlySet<string> = new Set(
    options.allowedOrigins.filter((origin) => origin !== 'null'),
  );
  const cookieName = options.csrfCookieName;

  return (req, res, next) => {
    if (!UNSAFE_METHODS.has(req.method.toUpperCase())) {
      next();
      return;
    }

    if (originAllowed(req, allowed) && doubleSubmitMatches(req, cookieName)) {
      next();
      return;
    }

    res.status(403).json(BLOCKED_BODY);
  };
}
