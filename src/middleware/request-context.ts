import { createHash } from 'node:crypto';
import type { RequestHandler } from 'express';
import { runInRequestScope } from '../audit/request-scope.js';

/**
 * Per-request client context used when persisting sessions. The raw IP is
 * never stored or logged; only its SHA-256 digest leaves this module.
 */
export interface RequestContext {
  ipHash: Buffer | null;
  userAgent: string | null;
}

export const MAX_USER_AGENT_LENGTH = 512;

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace -- Express augments its global Request type this way.
  namespace Express {
    interface Request {
      context?: RequestContext;
    }
  }
}

/** SHA-256 of the trimmed IP as a 32-byte Buffer; null when absent or blank. */
export function hashIp(ip: string | undefined): Buffer | null {
  if (ip === undefined) {
    return null;
  }
  const trimmed = ip.trim();
  if (trimmed === '') {
    return null;
  }
  return createHash('sha256').update(trimmed, 'utf8').digest();
}

function isControlCode(code: number): boolean {
  return code < 0x20 || code === 0x7f;
}

/**
 * Normalises the User-Agent header: first value when repeated, trimmed,
 * control characters removed, truncated to MAX_USER_AGENT_LENGTH code units.
 */
export function parseUserAgent(header: string | string[] | undefined): string | null {
  const raw = Array.isArray(header) ? header[0] : header;
  if (raw === undefined) {
    return null;
  }

  let cleaned = '';
  for (const char of raw.trim()) {
    const code = char.charCodeAt(0);
    if (!isControlCode(code)) {
      cleaned += char;
    }
  }

  let truncated = cleaned.slice(0, MAX_USER_AGENT_LENGTH);
  // Avoid leaving a lone high surrogate at the cut point (NaN on empty input compares false).
  const last = truncated.charCodeAt(truncated.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) {
    truncated = truncated.slice(0, -1);
  }

  return truncated === '' ? null : truncated;
}

/** Attaches `req.context` with the hashed client IP and sanitised user agent. */
export function requestContext(): RequestHandler {
  return (req, _res, next) => {
    const ipHash = hashIp(req.ip);
    req.context = {
      ipHash,
      userAgent: parseUserAgent(req.headers['user-agent']),
    };
    // Audit rows written anywhere in this request carry the request id and IP hash.
    const { id } = req as unknown as { id?: unknown };
    runInRequestScope({ requestId: typeof id === 'string' ? id : null, ipHash }, () => {
      next();
    });
  };
}
