import { describe, expect, it } from 'vitest';
import type { NextFunction, Request, Response } from 'express';
import { errorHandler } from '../../src/middleware/error-handler.js';

interface Captured {
  status: number | undefined;
  body: unknown;
}

function fakeRes(): { res: Response; captured: Captured } {
  const captured: Captured = { status: undefined, body: undefined };
  const res = {
    status(code: number) {
      captured.status = code;
      return res;
    },
    json(body: unknown) {
      captured.body = body;
      return res;
    },
  };
  return { res: res as unknown as Response, captured };
}

interface FakeReq {
  req: Request;
  logged: unknown[];
}

function fakeReq(): FakeReq {
  const logged: unknown[] = [];
  const req = {
    log: {
      error: (payload: unknown) => {
        logged.push(payload);
      },
    },
  };
  return { req: req as unknown as Request, logged };
}

const next = (() => undefined) as NextFunction;

describe('errorHandler', () => {
  it('returns 500 and logs the error for an unexpected failure', () => {
    const { req, logged } = fakeReq();
    const { res, captured } = fakeRes();

    errorHandler(new Error('ER_ACCESS_DENIED for user root'), req, res, next);

    expect(captured.status).toBe(500);
    expect(captured.body).toEqual({
      error: { code: 'internal', message: 'Internal server error' },
    });
    expect(logged).toHaveLength(1);
  });

  it('returns 413 without logging an error for oversized payloads', () => {
    const { req, logged } = fakeReq();
    const { res, captured } = fakeRes();

    errorHandler({ status: 413 }, req, res, next);

    expect(captured.status).toBe(413);
    expect(captured.body).toEqual({
      error: { code: 'payload_too_large', message: 'Request body too large' },
    });
    expect(logged).toHaveLength(0);
  });

  it('never writes internal details into the response body [SEC]', () => {
    const { req } = fakeReq();
    const { res, captured } = fakeRes();

    errorHandler(new Error('at /app/src/db/pool.ts:42 SELECT * FROM users'), req, res, next);

    const serialized = JSON.stringify(captured.body);
    expect(serialized).not.toMatch(/SELECT|pool\.ts|users/);
  });
});
