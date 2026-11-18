import type { NextFunction, Request, Response } from 'express';
import { toErrorResponse } from '../errors.js';

/**
 * Terminal Express error middleware. Client-safe bodies only; unexpected
 * failures are logged through the request logger, which redacts auth headers.
 */
export function errorHandler(
  error: unknown,
  req: Request,
  res: Response,
  _next: NextFunction,
): void {
  const { status, body } = toErrorResponse(error);
  if (status >= 500) {
    req.log.error({ err: error }, 'unhandled request error');
  }
  res.status(status).json(body);
}

export function notFoundHandler(_req: Request, res: Response): void {
  res.status(404).json({ error: { code: 'not_found', message: 'Route not found' } });
}
