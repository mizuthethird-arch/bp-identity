export type ErrorCode =
  | 'BAD_REQUEST'
  | 'NOT_FOUND'
  | 'PAYLOAD_TOO_LARGE'
  | 'INTERNAL'
  | 'VALIDATION_ERROR'
  | 'INVALID_CREDENTIALS'
  | 'FORBIDDEN'
  | 'RATE_LIMITED';

export interface ErrorBody {
  error: { code: ErrorCode; message: string };
}

export interface ErrorResponse {
  status: number;
  body: ErrorBody;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function statusOf(error: unknown): number | undefined {
  if (!isRecord(error)) return undefined;
  const status = error['status'];
  return typeof status === 'number' ? status : undefined;
}

/**
 * Converts any throwable into a safe client-facing body. Internal details such
 * as messages, stacks and SQL are deliberately dropped.
 */
export function toErrorResponse(error: unknown): ErrorResponse {
  switch (statusOf(error)) {
    case 413:
      return {
        status: 413,
        body: { error: { code: 'PAYLOAD_TOO_LARGE', message: 'Request body too large' } },
      };
    case 400:
      return {
        status: 400,
        body: { error: { code: 'BAD_REQUEST', message: 'Malformed request' } },
      };
    default:
      return {
        status: 500,
        body: { error: { code: 'INTERNAL', message: 'Internal server error' } },
      };
  }
}
