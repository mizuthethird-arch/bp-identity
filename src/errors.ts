/**
 * Every error code the API sends: lowercase snake_case, one list. A route that needs a new
 * code adds it here first. test/contract/error-codes.test.ts fails on any other literal.
 */
export const ERROR_CODES = [
  'already_enabled',
  'already_staff',
  'email_taken',
  'erasure_unavailable',
  'bad_request',
  'code_expired',
  'csrf',
  'device_not_found',
  'device_not_remembered',
  'device_revoked',
  'forbidden',
  'pin_required',
  'recent_signin_required',
  'internal',
  'invalid_code',
  'invalid_credentials',
  'invalid_link',
  'invalid_passkey',
  'invalid_token',
  'last_factor',
  'last_owner',
  'link_expired',
  'locked',
  'mfa_required',
  'no_panel_access',
  'not_enrolled',
  'not_found',
  'oidc_invalid',
  'oidc_unavailable',
  'owner_locked_permission',
  'passkey_taken',
  'payload_too_large',
  'pin_not_set',
  'pin_session_not_allowed',
  'rate_limited',
  'refresh_reuse',
  'role_not_found',
  'second_factor_required',
  'session_expired',
  'session_not_found',
  'staff_not_found',
  'unknown_permission',
  'validation_error',
  'weak_password',
  'weak_pin',
  'wrong_pin',
] as const;

export type ErrorCode = (typeof ERROR_CODES)[number];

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
        body: { error: { code: 'payload_too_large', message: 'Request body too large' } },
      };
    case 400:
      return {
        status: 400,
        body: { error: { code: 'bad_request', message: 'Malformed request' } },
      };
    default:
      return {
        status: 500,
        body: { error: { code: 'internal', message: 'Internal server error' } },
      };
  }
}
