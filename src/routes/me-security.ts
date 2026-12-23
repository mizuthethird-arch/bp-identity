import { Router, type Request, type RequestHandler, type Response } from 'express';
import { z } from 'zod';
import { cookieSpec, type CookieConfig } from '../auth/cookies.js';
import { recoveryCodeSchema, totpCodeSchema } from '../auth/dto/login-request.dto.js';
import type { FactorFailure, FactorOwner, MfaService, SecondFactor } from '../auth/mfa.service.js';
import type { PasskeyService } from '../auth/passkey.service.js';
import type { PasskeyRecord } from '../auth/repositories/passkey.repository.js';
import { findUserById } from '../auth/repositories/user.repository.js';
import type { SessionService } from '../auth/session.service.js';
import { verifyStaffAccessToken } from '../auth/staff-token.js';
import type { DbPool } from '../db/pool.js';
import { csrfProtection } from '../middleware/csrf.js';
import { sendRateLimited } from '../middleware/rate-limit.js';
import { requestContext } from '../middleware/request-context.js';
import {
  requireStaff,
  type StaffAuthDeps,
  type StaffPrincipal,
} from '../middleware/require-staff.js';
import type { StaffSigningConfig } from './staff-auth.js';

export interface MeSecurityRouterDeps {
  pool: DbPool;
  mfa: MfaService;
  passkeys: PasskeyService;
  cookies: CookieConfig;
  signing: StaffSigningConfig;
  sessions: SessionService;
  permissionsForRole: StaffAuthDeps['permissionsForRole'];
  csrfAllowedOrigins: ReadonlyArray<string>;
  editLimit: RequestHandler;
}

const OWNER_ROLE = 'owner';

const codeBody = z.strictObject({ code: totpCodeSchema });
const factorBody = z.union([
  codeBody,
  z
    .strictObject({ recovery_code: recoveryCodeSchema })
    .transform(({ recovery_code }) => ({ recoveryCode: recovery_code })),
]);
const passkeyBody = z.strictObject({
  label: z.string().trim().min(1).max(60),
  response: z.record(z.string(), z.unknown()),
});

const VALIDATION = { error: { code: 'validation_error', message: 'Check the fields' } };
const PIN_SESSION = {
  error: {
    code: 'pin_session_not_allowed',
    message: 'A PIN session cannot change this. Sign in with your password or a link.',
  },
};
const INVALID_CODE = { error: { code: 'invalid_code', message: 'Wrong or used code' } };
const NOT_ENROLLED = { error: { code: 'not_enrolled', message: 'There is no authenticator' } };
const ALREADY_ENABLED = {
  error: { code: 'already_enabled', message: 'An authenticator is already on' },
};
const INVALID_PASSKEY = {
  error: { code: 'invalid_passkey', message: 'The passkey was not accepted' },
};
const PASSKEY_TAKEN = {
  error: { code: 'passkey_taken', message: 'This passkey is already registered' },
};
const NOT_FOUND = { error: { code: 'not_found', message: 'Passkey not found' } };

function staffOf(req: Request): StaffPrincipal {
  return (req as Request & { staff: StaffPrincipal }).staff;
}

function ownerOf(req: Request): FactorOwner {
  const { userId, staffId } = staffOf(req);
  return { userId, staffId };
}

const refusePinSession: RequestHandler = (req, res, next) => {
  if (staffOf(req).amr === 'pin') res.status(403).json(PIN_SESSION);
  else next();
};

function sendFailure(res: Response, failure: FactorFailure): void {
  switch (failure.reason) {
    case 'rate_limited':
      sendRateLimited(res, failure.retryAfterSeconds);
      return;
    case 'invalid_code':
      res.status(400).json(INVALID_CODE);
      return;
    case 'not_enrolled':
      res.status(409).json(NOT_ENROLLED);
      return;
    case 'already_enabled':
      res.status(409).json(ALREADY_ENABLED);
  }
}

function toPasskeyDto(passkey: PasskeyRecord): Record<string, string | null> {
  return {
    id: passkey.id,
    label: passkey.label,
    created_at: passkey.createdAt.toISOString(),
    last_used_at: passkey.lastUsedAt?.toISOString() ?? null,
  };
}

/** How the signed-in staff member protects their account: authenticator app, recovery codes and passkeys. */
export function createMeSecurityRouter(deps: MeSecurityRouterDeps): Router {
  const { mfa, passkeys } = deps;
  const router = Router();
  const signedIn = requireStaff({
    accessCookieName: cookieSpec('staff_access', deps.cookies).name,
    verifyAccess: (token) => verifyStaffAccessToken(token, deps.signing),
    isSessionAndStaffActive: (sid, stf) => deps.sessions.isActive(sid, stf),
    permissionsForRole: deps.permissionsForRole,
  });
  const change: RequestHandler[] = [
    csrfProtection({
      allowedOrigins: deps.csrfAllowedOrigins,
      csrfCookieName: `${deps.cookies.prefix}bp_csrf`,
    }),
    requestContext(),
    signedIn,
    deps.editLimit,
    refusePinSession,
  ];

  async function emailOf(req: Request): Promise<string> {
    const user = await findUserById(deps.pool, staffOf(req).userId);
    return String(user?.email);
  }

  /** Answers 400 and gives null when the body has no second factor. */
  function factorOf(req: Request, res: Response): SecondFactor | null {
    const body = factorBody.safeParse(req.body);
    if (body.success) return body.data;
    res.status(400).json(VALIDATION);
    return null;
  }

  router.get('/api/v1/me/mfa', signedIn, async (req, res) => {
    const { userId, role } = staffOf(req);
    const state = await mfa.state(userId);
    res.json({
      required: role === OWNER_ROLE,
      totp_enabled: state.totpEnabled,
      recovery_codes_left: state.recoveryCodesLeft,
      passkeys: (await passkeys.list(userId)).map(toPasskeyDto),
    });
  });

  router.post('/api/v1/me/mfa/totp', change, async (req: Request, res: Response) => {
    const enrolment = await mfa.enrol(staffOf(req).userId, await emailOf(req));
    if (enrolment === null) {
      res.status(409).json(ALREADY_ENABLED);
      return;
    }
    res.json({ secret: enrolment.secret, otpauth_url: enrolment.otpauthUrl });
  });

  router.post('/api/v1/me/mfa/totp/confirm', change, async (req: Request, res: Response) => {
    const body = codeBody.safeParse(req.body);
    if (!body.success) {
      res.status(400).json(VALIDATION);
      return;
    }
    const result = await mfa.confirm(ownerOf(req), body.data.code);
    if (result.ok) res.json({ recovery_codes: result.recoveryCodes });
    else sendFailure(res, result);
  });

  router.post('/api/v1/me/mfa/totp/disable', change, async (req: Request, res: Response) => {
    const factor = factorOf(req, res);
    if (factor === null) return;
    const result = await mfa.disable(ownerOf(req), factor);
    if (result.ok) res.status(204).end();
    else sendFailure(res, result);
  });

  router.post('/api/v1/me/mfa/recovery-codes', change, async (req: Request, res: Response) => {
    const factor = factorOf(req, res);
    if (factor === null) return;
    const result = await mfa.renewRecoveryCodes(ownerOf(req), factor);
    if (result.ok) res.json({ recovery_codes: result.recoveryCodes });
    else sendFailure(res, result);
  });

  router.post('/api/v1/me/passkeys/options', change, async (req: Request, res: Response) => {
    res.json(await passkeys.creationOptions(staffOf(req).userId, await emailOf(req)));
  });

  router.post('/api/v1/me/passkeys', change, async (req: Request, res: Response) => {
    const body = passkeyBody.safeParse(req.body);
    if (!body.success) {
      res.status(400).json(VALIDATION);
      return;
    }
    const result = await passkeys.register(ownerOf(req), body.data.label, body.data.response);
    if (result.ok) res.status(201).json(toPasskeyDto(result.passkey));
    else if (result.reason === 'passkey_taken') res.status(409).json(PASSKEY_TAKEN);
    else res.status(400).json(INVALID_PASSKEY);
  });

  router.delete('/api/v1/me/passkeys/:id', change, async (req: Request, res: Response) => {
    const removed = await passkeys.remove(ownerOf(req), String(req.params['id']));
    if (removed) res.status(204).end();
    else res.status(404).json(NOT_FOUND);
  });

  return router;
}
