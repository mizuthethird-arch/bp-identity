import { createOutbox } from '@barpraza/service-kit';
import { Router, type Request, type RequestHandler, type Response } from 'express';
import type { AuditLogger } from '../audit/audit-logger.js';
import { cookieSpec } from '../auth/cookies.js';
import type { DeviceTokenService } from '../auth/device-token.service.js';
import { openStaffSession, toLoginStaff, toLoginUser } from '../auth/login.service.js';
import type { FactorOwner, MfaService } from '../auth/mfa.service.js';
import type { FactorStep, OwnerFactorService } from '../auth/owner-factor.js';
import type { PasskeyService } from '../auth/passkey.service.js';
import {
  findActiveStaffByUserId,
  type StaffRecord,
} from '../auth/repositories/staff.repository.js';
import { findUserById, type UserRecord } from '../auth/repositories/user.repository.js';
import type { SessionService } from '../auth/session.service.js';
import { verifyFactorStep, type FactorStepClaims } from '../auth/staff-token.js';
import type { DbPool } from '../db/pool.js';
import { withTransaction } from '../db/transaction.js';
import type { AuthLimits } from '../middleware/auth-limits.js';
import { parseCookies } from '../middleware/cookies.js';
import { csrfProtection } from '../middleware/csrf.js';
import { requestContext, type RequestContext } from '../middleware/request-context.js';
import { SESSION_EXPIRED_BODY } from '../middleware/require-staff.js';
import {
  codeBody,
  factorBody,
  INVALID_CODE,
  passkeyBody,
  sendFactorFailure,
  sendPasskeyFailure,
  VALIDATION,
} from './me-security.js';
import { answerStaffSession, type StaffSessionDeps } from './staff-session.js';

export interface SecondFactorRouterDeps extends StaffSessionDeps {
  pool: DbPool;
  sessions: SessionService;
  audit: AuditLogger;
  devices: DeviceTokenService;
  mfa: MfaService;
  passkeys: PasskeyService;
  ownerFactor: Pick<OwnerFactorService, 'owed'>;
  limits: Pick<AuthLimits, 'secondFactor'>;
  csrfAllowedOrigins: ReadonlyArray<string>;
}

/** The person who passed the first step, read again on every request. */
interface Pending {
  claims: FactorStepClaims;
  user: UserRecord;
  staff: StaffRecord;
  owed: FactorStep;
}

const BASE = '/api/v1/staff/auth/second-factor';

function pendingOf(res: Response): Pending {
  return res.locals['pending'] as Pending;
}

function ownerOf(res: Response): FactorOwner {
  const { user, staff } = pendingOf(res);
  return { userId: user.id, staffId: staff.id };
}

function refuseUnless(step: FactorStep['step']): RequestHandler {
  const reason = step === 'setup' ? 'already_enabled' : 'not_enrolled';
  return (_req, res, next) => {
    if (pendingOf(res).owed.step === step) next();
    else sendFactorFailure(res, { ok: false, reason });
  };
}

/** The second step of an owner's sign-in: sets a factor up or checks it, and then opens the session. */
export function createSecondFactorRouter(deps: SecondFactorRouterDeps): Router {
  const { pool, mfa, passkeys } = deps;
  const router = Router();
  const cookieName = cookieSpec('staff_factor', deps.cookies).name;
  const deviceCookie = cookieSpec('device', deps.cookies).name;

  async function findPending(token: string): Promise<Pending | null> {
    const claims = await verifyFactorStep(token, deps.signing);
    if (claims === null) return null;
    const user = await findUserById(pool, claims.sub);
    if (user === null || user.isLocked) return null;
    const staff = await findActiveStaffByUserId(pool, user.id);
    if (staff?.id !== claims.stf) return null;
    const owed = await deps.ownerFactor.owed(user.id, staff);
    return owed === null ? null : { claims, user, staff, owed };
  }

  const firstStepDone: RequestHandler = async (req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    const pending = await findPending(parseCookies(req.headers.cookie).get(cookieName) ?? '');
    if (pending === null) {
      res.status(401).json(SESSION_EXPIRED_BODY);
      return;
    }
    res.locals['pending'] = pending;
    next();
  };

  const change: RequestHandler[] = [
    csrfProtection({
      allowedOrigins: deps.csrfAllowedOrigins,
      csrfCookieName: `${deps.cookies.prefix}bp_csrf`,
    }),
    deps.limits.secondFactor,
    requestContext(),
    firstStepDone,
  ];
  const setup = [...change, refuseUnless('setup')];
  const verify = [...change, refuseUnless('verify')];

  /** Opens the full session once the second step is right. */
  async function finish(req: Request, res: Response, recoveryCodes?: string[]): Promise<void> {
    const { claims, user, staff } = pendingOf(res);
    const { context } = req as Request & { context: RequestContext };
    const sessionId = await openStaffSession(deps, user, staff, context, claims.amr);

    const existingToken = parseCookies(req.headers.cookie).get(deviceCookie) || null;
    if (existingToken !== null) await deps.devices.clearPinLock(existingToken, staff.id);
    const remembered = claims.rem
      ? await deps.devices.remember({
          venueId: staff.venueId,
          staffId: staff.id,
          sessionId,
          existingToken,
        })
      : null;

    await withTransaction(pool, (conn) =>
      createOutbox({ producer: 'identity', venueId: staff.venueId }).enqueue(
        conn,
        'staff.signed_in',
        {
          staff_id: staff.id,
          device_id: remembered?.deviceId ?? null,
          method: claims.amr,
          surface: 'panel',
        },
      ),
    );
    const opened = { sessionId, user: toLoginUser(user), staff: toLoginStaff(staff) };
    const extras = { deviceToken: remembered?.token, recoveryCodes };
    await answerStaffSession(res, opened, claims.amr, deps, extras);
  }

  router.get(BASE, firstStepDone, (_req, res) => {
    const { step, methods } = pendingOf(res).owed;
    res.json({ step, methods });
  });

  router.post(BASE, verify, async (req: Request, res: Response) => {
    const body = factorBody.safeParse(req.body);
    if (!body.success) {
      res.status(400).json(VALIDATION);
      return;
    }
    const { user } = pendingOf(res);
    const check = await mfa.verify(user.id, body.data);
    if (check.ok) {
      await finish(req, res);
      return;
    }
    if (check.reason === 'invalid_code') {
      await deps.audit.record(
        { type: 'login.failed', reason: 'invalid_code', userId: user.id },
        pool,
      );
      res.status(401).json(INVALID_CODE);
      return;
    }
    sendFactorFailure(res, check);
  });

  router.post(`${BASE}/totp`, setup, async (_req: Request, res: Response) => {
    const { user } = pendingOf(res);
    const enrolment = await mfa.enrol(user.id, user.email);
    if (enrolment === null) sendFactorFailure(res, { ok: false, reason: 'already_enabled' });
    else res.json({ secret: enrolment.secret, otpauth_url: enrolment.otpauthUrl });
  });

  router.post(`${BASE}/totp/confirm`, setup, async (req: Request, res: Response) => {
    const body = codeBody.safeParse(req.body);
    if (!body.success) {
      res.status(400).json(VALIDATION);
      return;
    }
    const result = await mfa.confirm(ownerOf(res), body.data.code, true);
    if (result.ok) await finish(req, res, result.recoveryCodes);
    else sendFactorFailure(res, result);
  });

  router.post(`${BASE}/passkey/options`, setup, async (_req: Request, res: Response) => {
    const { user } = pendingOf(res);
    res.json(await passkeys.creationOptions(user.id, user.email));
  });

  router.post(`${BASE}/passkey`, setup, async (req: Request, res: Response) => {
    const body = passkeyBody.safeParse(req.body);
    if (!body.success) {
      res.status(400).json(VALIDATION);
      return;
    }
    const { label, response } = body.data;
    const rules = { required: true, firstOnly: true };
    const result = await passkeys.register(ownerOf(res), label, response, rules);
    if (result.ok) await finish(req, res, result.recoveryCodes ?? undefined);
    else sendPasskeyFailure(res, result.reason);
  });

  return router;
}
