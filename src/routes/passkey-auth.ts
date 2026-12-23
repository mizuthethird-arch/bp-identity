import { Router, type Request } from 'express';
import type { AuthenticationResponseJSON } from '@simplewebauthn/server';
import { z } from 'zod';
import { cookieSpec } from '../auth/cookies.js';
import type { DeviceTokenService } from '../auth/device-token.service.js';
import type { PasskeyService } from '../auth/passkey.service.js';
import type { AuthLimits } from '../middleware/auth-limits.js';
import { parseCookies } from '../middleware/cookies.js';
import { csrfProtection } from '../middleware/csrf.js';
import { requestContext, type RequestContext } from '../middleware/request-context.js';
import { answerStaffSession, type StaffSessionDeps } from './staff-session.js';

export interface PasskeyAuthRouterDeps extends StaffSessionDeps {
  limits: Pick<AuthLimits, 'passkey' | 'passkeyOptions'>;
  passkeys: PasskeyService;
  devices: DeviceTokenService;
  csrfAllowedOrigins: ReadonlyArray<string>;
}

const signInBody = z.strictObject({ response: z.looseObject({ id: z.string() }) });

const VALIDATION = { error: { code: 'validation_error', message: 'Send the passkey response' } };
const INVALID = { error: { code: 'invalid_passkey', message: 'The passkey was not accepted' } };
const NO_PANEL_ACCESS = {
  error: { code: 'no_panel_access', message: 'No panel access for this account' },
};

/** Panel sign-in with a passkey. */
export function createPasskeyAuthRouter(deps: PasskeyAuthRouterDeps): Router {
  const router = Router();
  const csrf = csrfProtection({
    allowedOrigins: deps.csrfAllowedOrigins,
    csrfCookieName: `${deps.cookies.prefix}bp_csrf`,
  });
  const deviceCookie = cookieSpec('device', deps.cookies).name;

  router.post(
    '/api/v1/auth/passkey/options',
    csrf,
    deps.limits.passkeyOptions,
    async (_req, res) => {
      res.setHeader('Cache-Control', 'no-store');
      res.json(await deps.passkeys.signInOptions());
    },
  );

  router.post(
    '/api/v1/auth/passkey',
    csrf,
    deps.limits.passkey,
    requestContext(),
    async (req, res) => {
      res.setHeader('Cache-Control', 'no-store');
      const body = signInBody.safeParse(req.body);
      if (!body.success) {
        res.status(400).json(VALIDATION);
        return;
      }
      const { context } = req as Request & { context: RequestContext };
      const result = await deps.passkeys.signIn(
        body.data.response as unknown as AuthenticationResponseJSON,
        context,
      );
      if (!result.ok) {
        const refused = result.reason === 'no_panel_access';
        res.status(refused ? 403 : 401).json(refused ? NO_PANEL_ACCESS : INVALID);
        return;
      }
      const deviceToken = parseCookies(req.headers.cookie).get(deviceCookie);
      if (deviceToken) await deps.devices.clearPinLock(deviceToken, result.staff.id);
      await answerStaffSession(res, result, 'passkey', deps);
    },
  );

  return router;
}
