import { randomBytes } from 'node:crypto';
import type { Response } from 'express';
import { staffAccessClaims } from '../auth/access-claims.js';
import {
  clearCookieHeader,
  cookieSpec,
  FACTOR_STEP_SECONDS,
  serializeCookie,
  type CookieConfig,
} from '../auth/cookies.js';
import { toLoginResponseDto } from '../auth/dto/login-response.dto.js';
import type { LoginStaff, LoginUser } from '../auth/login.service.js';
import type { OwedFactor } from '../auth/owner-factor.js';
import type { RefreshTokenService } from '../auth/refresh-token.service.js';
import type { StaffAuthDeps } from '../middleware/require-staff.js';
import {
  signFactorStep,
  signStaffAccessToken,
  type StaffAccessClaims,
  type StaffTokenConfig,
} from '../auth/staff-token.js';

export interface StaffSessionDeps {
  refreshTokens: RefreshTokenService;
  permissionsForRole: StaffAuthDeps['permissionsForRole'];
  staffName: (staffId: string) => Promise<string>;
  signing: StaffTokenConfig;
  cookies: CookieConfig;
  accessTtlSeconds: number;
  refreshTtlSeconds: number;
}

export interface OpenedStaffSession {
  sessionId: string;
  user: LoginUser;
  staff: LoginStaff;
}

/** What a sign-in with a second step may add to the usual answer. */
export interface SessionExtras {
  /** Raw remembered-device token. */
  deviceToken?: string | undefined;
  recoveryCodes?: string[] | undefined;
}

/** Answers that the owner still owes the second step, and opens no session. */
export async function askSecondFactor(
  res: Response,
  owed: OwedFactor,
  first: { amr: StaffAccessClaims['amr']; rememberDevice: boolean },
  deps: Pick<StaffSessionDeps, 'cookies' | 'signing'>,
): Promise<void> {
  const claims = {
    sub: owed.userId,
    stf: owed.staffId,
    amr: first.amr,
    rem: first.rememberDevice,
  };
  const token = await signFactorStep(claims, deps.signing, FACTOR_STEP_SECONDS);
  res.locals['notAFailure'] = true;
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Set-Cookie', serializeCookie(cookieSpec('staff_factor', deps.cookies), token));
  res.status(403).json({
    error: {
      code: 'second_factor_required',
      message: 'This account needs a second factor',
      step: owed.step,
      methods: owed.methods,
    },
  });
}

/** Sets the session cookies of a new panel session and answers who signed in. */
export async function answerStaffSession(
  res: Response,
  { sessionId, user, staff }: OpenedStaffSession,
  amr: StaffAccessClaims['amr'],
  deps: StaffSessionDeps,
  extras: SessionExtras = {},
): Promise<void> {
  const claims = await staffAccessClaims(
    { sub: user.id, sid: sessionId, stf: staff.id, vid: staff.venueId, rol: staff.role, amr },
    deps,
  );
  const access = await signStaffAccessToken(claims, deps.signing, deps.accessTtlSeconds);
  const refresh = await deps.refreshTokens.issue({ sessionId, ttlSeconds: deps.refreshTtlSeconds });
  const accessLife = { maxAgeSeconds: deps.accessTtlSeconds };
  const refreshLife = { maxAgeSeconds: deps.refreshTtlSeconds };
  res.setHeader('Cache-Control', 'no-store');
  const cookies = [
    serializeCookie(cookieSpec('staff_access', deps.cookies, accessLife), access),
    serializeCookie(cookieSpec('staff_refresh', deps.cookies, refreshLife), refresh.token),
    serializeCookie(
      cookieSpec('csrf', deps.cookies, refreshLife),
      randomBytes(32).toString('base64url'),
    ),
    clearCookieHeader(cookieSpec('staff_factor', deps.cookies)),
  ];
  if (extras.deviceToken !== undefined) {
    cookies.push(serializeCookie(cookieSpec('device', deps.cookies), extras.deviceToken));
  }
  res.setHeader('Set-Cookie', cookies);
  const body = toLoginResponseDto(user, staff, {
    permissions: await deps.permissionsForRole(staff.role, { userId: user.id, amr }),
    expiresAt: new Date(Date.now() + deps.accessTtlSeconds * 1000),
  });
  res.status(200).json({ ...body, recovery_codes: extras.recoveryCodes });
}
