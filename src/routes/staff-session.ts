import { randomBytes } from 'node:crypto';
import type { Response } from 'express';
import { staffAccessClaims } from '../auth/access-claims.js';
import { cookieSpec, serializeCookie, type CookieConfig } from '../auth/cookies.js';
import { toLoginResponseDto } from '../auth/dto/login-response.dto.js';
import type { LoginStaff, LoginUser } from '../auth/login.service.js';
import type { RefreshTokenService } from '../auth/refresh-token.service.js';
import {
  signStaffAccessToken,
  type StaffAccessClaims,
  type StaffTokenConfig,
} from '../auth/staff-token.js';

export interface StaffSessionDeps {
  refreshTokens: RefreshTokenService;
  permissionsForRole: (roleKey: string) => Promise<ReadonlyArray<string>>;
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

/** Sets the session cookies of a new panel session and answers who signed in. */
export async function answerStaffSession(
  res: Response,
  { sessionId, user, staff }: OpenedStaffSession,
  amr: StaffAccessClaims['amr'],
  deps: StaffSessionDeps,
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
  res.setHeader('Set-Cookie', [
    serializeCookie(cookieSpec('staff_access', deps.cookies, accessLife), access),
    serializeCookie(cookieSpec('staff_refresh', deps.cookies, refreshLife), refresh.token),
    serializeCookie(
      cookieSpec('csrf', deps.cookies, refreshLife),
      randomBytes(32).toString('base64url'),
    ),
  ]);
  res.status(200).json(
    toLoginResponseDto(user, staff, {
      permissions: await deps.permissionsForRole(staff.role),
      expiresAt: new Date(Date.now() + deps.accessTtlSeconds * 1000),
    }),
  );
}
