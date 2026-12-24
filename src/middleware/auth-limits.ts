import type { Request, RequestHandler } from 'express';
import { parseCookies } from './cookies.js';
import { byBodyField, byIp, rateLimit, type RateLimitStore } from './rate-limit.js';

const MINUTE_MS = 60 * 1000;
const FIFTEEN_MINUTES_MS = 15 * MINUTE_MS;
const HOUR_MS = 60 * MINUTE_MS;

export interface AuthLimits {
  login: RequestHandler;
  magicLink: RequestHandler;
  magicLinkVerify: RequestHandler;
  forgot: RequestHandler;
  reset: RequestHandler;
  inviteAccept: RequestHandler;
  pin: RequestHandler;
  refresh: RequestHandler;
  pair: RequestHandler;
  customerRegister: RequestHandler;
  customerLogin: RequestHandler;
  customerForgot: RequestHandler;
  google: RequestHandler;
  passkeyOptions: RequestHandler;
  passkey: RequestHandler;
  secondFactor: RequestHandler;
  serviceToken: RequestHandler;
}

/**
 * The limits of every unauthenticated auth route, staff and customer, counted in a store
 * shared by all API instances. Login and PIN count failed answers only, so a busy venue IP
 * is not locked by correct sign-ins.
 */
export function createAuthLimits(store: RateLimitStore, deviceCookieName: string): AuthLimits {
  const email = byBodyField('email');
  const byDevice = (req: Request): string | undefined =>
    parseCookies(req.headers.cookie).get(deviceCookieName);
  /** One key for every address: the ceiling on wrong pairing codes across all of them. */
  const everyAddress = (): string => 'all';
  return {
    login: rateLimit(store, [
      { name: 'login-ip', limit: 10, windowMs: MINUTE_MS, key: byIp, failuresOnly: true },
      {
        name: 'login-email',
        limit: 5,
        windowMs: FIFTEEN_MINUTES_MS,
        key: email,
        failuresOnly: true,
      },
    ]),
    magicLink: rateLimit(store, [
      { name: 'magic-link-ip', limit: 10, windowMs: FIFTEEN_MINUTES_MS, key: byIp },
      { name: 'magic-link-email', limit: 3, windowMs: FIFTEEN_MINUTES_MS, key: email },
    ]),
    magicLinkVerify: rateLimit(store, [
      { name: 'verify-ip', limit: 20, windowMs: FIFTEEN_MINUTES_MS, key: byIp },
    ]),
    forgot: rateLimit(store, [
      { name: 'forgot-ip', limit: 10, windowMs: FIFTEEN_MINUTES_MS, key: byIp },
      { name: 'forgot-email', limit: 3, windowMs: HOUR_MS, key: email },
    ]),
    reset: rateLimit(store, [
      { name: 'reset-ip', limit: 20, windowMs: FIFTEEN_MINUTES_MS, key: byIp },
    ]),
    inviteAccept: rateLimit(store, [
      { name: 'invite-accept-ip', limit: 20, windowMs: FIFTEEN_MINUTES_MS, key: byIp },
    ]),
    pin: rateLimit(store, [
      {
        name: 'pin-device',
        limit: 5,
        windowMs: FIFTEEN_MINUTES_MS,
        key: byDevice,
        failuresOnly: true,
      },
      { name: 'pin-ip', limit: 20, windowMs: FIFTEEN_MINUTES_MS, key: byIp, failuresOnly: true },
    ]),
    refresh: rateLimit(store, [
      { name: 'refresh-ip', limit: 60, windowMs: FIFTEEN_MINUTES_MS, key: byIp },
    ]),
    pair: rateLimit(store, [
      { name: 'pair-ip', limit: 5, windowMs: FIFTEEN_MINUTES_MS, key: byIp, failuresOnly: true },
      {
        name: 'pair-all',
        limit: 100,
        windowMs: FIFTEEN_MINUTES_MS,
        key: everyAddress,
        statuses: [410],
      },
    ]),
    customerRegister: rateLimit(store, [
      { name: 'customer-register-ip', limit: 10, windowMs: HOUR_MS, key: byIp },
      { name: 'customer-register-email', limit: 3, windowMs: HOUR_MS, key: email },
    ]),
    customerLogin: rateLimit(store, [
      { name: 'customer-login-ip', limit: 10, windowMs: MINUTE_MS, key: byIp, failuresOnly: true },
      {
        name: 'customer-login-email',
        limit: 5,
        windowMs: FIFTEEN_MINUTES_MS,
        key: email,
        failuresOnly: true,
      },
    ]),
    google: rateLimit(store, [
      { name: 'google-ip', limit: 20, windowMs: FIFTEEN_MINUTES_MS, key: byIp, failuresOnly: true },
    ]),
    passkeyOptions: rateLimit(store, [
      { name: 'passkey-options-ip', limit: 60, windowMs: FIFTEEN_MINUTES_MS, key: byIp },
    ]),
    passkey: rateLimit(store, [
      {
        name: 'passkey-ip',
        limit: 20,
        windowMs: FIFTEEN_MINUTES_MS,
        key: byIp,
        failuresOnly: true,
      },
    ]),
    secondFactor: rateLimit(store, [
      { name: 'second-factor-ip', limit: 60, windowMs: FIFTEEN_MINUTES_MS, key: byIp },
    ]),
    serviceToken: rateLimit(store, [
      {
        name: 'service-token-client',
        limit: 10,
        windowMs: FIFTEEN_MINUTES_MS,
        key: byBodyField('client_id'),
        failuresOnly: true,
      },
      {
        name: 'service-token-ip',
        limit: 30,
        windowMs: FIFTEEN_MINUTES_MS,
        key: byIp,
        failuresOnly: true,
      },
    ]),
    customerForgot: rateLimit(store, [
      { name: 'customer-forgot-ip', limit: 10, windowMs: FIFTEEN_MINUTES_MS, key: byIp },
      { name: 'customer-forgot-email', limit: 3, windowMs: HOUR_MS, key: email },
    ]),
  };
}
