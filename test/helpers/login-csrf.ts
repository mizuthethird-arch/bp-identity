export const LOGIN_ORIGIN = 'http://127.0.0.1:5283';
const TOKEN = 'login-csrf-token';

interface Settable {
  set(field: string, value: string): unknown;
}

/** Supertest plugin that adds a matching bp_csrf cookie, X-CSRF-Token header and Origin to a login call. */
export function loginCsrf(...cookies: string[]): (req: Settable) => void {
  return (req) => {
    req.set('Origin', LOGIN_ORIGIN);
    req.set('Cookie', [...cookies, `bp_csrf=${TOKEN}`].join('; '));
    req.set('X-CSRF-Token', TOKEN);
  };
}
