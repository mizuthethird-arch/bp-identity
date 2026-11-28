import { z } from 'zod';

/** RFC 7636 code verifier: 43 to 128 characters from the unreserved set. */
const PKCE_VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;

export const googleSignInSchema = z.strictObject({
  code: z.string().min(1).max(2048),
  code_verifier: z.string().regex(PKCE_VERIFIER),
  nonce: z.string().min(1).max(200),
  surface: z.enum(['pwa', 'panel']),
});

export const GOOGLE_SIGN_IN_VALIDATION_MESSAGE =
  'send code, code_verifier, nonce and surface (pwa or panel)';
