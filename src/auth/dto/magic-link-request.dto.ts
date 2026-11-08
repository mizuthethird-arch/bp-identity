import { z } from 'zod';

export const magicLinkRequestSchema = z.object({
  email: z.email().max(190),
  remember_device: z.boolean().optional(),
});

/** The code is typed with spaces; they are removed before the six-digit check. */
const sixDigitCode = z
  .string()
  .max(12)
  .transform((value) => value.replace(/\s/g, ''))
  .pipe(z.string().regex(/^\d{6}$/));

export const magicLinkVerifySchema = z.union([
  z.object({ token: z.string().min(1).max(200) }).strict(),
  z.object({ email: z.email().max(190), code: sixDigitCode }).strict(),
]);

export type MagicLinkVerifyBody = { token: string } | { email: string; code: string };

export const MAGIC_LINK_VALIDATION_MESSAGE = 'email must be a valid address';
export const MAGIC_LINK_VERIFY_VALIDATION_MESSAGE =
  'send either a token, or an email and a six-digit code';
