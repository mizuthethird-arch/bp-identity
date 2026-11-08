import { z } from 'zod';

export const loginRequestSchema = z.object({
  email: z.preprocess(
    (value) => (typeof value === 'string' ? value.trim().toLowerCase() : value),
    z.email().max(254),
  ),
  password: z.string().min(1).max(1024),
  remember_device: z.boolean().optional(),
});

/** Output type: the normalised request body accepted by the login endpoint. */
export type LoginRequestDto = z.infer<typeof loginRequestSchema>;

export const LOGIN_VALIDATION_MESSAGE =
  'email must be a valid address and password must not be empty';
