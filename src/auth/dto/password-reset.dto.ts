import { z } from 'zod';

export const passwordForgotSchema = z.object({
  email: z.email().max(190),
});

export const passwordResetSchema = z.object({
  token: z.string().min(1).max(200),
  new_password: z.string().min(1).max(1024),
});

/** The staff reset body, mapped to the audience-neutral request the reset router takes. */
export const staffPasswordResetRequest = passwordResetSchema.transform(
  ({ token, new_password }) => ({
    token,
    newPassword: new_password,
  }),
);

/** The customer reset body: the new password is sent as `password`. */
export const customerPasswordResetRequest = z
  .object({
    token: z.string().min(1).max(200),
    password: z.string().min(1).max(1024),
  })
  .transform(({ token, password }) => ({ token, newPassword: password }));

export const PASSWORD_FORGOT_VALIDATION_MESSAGE = 'email must be a valid address';
export const PASSWORD_RESET_VALIDATION_MESSAGE = 'send a token and a new password';
