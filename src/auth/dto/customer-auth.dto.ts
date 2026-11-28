import { z } from 'zod';

const normalisedEmail = z.preprocess(
  (value) => (typeof value === 'string' ? value.trim().toLowerCase() : value),
  z.email().max(254),
);

export const customerRegisterSchema = z.strictObject({
  email: normalisedEmail,
  password: z.string().min(1).max(1024),
  display_name: z.string().trim().min(1).max(80),
  consents: z.strictObject({
    terms: z.literal(true),
    marketing: z.boolean().optional(),
  }),
  locale: z.enum(['es', 'gl']).optional(),
});

export const customerLoginSchema = z.strictObject({
  email: normalisedEmail,
  password: z.string().min(1).max(1024),
});

export const CUSTOMER_REGISTER_VALIDATION_MESSAGE =
  'send email, password, display_name and consents with terms set to true';
export const CUSTOMER_LOGIN_VALIDATION_MESSAGE =
  'email must be a valid address and password must not be empty';
