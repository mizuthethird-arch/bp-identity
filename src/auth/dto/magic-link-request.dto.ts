import { z } from 'zod';

export const magicLinkRequestSchema = z.object({
  email: z.email().max(190),
  remember_device: z.boolean().optional(),
});

export const magicLinkVerifySchema = z.object({
  token: z.string().min(1).max(200),
});

export const MAGIC_LINK_VALIDATION_MESSAGE = 'email must be a valid address';
