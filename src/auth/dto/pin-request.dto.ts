import { z } from 'zod';

export const pinRequestSchema = z.object({
  pin: z.string().regex(/^\d{4,8}$/),
});

export const PIN_VALIDATION_MESSAGE = 'pin must be 4 to 8 digits';
