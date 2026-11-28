import { z } from 'zod';

export const switchRequestSchema = z.strictObject({
  staff_id: z.uuid(),
  pin: z.string().regex(/^\d{4,8}$/),
});

export const SWITCH_VALIDATION_MESSAGE = 'staff_id must be a uuid and pin 4 to 8 digits';
