import { z } from 'zod';

export const selfPinSchema = z.object({
  new_pin: z.string().max(64),
});

export const SELF_PIN_VALIDATION_MESSAGE = 'send new_pin as a string';
