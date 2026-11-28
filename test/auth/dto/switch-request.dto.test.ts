import { describe, expect, it } from 'vitest';
import { switchRequestSchema } from '../../../src/auth/dto/switch-request.dto.js';

const STAFF_ID = '33333333-3333-4333-8333-333333333333';

describe('switchRequestSchema', () => {
  it('accepts a staff uuid with a 4 to 8 digit pin', () => {
    expect(switchRequestSchema.safeParse({ staff_id: STAFF_ID, pin: '1234' }).success).toBe(true);
    expect(switchRequestSchema.safeParse({ staff_id: STAFF_ID, pin: '12345678' }).success).toBe(
      true,
    );
  });

  it.each([
    ['a missing staff_id', { pin: '1234' }],
    ['a staff_id that is not a uuid', { staff_id: 'abc', pin: '1234' }],
    ['a pin that is too short', { staff_id: STAFF_ID, pin: '123' }],
    ['a pin that is too long', { staff_id: STAFF_ID, pin: '123456789' }],
    ['a pin with letters', { staff_id: STAFF_ID, pin: '12a4' }],
    ['a numeric pin', { staff_id: STAFF_ID, pin: 1234 }],
    ['an unknown field', { staff_id: STAFF_ID, pin: '1234', extra: true }],
  ])('rejects %s', (_label, body) => {
    expect(switchRequestSchema.safeParse(body).success).toBe(false);
  });
});
