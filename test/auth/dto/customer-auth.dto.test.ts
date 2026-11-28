import { describe, expect, it } from 'vitest';
import {
  customerLoginSchema,
  customerRegisterSchema,
} from '../../../src/auth/dto/customer-auth.dto.js';

describe('customer auth request schemas', () => {
  it('rejects an email that is not a string before any address check', () => {
    expect(customerLoginSchema.safeParse({ email: 42, password: 'x' }).success).toBe(false);
    expect(
      customerRegisterSchema.safeParse({
        email: ['ana@example.com'],
        password: 'x',
        display_name: 'Ana',
        consents: { terms: true },
      }).success,
    ).toBe(false);
  });

  it('trims and lower-cases the email of a valid login', () => {
    const parsed = customerLoginSchema.safeParse({ email: '  Ana@Example.COM ', password: 'x' });

    expect(parsed.success).toBe(true);
    expect(parsed.data?.email).toBe('ana@example.com');
  });
});
