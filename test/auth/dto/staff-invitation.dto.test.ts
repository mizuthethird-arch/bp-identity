import { describe, expect, it } from 'vitest';
import {
  acceptInvitationSchema,
  inviteStaffSchema,
} from '../../../src/auth/dto/staff-invitation.dto.js';

const ROLE_ID = '33333333-3333-4333-8333-333333333333';

describe('inviteStaffSchema', () => {
  it('accepts a name, an email and a role uuid', () => {
    expect(
      inviteStaffSchema.safeParse({ display_name: 'Ana', email: 'ana@bar.es', role_id: ROLE_ID })
        .success,
    ).toBe(true);
  });

  it.each([
    ['an empty name', { display_name: ' ', email: 'ana@bar.es', role_id: ROLE_ID }],
    ['a bad email', { display_name: 'Ana', email: 'ana', role_id: ROLE_ID }],
    ['a role that is not a uuid', { display_name: 'Ana', email: 'ana@bar.es', role_id: 'owner' }],
    ['an unknown field', { display_name: 'Ana', email: 'ana@bar.es', role_id: ROLE_ID, x: 1 }],
  ])('rejects %s', (_label, body) => {
    expect(inviteStaffSchema.safeParse(body).success).toBe(false);
  });
});

describe('acceptInvitationSchema', () => {
  it('accepts a token, a password and a pin as strings', () => {
    expect(
      acceptInvitationSchema.safeParse({ token: 't', password: 'p', pin: '4821' }).success,
    ).toBe(true);
  });

  it.each([
    ['a missing token', { password: 'p', pin: '4821' }],
    ['a numeric pin', { token: 't', password: 'p', pin: 4821 }],
    ['an unknown field', { token: 't', password: 'p', pin: '4821', x: 1 }],
  ])('rejects %s', (_label, body) => {
    expect(acceptInvitationSchema.safeParse(body).success).toBe(false);
  });
});
