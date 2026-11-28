import { z } from 'zod';

export const inviteStaffSchema = z.strictObject({
  display_name: z.string().trim().min(1).max(80),
  email: z.email().max(190),
  role_id: z.guid(),
});

export const acceptInvitationSchema = z.strictObject({
  token: z.string().min(1).max(200),
  password: z.string().min(1).max(1024),
  pin: z.string().max(64),
  display_name: z.string().trim().min(1).max(80).optional(),
});

export const invitationDetailsSchema = z.strictObject({
  token: z.string().max(200),
});

export const INVITE_VALIDATION_MESSAGE = 'send display_name, a valid email and a role_id';
export const ACCEPT_VALIDATION_MESSAGE = 'send token, password and pin as strings';
export const DETAILS_VALIDATION_MESSAGE = 'send the invitation token as a string';
