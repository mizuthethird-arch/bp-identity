import { describe, expect, it } from 'vitest';
import {
  LOGIN_VALIDATION_MESSAGE,
  loginRequestSchema,
  type LoginRequestDto,
} from '../../../src/auth/dto/login-request.dto.js';
import {
  toLoginResponseDto,
  type LoginResponseDto,
} from '../../../src/auth/dto/login-response.dto.js';

describe('loginRequestSchema', () => {
  it('accepts a valid body and normalises the email (trim + lowercase)', () => {
    const parsed = loginRequestSchema.parse({
      email: 'Staff.User@Example.COM',
      password: 'secret',
    });
    const dto: LoginRequestDto = parsed;
    expect(dto).toEqual({ email: 'staff.user@example.com', password: 'secret' });
  });

  it('trims surrounding whitespace before validating the email format', () => {
    const parsed = loginRequestSchema.safeParse({
      email: '  A@Example.com  ',
      password: 'secret',
    });
    expect(parsed.success).toBe(true);
    expect(parsed.success && parsed.data.email).toBe('a@example.com');
  });

  it('rejects a missing email', () => {
    expect(loginRequestSchema.safeParse({ password: 'secret' }).success).toBe(false);
  });

  it('rejects an invalid email', () => {
    expect(
      loginRequestSchema.safeParse({ email: 'not-an-email', password: 'secret' }).success,
    ).toBe(false);
  });

  it('rejects an email longer than 254 characters', () => {
    const email = `${'a'.repeat(250)}@x.com`;
    expect(email.length).toBeGreaterThan(254);
    expect(loginRequestSchema.safeParse({ email, password: 'secret' }).success).toBe(false);
  });

  it('rejects an empty password', () => {
    expect(loginRequestSchema.safeParse({ email: 'a@example.com', password: '' }).success).toBe(
      false,
    );
  });

  it('rejects a password longer than 1024 characters', () => {
    const password = 'p'.repeat(1025);
    expect(loginRequestSchema.safeParse({ email: 'a@example.com', password }).success).toBe(false);
  });

  it('accepts a password of exactly 1024 characters', () => {
    const password = 'p'.repeat(1024);
    expect(loginRequestSchema.safeParse({ email: 'a@example.com', password }).success).toBe(true);
  });

  it('strips extra keys so the output only contains email and password', () => {
    const parsed = loginRequestSchema.parse({
      email: 'a@example.com',
      password: 'secret',
      role: 'admin',
      venueId: 'v1',
    });
    expect(Object.keys(parsed).sort()).toEqual(['email', 'password']);
  });

  it('exposes the validation message constant', () => {
    expect(LOGIN_VALIDATION_MESSAGE).toBe(
      'email must be a valid address and password must not be empty',
    );
  });
});

const SESSION = { permissions: ['orders.view'], expiresAt: new Date('2026-11-23T09:00:00.000Z') };

describe('toLoginResponseDto', () => {
  it('returns exactly the whitelisted nested fields', () => {
    const dto: LoginResponseDto = toLoginResponseDto(
      { id: 'u1', email: 'a@example.com', displayName: 'Ana' },
      { id: 's1', venueId: 'v1', role: 'manager' },
      SESSION,
    );
    expect(dto).toEqual({
      user: { id: 'u1', email: 'a@example.com', displayName: 'Ana' },
      staff: { id: 's1', venueId: 'v1', role: 'manager' },
      staff_id: 's1',
      display_name: 'Ana',
      role: 'manager',
      permissions: ['orders.view'],
      expires_at: '2026-11-23T09:00:00.000Z',
    });
  });

  it('drops sensitive extra properties from the input objects', () => {
    const user = {
      id: 'u1',
      email: 'a@example.com',
      displayName: 'Ana',
      passwordHash: '$argon2id$secret',
      sessionToken: 'jwt-token',
    } as unknown as { id: string; email: string; displayName: string };
    const staff = {
      id: 's1',
      venueId: 'v1',
      role: 'manager',
      passwordHash: '$argon2id$secret',
      sessionToken: 'jwt-token',
    } as unknown as { id: string; venueId: string; role: string };

    const dto = toLoginResponseDto(user, staff, SESSION);

    expect(Object.keys(dto).sort()).toEqual([
      'display_name',
      'expires_at',
      'permissions',
      'role',
      'staff',
      'staff_id',
      'user',
    ]);
    expect(Object.keys(dto.user).sort()).toEqual(['displayName', 'email', 'id']);
    expect(Object.keys(dto.staff).sort()).toEqual(['id', 'role', 'venueId']);
    expect(JSON.stringify(dto)).not.toContain('passwordHash');
    expect(JSON.stringify(dto)).not.toContain('sessionToken');
  });
});
