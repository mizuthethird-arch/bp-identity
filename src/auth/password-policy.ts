export const MIN_PASSWORD_LENGTH = 10;
export const MAX_PASSWORD_LENGTH = 128;

/**
 * The most common passwords, in lower case. A short list on purpose: it catches the
 * obvious choices. Replace it with a full published list when one is approved.
 */
const COMMON_PASSWORDS: ReadonlySet<string> = new Set([
  'password',
  'password1',
  'password12',
  'password123',
  'password1234',
  '1234567890',
  '12345678910',
  'qwertyuiop',
  'qwerty12345',
  'letmein123',
  'welcome123',
  'iloveyou12',
  'admin12345',
  'bienvenido',
  'contraseña',
  'contrasena',
  'bar praza',
  'barpraza123',
]);

export type PasswordProblem = 'too_short' | 'too_long' | 'same_as_email' | 'too_common';

/** Lists every rule the password breaks. An empty list means it is acceptable. */
export function checkPasswordPolicy(password: string, email: string): PasswordProblem[] {
  const problems: PasswordProblem[] = [];
  if (password.length < MIN_PASSWORD_LENGTH) problems.push('too_short');
  if (password.length > MAX_PASSWORD_LENGTH) problems.push('too_long');
  const normalised = password.trim().toLowerCase();
  if (normalised === email.trim().toLowerCase()) problems.push('same_as_email');
  if (COMMON_PASSWORDS.has(normalised)) problems.push('too_common');
  return problems;
}
