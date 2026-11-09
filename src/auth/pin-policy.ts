export type PinProblem =
  'not_four_digits' | 'repeated' | 'sequential' | 'common' | 'same_as_current';

/** Patterns that are easy to guess and not caught by the repeat or run rules. */
const COMMON_PINS: ReadonlySet<string> = new Set(['1212', '2580', '1122', '1004', '0852']);

/** Every ascending or descending run of four digits is a substring of one of these. */
const ASCENDING = '0123456789';
const DESCENDING = '9876543210';

/**
 * Lists every rule a new four-digit PIN breaks. `isCurrent` says the PIN matches the one
 * the person has now. An empty list means the PIN is acceptable.
 */
export function checkNewPin(pin: string, isCurrent: boolean): PinProblem[] {
  if (!/^\d{4}$/.test(pin)) return ['not_four_digits'];

  const problems: PinProblem[] = [];
  if (/^(\d)\1{3}$/.test(pin)) problems.push('repeated');
  if (ASCENDING.includes(pin) || DESCENDING.includes(pin)) problems.push('sequential');
  if (COMMON_PINS.has(pin)) problems.push('common');
  if (isCurrent) problems.push('same_as_current');
  return problems;
}
