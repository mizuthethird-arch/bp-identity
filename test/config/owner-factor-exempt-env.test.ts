import { describe, expect, it } from 'vitest';
import { parseEnv } from '../../src/config/env.js';

const exemptOf = (value: string | undefined): readonly string[] =>
  parseEnv({ ...process.env, OWNER_FACTOR_EXEMPT: value }).OWNER_FACTOR_EXEMPT;

describe('OWNER_FACTOR_EXEMPT', () => {
  it.each([undefined, '', ' , '])('exempts nobody when it is %o', (value) => {
    expect(exemptOf(value)).toEqual([]);
  });

  it('reads a comma list of emails and domains', () => {
    expect(exemptOf(' ana@example.com, @security.test ,')).toEqual([
      'ana@example.com',
      '@security.test',
    ]);
  });
});
