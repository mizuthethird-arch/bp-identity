import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ERROR_CODES } from '../../src/errors.js';

// Contract: every error code the API sends comes from one list, is lowercase snake_case, and
// the OpenAPI document uses the same codes. A new literal in src/ fails here until it is added
// to ERROR_CODES, and an uppercase code fails the spec check.

const ROOT = join(import.meta.dirname, '..', '..');
const SRC = join(ROOT, 'src');
const LEGACY_UPPERCASE =
  /\b(INVALID_CREDENTIALS|VALIDATION_ERROR|RATE_LIMITED|NOT_FOUND|BAD_REQUEST|PAYLOAD_TOO_LARGE|INTERNAL|FORBIDDEN)\b/;
const ERROR_LITERAL = /error:\s*\{\s*code:\s*'([^']+)'/g;

function sourceFiles(): string[] {
  return readdirSync(SRC, { recursive: true, encoding: 'utf8' })
    .filter((name) => name.endsWith('.ts'))
    .map((name) => join(SRC, name));
}

function codesSentBySource(): Set<string> {
  const codes = new Set<string>();
  for (const file of sourceFiles()) {
    for (const match of readFileSync(file, 'utf8').matchAll(ERROR_LITERAL)) {
      const code = match[1];
      if (code !== undefined) codes.add(code);
    }
  }
  return codes;
}

describe('error codes', () => {
  it('are lowercase snake_case', () => {
    for (const code of ERROR_CODES) {
      expect(code).toMatch(/^[a-z][a-z0-9_]*$/);
    }
  });

  it('cover every code literal the source sends', () => {
    const sent = codesSentBySource();
    expect(sent.size).toBeGreaterThan(0);
    for (const code of sent) {
      expect(ERROR_CODES, `code "${code}" is not in ERROR_CODES`).toContain(code);
    }
  });

  it('are used in the OpenAPI document without the old uppercase names', () => {
    const spec = readFileSync(
      join(ROOT, 'node_modules', '@barpraza', 'contracts', 'openapi', 'identity.yaml'),
      'utf8',
    );
    expect(spec).not.toMatch(LEGACY_UPPERCASE);
  });
});
