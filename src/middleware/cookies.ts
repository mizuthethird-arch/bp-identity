/**
 * Parses a raw `Cookie` request header into a name → value map.
 *
 * - Splits on `;`, trims whitespace, and splits each pair on its FIRST `=`
 *   so values may themselves contain `=` (e.g. base64 padding).
 * - Pairs without `=` or with an empty name are ignored.
 * - Duplicate names keep the first occurrence.
 * - One pair of surrounding double quotes is stripped (RFC 6265 quoted value).
 * - Never throws; values are NOT percent-decoded (tokens are opaque strings).
 *
 * Returns a Map so attacker-controlled names such as `__proto__` are harmless.
 */
export function parseCookies(header: string | undefined): ReadonlyMap<string, string> {
  const cookies = new Map<string, string>();
  if (header === undefined) {
    return cookies;
  }

  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator === -1) {
      continue;
    }

    const name = part.slice(0, separator).trim();
    if (name === '' || cookies.has(name)) {
      continue;
    }

    let value = part.slice(separator + 1).trim();
    if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
      value = value.slice(1, -1);
    }
    cookies.set(name, value);
  }

  return cookies;
}
