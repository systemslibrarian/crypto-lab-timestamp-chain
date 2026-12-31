/**
 * Canonical JSON for signing and hashing: object keys sorted by code unit, no
 * insignificant whitespace, integers only. Tokens and log entries here use only
 * objects, arrays, strings, safe integers and booleans. (Real RFC 3161 tokens
 * sign DER; canonical JSON keeps every signed byte readable.)
 */
export type Json = string | number | boolean | null | readonly Json[] | { readonly [k: string]: Json };

export function canonical(value: Json): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new TypeError('Canonical JSON here allows only safe integers.');
    return String(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  const obj = value as { readonly [k: string]: Json };
  return `{${Object.keys(obj).sort().map((k) => `${JSON.stringify(k)}:${canonical(obj[k])}`).join(',')}}`;
}
