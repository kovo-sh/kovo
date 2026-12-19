/**
 * GEN10-W1-BRACKET-FK: HTML form bracket notation for `secondary_fk_write` field paths (pure, zero I/O, fail closed).
 *
 * A url-encoded / multipart form names a nested field `item[org_id]` (the WHATWG form-submission key is that literal
 * string), and both the host binding (`fkLeafPath` keyed verbatim) and the kernel's decoded form args carry it as ONE
 * flat key. The kernel's FK path grammar is dotted (`item.org_id`), so a bracket key maps onto exactly one dotted path:
 *   - grammar: `head ( "[" seg "]" )+` with a non-empty, bracket-free, dot-free head and segments, and nothing after the
 *     last `]`; an unclosed / stray bracket, an empty `[]` (array-append, names no field), or a dot anywhere in a
 *     bracket key (`a[b.c]` / `a.b[c]` would alias a dotted path) is malformed (`null`);
 *   - injection guard: a `__proto__` / `constructor` / `prototype` segment (dotted or bracketed) never names a field;
 *   - plane guard: only the form plane carries bracket keys; a JSON body key spelled with brackets is a literal JSON
 *     member, never a nested path, and two form keys folding onto one dotted path are ambiguous (the caller rejects).
 * No framework vocabulary: bracket nesting is the universal form-field convention, read structurally.
 */

/**
 * True iff a path segment names the object model rather than a data field: any `Object.prototype` member (`__proto__`,
 * `constructor`, ...) or a function's `prototype` slot (case-sensitive: object keys are). `__proto__` is named
 * explicitly: the hardened runtime (`--disable-proto=delete`) removes it from `Object.prototype`, so an `in` probe alone
 * would let it bind depending on process flags.
 */
const isPrototypeSegment = (seg: string): boolean =>
  seg === '__proto__' || seg === 'prototype' || seg in Object.prototype

/**
 * The dotted path of a form key: a bracket-free key verbatim, `a[b][c]` -> `a.b.c`, else `null` (malformed bracket
 * syntax, a dot inside a bracket key, or a prototype-chain segment).
 */
export function canonicalFormKeyPath(key: string): string | null {
  const open = key.indexOf('['),
    close = key.indexOf(']')
  if (open < 0 && close < 0) return key.split('.').some(isPrototypeSegment) ? null : key
  if (open <= 0 || key.includes('.') || !key.endsWith(']')) return null
  const segs = [key.slice(0, open)]
  let i = open
  while (i < key.length) {
    if (key[i] !== '[') return null
    const end = key.indexOf(']', i + 1)
    if (end < 0) return null
    const seg = key.slice(i + 1, end)
    if (seg.length === 0 || seg.includes('[')) return null
    segs.push(seg)
    i = end + 1
  }
  return segs.some(isPrototypeSegment) ? null : segs.join('.')
}

/**
 * The plane a request's decoded args were keyed on: `form` (url-encoded / multipart fields, query args: a bracket key
 * nests) or `literal` (a JSON-family body, or a caller that cannot attest the plane: every key is a literal member).
 */
export type ArgKeyPlane = 'form' | 'literal'

/**
 * The arg plane of a request whose body the EvidenceView seal handed back as `sealed` (`null`: the seal refused it):
 * a JSON-family body keys literally, and an unobservable body never earns the bracket fold (fail closed).
 */
export const argKeyPlaneOf = (sealed: { readonly json: unknown } | null): ArgKeyPlane =>
  sealed === null || (sealed.json !== null && typeof sealed.json === 'object') ? 'literal' : 'form'

/**
 * The top-level form args with every well-formed bracket key re-keyed by its dotted path ({@link canonicalFormKeyPath}),
 * or `null` (fail closed) when one folds onto a path another key already spells (case-insensitive, as the FK walk
 * compares). Bracket-free and malformed bracket keys stay verbatim: a key still spelling `[` / `]` never equals a
 * dotted FK segment, so it never matches. A `literal` plane is returned verbatim (brackets never nest a JSON member).
 */
export function canonicalFormArgs(
  args: Readonly<Record<string, unknown>>,
  plane: ArgKeyPlane,
): Readonly<Record<string, unknown>> | null {
  const entries = Object.entries(args),
    isBracket = (k: string): boolean => k.includes('[') || k.includes(']')
  if (plane === 'literal' || !entries.some(([k]) => isBracket(k))) return args
  const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>,
    seen = new Set(entries.filter(([k]) => !isBracket(k)).map(([k]) => k.toLowerCase()))
  for (const [k, v] of entries) {
    if (!isBracket(k)) {
      out[k] = v
      continue
    }
    const path = canonicalFormKeyPath(k)
    if (path === null) {
      out[k] = v
      continue
    }
    if (seen.has(path.toLowerCase())) return null
    seen.add(path.toLowerCase())
    out[path] = v
  }
  return out
}
