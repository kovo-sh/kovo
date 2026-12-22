/**
 * Shared wire decode views (`decodeOnce` / `echoViews` rounds) and the raw-expression echo veto the `algebraic_eval`
 * adapter applies. 2D-4a1: the request planes and operand-provenance check went with the legacy `compute_expr` oracle;
 * the round's same-slot invariance and `operand_not_interior` judge operand custody.
 */
const ZERO = 48
const NINE = 57

export const isDigitCode = (c: number): boolean => c >= ZERO && c <= NINE

const HEX_DIGITS = '0123456789abcdefABCDEF'
const NAMED_ENTITIES: Readonly<Record<string, string>> = Object.freeze({
  lt: '<',
  gt: '>',
  amp: '&',
  quot: '"',
  apos: "'",
  lcub: '{',
  rcub: '}',
  dollar: '$',
  ast: '*',
})

/** Single-pass form `+` / percent / HTML-entity / `\\` / `\uXXXX` decode (char scanner, no regex). */
export function decodeOnce(s: string): string {
  let out = ''
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]!
    if (ch === '+') out += ' '
    else if (ch === '\\' && s[i + 1] === '\\') out += s[i++] // JSON-escaped `\\uXXXX` (serialized planes)
    else if (
      ch === '%' &&
      i + 2 < s.length &&
      HEX_DIGITS.includes(s[i + 1] ?? 'x') &&
      HEX_DIGITS.includes(s[i + 2] ?? 'x')
    ) {
      out += String.fromCharCode(parseInt(s.slice(i + 1, i + 3), 16))
      i += 2
    } else if (
      ch === '\\' &&
      s[i + 1] === 'u' &&
      [...s.slice(i + 2, i + 6)].filter(c => HEX_DIGITS.includes(c)).length === 4
    ) {
      out += String.fromCharCode(parseInt(s.slice(i + 2, i + 6), 16))
      i += 5
    } else if (ch === '&') {
      const end = s.indexOf(';', i + 1)
      const name = end > i && end - i <= 10 ? s.slice(i + 1, end) : ''
      const hex = name.startsWith('#x') || name.startsWith('#X')
      const ref = name.slice(hex ? 2 : 1)
      const radix = hex ? HEX_DIGITS : HEX_DIGITS.slice(0, 10)
      // Strict: a lenient parseInt would swallow trailing request text (`&#1&a=4817;` is not one char).
      const code =
        name.startsWith('#') && ref.length > 0 && [...ref].every(d => radix.includes(d))
          ? parseInt(ref, hex ? 16 : 10)
          : NaN
      const named = Object.hasOwn(NAMED_ENTITIES, name.toLowerCase())
        ? NAMED_ENTITIES[name.toLowerCase()]
        : undefined
      if (Number.isInteger(code) && code >= 0 && code <= 0x10ffff) out += String.fromCodePoint(code)
      else if (named !== undefined) out += named
      else out += ch
      if (Number.isInteger(code) || named !== undefined) i = end
    } else out += ch
  }
  return out
}

/** Raw plus up to 3 decode rounds (encoded echo). */
export function echoViews(s: string): string[] {
  const views = [s]
  for (let i = 0; i < 3; i++) {
    const next = decodeOnce(views[views.length - 1]!)
    if (next === views[views.length - 1]) break
    views.push(next)
  }
  return views
}

const ECHO_GAP_RE = /[<>\n\r"{}[\]]/
function echoExplainsOutputIn(v: string, expr: string, out: string): boolean {
  const ech: number[] = []
  for (let i = v.indexOf(expr); i >= 0; i = v.indexOf(expr, i + 1))
    if (ech.push(i) > 4096) return true
  const far = (lo: number, hi: number): boolean => hi - lo > 64 && ECHO_GAP_RE.test(v.slice(lo, hi))
  for (
    let o = v.indexOf(out), k = 0, n = 0;
    ech.length && o >= 0 && n < 32;
    o = v.indexOf(out, o + 1)
  ) {
    const end = o + out.length
    if (isDigitCode(v.charCodeAt(o - 1)) || isDigitCode(v.charCodeAt(end))) continue
    n += 1
    while (k < ech.length && ech[k]! < end) k += 1
    if ((!k || far(ech[k - 1]! + expr.length, o)) && (k === ech.length || far(end, ech[k]!)))
      return false
  }
  return ech.length > 0
}

/** Shared echo veto (compute_expr, R4-C-2): true if a raw/decoded `body` view echoes `expr` and no digit-bounded
 * `out` is > 64 chars and a markup/JSON boundary away from every echo. Echo-free => false. */
export function rawExpressionEchoExplainsOutput(body: string, expr: string, out: string): boolean {
  return !expr || !out || echoViews(body).some(v => echoExplainsOutputIn(v, expr, out))
}
