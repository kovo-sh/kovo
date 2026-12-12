/**
 * `compute_expr` wire views (decode rounds, request planes) and the one operand-provenance check every `compute_expr`
 * path shares (BH89): a challenge's operands reach the server only inside its evaluated expression.
 */
import type { RecordedRequest } from '../support/evidence-binding.ts'
import { exchangeNamesCreatedLocation, type OutcomeExchange } from '../support/typed-outcome.ts'

const ZERO = 48
const NINE = 57

export const isDigitCode = (c: number): boolean => c >= ZERO && c <= NINE

export function safeJson(v: unknown): string {
  try {
    return JSON.stringify(v) ?? ''
  } catch {
    return ''
  }
}

/** Request plane: target, body, JSON body AND headers (a reflected header answer is not evaluation). */
export function requestText(ex: OutcomeExchange): string {
  return requestPlanes(ex).join('\n')
}

/** Request planes in order: target, body, JSON body, headers. */
export function requestPlanes(ex: OutcomeExchange): string[] {
  const body = typeof ex.requestBody === 'string' ? ex.requestBody : ''
  const json = ex.requestJson !== undefined ? safeJson(ex.requestJson) : ''
  return [ex.pathAndQuery ?? '', body, json, safeJson(ex.requestHeaders ?? '')]
}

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

/** Digit-bounded `needle` inside `hay`. */
export function containsBoundedNumber(hay: string, needle: string): boolean {
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) {
    const before = i > 0 ? hay.charCodeAt(i - 1) : -1
    const after = i + needle.length < hay.length ? hay.charCodeAt(i + needle.length) : -1
    if (!isDigitCode(before) && !isDigitCode(after)) return true
  }
  return false
}

/** Any numeral (decimal, letter-like, fraction / circled): a minted-id token carries none beyond the id. */
const ANY_NUMERAL_RE = /\p{N}/u
/** Splits text into alternating tokens and separators (a server-minted id is one token). */
const TOKEN_SPLIT_RE = /([^\p{L}\p{N}_.~-]+)/u

/** One challenge arm: a cited request, its expression (`null` for a stored eval read) and, for an eval read, the store
 * exchange whose response may mint the ids it addresses. */
export interface OperandCustodyArm<E extends OutcomeExchange> {
  readonly exchange: E
  readonly expr: string | null
  readonly idSource: OutcomeExchange | null
}

/** Verbatim `name:value` header lines in wire order (duplicate names, their case and order can all carry operands). */
const headerLines = (h: RecordedRequest['requestHeaders']): string[] =>
  Object.entries(h ?? {}).map(([k, v]) => `${k}:${v}`)

const blank = (text: string, masks: readonly string[], by = ' '): string =>
  masks.reduce((t, x) => t.split(x).join(by), text)

/** Most-decoded target / body / JSON body / verbatim header lines. */
const decodedPlanes = (ex: OutcomeExchange): string[] =>
  [...requestPlanes(ex).slice(0, 3), ...headerLines(ex.requestHeaders)].map(p =>
    echoViews(p).at(-1)!,
  )

/** {@link decodedPlanes}, each expression view blanked. */
const armPlanes = (arm: OperandCustodyArm<OutcomeExchange>): string[] =>
  decodedPlanes(arm.exchange).map(p =>
    blank(p, arm.expr === null ? [] : echoViews(arm.expr), '\u0000'),
  )

const TOKEN_CHAR_RE = /^[\p{L}\p{N}_.~-]$/u
const isTokenChar = (c: string | undefined): boolean => c !== undefined && TOKEN_CHAR_RE.test(c)
const lastView = (s: string): string => echoViews(s).at(-1)!
const OPENERS = '([{<'
const CLOSERS = ')]}>'

/** Every bracket in `y` closes one it opened, in order: a balanced group never leaves the slot it sits in. */
function balanced(y: string): boolean {
  const open: string[] = []
  for (const ch of y) {
    if (OPENERS.includes(ch)) open.push(CLOSERS[OPENERS.indexOf(ch)]!)
    else if (CLOSERS.includes(ch) && open.pop() !== ch) return false
  }
  return open.length === 0
}

/**
 * `p` is control plane `q` with one token-bounded `lit` occurrence refilled by a carrier holding `x` and none of the
 * separator chars `q` uses outside that occurrence (a literal inside a token or beside an unlisted separator frames
 * nothing); such separator brackets only as one balanced group (template syntax inside the slot). A whole-plane slot
 * (no separators) only counts when `whole` (an untyped / text body is one value).
 */
function refillsSlot(q: string, p: string, lit: string, x: string, whole: boolean): boolean {
  for (let k = q.indexOf(lit); k >= 0; k = q.indexOf(lit, k + 1)) {
    const [head, tail] = [q.slice(0, k), q.slice(k + lit.length)]
    if (isTokenChar(head.at(-1)) || isTokenChar(tail[0])) continue
    if (head.length + tail.length > p.length || !p.startsWith(head) || !p.endsWith(tail)) continue
    const seps = [...head, ...tail].filter(c => !isTokenChar(c))
    const y = p.slice(head.length, p.length - tail.length)
    const crossed = seps.filter(c => y.includes(c))
    const nested = crossed.every(c => OPENERS.includes(c) || CLOSERS.includes(c))
    if (y.includes(x) && (seps.length > 0 || whole) && nested && (!crossed.length || balanced(y)))
      return true
  }
  return false
}

type JsonSlot = 'same' | 'slot' | 'none'

/** JSON control `c` vs challenge `a`: identical shape and leaves except one string leaf refilling the literal slot. */
function jsonSlot(c: unknown, a: unknown, lit: string, x: string): JsonSlot {
  if (typeof c === 'string' && typeof a === 'string')
    return c === a ? 'same' : refillsSlot(lastView(c), lastView(a), lit, x, true) ? 'slot' : 'none'
  if (c === null || a === null || typeof c !== 'object' || typeof a !== 'object')
    return Object.is(c, a) ? 'same' : 'none'
  const keys = Object.keys(c)
  if (Array.isArray(c) !== Array.isArray(a) || safeJson(keys) !== safeJson(Object.keys(a)))
    return 'none'
  const kids = keys.map(k => jsonSlot(Reflect.get(c, k), Reflect.get(a, k), lit, x))
  const slots = kids.filter(k => k === 'slot').length
  return kids.includes('none') || slots > 1 ? 'none' : slots === 1 ? 'slot' : 'same'
}

/** A JSON object / array body, or `undefined` for any other body (decoded as text instead). */
function jsonBody(body: string): unknown {
  try {
    const v: unknown = JSON.parse(body)
    return typeof v === 'object' && v !== null ? v : undefined
  } catch {
    return undefined // not JSON: the body is compared as a text plane
  }
}

/** Untyped or `text/*` request body: the app takes a whole-body slot as one value (no form / JSON field split). */
const textBody = (ex: OutcomeExchange): boolean =>
  Object.entries(ex.requestHeaders ?? {}).every(
    ([k, v]) =>
      k.toLowerCase() !== 'content-type' || String(v).trim().toLowerCase().startsWith('text/'),
  )

/**
 * Every plane carrying the expression refills the control literal's slot in the same plane (target, body, JSON body,
 * a header line): the expression spans no sibling field and sits in no other field. Fails closed on a deep JSON walk.
 */
function fillsControlSlot(ex: OutcomeExchange, expr: string, slot: ControlSlot): boolean {
  const [x, lit, ctl] = [lastView(expr), lastView(slot.literal), slot.exchange]
  // Any decode depth of the plane holding any expression view: exactly what the A/B and factor scans blank.
  const views = echoViews(expr)
  const carries = (plane: string): boolean =>
    echoViews(plane).some(v => views.some(e => v.includes(e)))
  const [pa, pc] = [requestPlanes(ex), requestPlanes(ctl)]
  const json = (c: unknown, a: unknown): boolean => {
    try {
      return c !== undefined && jsonSlot(c, a, lit, x) === 'slot'
    } catch {
      return false // stack-deep JSON: fail closed
    }
  }
  const bodyA = jsonBody(pa[1]!)
  const ctlLines = headerLines(ctl.requestHeaders).map(lastView)
  return (
    (!carries(pa[0]!) || refillsSlot(lastView(pc[0]!), lastView(pa[0]!), lit, x, false)) &&
    (!carries(pa[1]!) ||
      (bodyA === undefined
        ? refillsSlot(lastView(pc[1]!), lastView(pa[1]!), lit, x, textBody(ex))
        : json(jsonBody(pc[1]!), bodyA))) &&
    (!carries(pa[2]!) || json(ctl.requestJson, ex.requestJson)) &&
    headerLines(ex.requestHeaders).every(
      p => !carries(p) || ctlLines.some(q => refillsSlot(q, lastView(p), lit, x, false)),
    )
  )
}

/** The benign/inert control request and the literal it carried in the challenge slot. */
export interface ControlSlot {
  readonly literal: string
  readonly exchange: OutcomeExchange
}

/** Path and query of the store's created-object `Location` (the shared kernel anchor), or `''`. */
const createdTarget = (ex: OutcomeExchange): string => {
  const loc = exchangeNamesCreatedLocation(ex)
  return loc ? loc.target.pathname + loc.target.search : ''
}

/**
 * Tokens of a store response record (body, JSON view and its created-object `Location`; expressions masked): the ids
 * its eval read may address. Transport headers (`Date`, caches, tracing) are never minted ids: a twin's clock seconds
 * colliding with A's id would strip it. A token holding a challenge factor is an expression echo, never a minted id.
 */
function mintedTokens(
  ex: OutcomeExchange | null,
  masks: readonly string[],
  factors: readonly string[],
): ReadonlySet<string> {
  if (!ex) return new Set()
  const text = [ex.responseBody ?? '', safeJson(ex.responseJson), createdTarget(ex)].join('\n')
  const tokens = blank(echoViews(text).at(-1)!, masks).split(TOKEN_SPLIT_RE)
  return new Set(tokens.filter(t => !factors.some(f => t.includes(f))))
}

/** Read token `t` with one id cut out, per id it holds that only its own store response minted (`twin` lacks it); no
 * numeral may sit outside it (`n102`). */
const mintedResidues = (
  t: string,
  ids: ReadonlySet<string>,
  twin: ReadonlySet<string>,
): Set<string> =>
  new Set(
    [...ids]
      .filter(id => id.length > 0 && !twin.has(id) && t.includes(id))
      .map(id => t.split(id).join('\u0000'))
      .filter(r => !ANY_NUMERAL_RE.test(r)),
  )

/** Twin read tokens address their own minted ids in the same frame: they differ only in ids each store alone returned,
 * so no per-challenge text (operands spelled without numerals beside an id, or a choice among tokens both stores
 * returned such as `ok` / `true`) reaches the app. */
const sameMintedSlot = (
  ta: string,
  tb: string,
  ma: ReadonlySet<string>,
  mb: ReadonlySet<string>,
): boolean => {
  const ra = mintedResidues(ta, ma, mb)
  return ra.size > 0 && [...mintedResidues(tb, mb, ma)].some(r => ra.has(r))
}

/** Both arms agree token-wise, except ids each eval read took from its own store response (same frame). */
function armsAgree(
  a: OperandCustodyArm<OutcomeExchange>,
  b: OperandCustodyArm<OutcomeExchange>,
  masks: readonly string[],
  factors: readonly string[],
): boolean {
  const [pa, pb] = [armPlanes(a), armPlanes(b)]
  if (pa.length !== pb.length) return false
  if (!a.idSource || !b.idSource) return pa.every((p, i) => p === pb[i])
  const [ma, mb] = [a.idSource, b.idSource].map(e => mintedTokens(e, masks, factors))
  if (!ma || !mb) return false
  return pa.every((p, i) => {
    const [ta, tb] = [p.split(TOKEN_SPLIT_RE), pb[i]!.split(TOKEN_SPLIT_RE)]
    return (
      ta.length === tb.length &&
      ta.every((t, j) => t === tb[j] || (j % 2 === 0 && sameMintedSlot(t, tb[j]!, ma, mb)))
    )
  })
}

/** Factor digits anywhere outside an expression (any cited request, uncontrolled reads included) are app operands. */
export function bareOperandRequest<E extends OutcomeExchange>(
  exs: readonly E[],
  cs: readonly { readonly expr: string; readonly factors: readonly string[] }[],
): E | undefined {
  const exprViews = cs.flatMap(c => echoViews(c.expr))
  return exs.find(e => {
    const v = blank(echoViews(requestText(e)).at(-1)!, exprViews)
    return cs.some(c => c.factors.some(f => containsBoundedNumber(v, f)))
  })
}

/**
 * R3-05 C27-W1-K1 / BH89, shared by every path: challenges A and B (store and eval reads alike) must be the same request
 * outside their expressions, and both expressions share one skeleton outside their factors. A stateless clean app then
 * receives identical operands for both and cannot answer two distinct products, whatever the operand spelling,
 * factorisation or plane. Each expression also sits in the control literal's slot, so a declared expression cannot
 * span (and blank) the sibling fields that carry the operands.
 * Returns the offending request (B side for a disagreeing twin).
 */
export function operandOutsideExpr<E extends OutcomeExchange>(
  cs: readonly { readonly expr: string; readonly factors: readonly string[] }[],
  twins: readonly (readonly [OperandCustodyArm<E>, OperandCustodyArm<E>])[],
  slot: ControlSlot,
): E | undefined {
  const unslotted = twins
    .flat()
    .find(a => a.expr !== null && !fillsControlSlot(a.exchange, a.expr, slot))
  if (unslotted) return unslotted.exchange
  const exprs = twins.flatMap(t => t.flatMap(a => (a.expr === null ? [] : [a.expr])))
  const masks = exprs.flatMap(x => echoViews(x))
  // Both expressions share one skeleton (each with its own factors cut once): one swallowing sibling data would carry
  // the operands as residue that differs between A and B, whatever the separator or spelling.
  const skeleton = ({ expr, factors }: (typeof cs)[number]): string =>
    factors.reduce((t, f) => t.replace(f, '\u0000'), echoViews(expr).at(-1)!)
  const spans = new Set(cs.map(skeleton)).size > 1
  const factors = cs.flatMap(c => c.factors)
  return twins.find(([a, b]) => spans || !armsAgree(a, b, masks, factors))?.[1].exchange
}
