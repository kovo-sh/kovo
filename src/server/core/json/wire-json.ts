/**
 * Lossless wire-JSON decoding (council c79 W0-C). `JSON.parse` silently folds two wire conditions that a
 * differential reader must observe: repeated object keys (last-wins, including keys that only collide after escape
 * decoding such as `"name"`) and numerals the IEEE-754 double cannot carry (`9007199254740993` reads as
 * `9007199254740992`). {@link parseWireJsonText} lexes the wire text itself, so both conditions surface as data:
 *
 * - `unique`: no repeated key anywhere; `value` is exactly the `JSON.parse` reading and `exactNumerals` maps the JSON
 *   Pointer (RFC 6901) of every numeral whose double reading loses wire information to its verbatim wire text.
 * - `duplicate_key`: both the first-wins and the last-wins (`JSON.parse`) readings, plus every repeated-key pointer.
 * - `invalid_or_truncated`: no reading at all (malformed text, a broker-cut or EOF-cut prefix, or text past the
 *   registered broker body ceiling).
 *
 * The decoder is an explicit-stack state machine: nesting depth costs heap proportional to the input, never native
 * stack, so it needs no depth ceiling. The only bound is the registered broker body ceiling.
 */
// kovo-cap: physical:BROKER_RESPONSE_BODY_HARD_MAX_BYTES — kernel-pure mirror of the registered broker body ceiling
// (confirmation-kernel files cannot import `run-safety-budgets.ts`); `tests/core-wire-json.test.ts` pins the boundary.
const WIRE_JSON_CEILING_BYTES = 4_194_304

export type WireJsonInvalidReason = 'truncated' | 'malformed' | 'budget_exceeded'

export type WireJson =
  | {
      readonly kind: 'unique'
      readonly value: unknown
      readonly exactNumerals: ReadonlyMap<string, string>
      readonly rawText: string
    }
  | {
      readonly kind: 'duplicate_key'
      readonly duplicatePaths: readonly string[]
      readonly firstWins: unknown
      readonly lastWins: unknown
      readonly rawText: string
    }
  | {
      readonly kind: 'invalid_or_truncated'
      readonly reason: WireJsonInvalidReason
      readonly rawText: string
    }

/** Decode a complete wire text. Unexpected end of input reads as `truncated`; empty/whitespace text as `malformed`. */
export function parseWireJsonText(rawText: string): WireJson {
  if (exceedsCeilingBytes(rawText)) {
    return { kind: 'invalid_or_truncated', reason: 'budget_exceeded', rawText }
  }
  const last = decode(rawText, 'last_wins', 'decoded')
  if (!last.ok) return { kind: 'invalid_or_truncated', reason: last.reason, rawText }
  if (last.duplicatePaths.length === 0) {
    return { kind: 'unique', value: last.value, exactNumerals: last.exactNumerals, rawText }
  }
  const first = decodeOrThrow(rawText, 'first_wins', 'decoded')
  return {
    kind: 'duplicate_key',
    duplicatePaths: last.duplicatePaths,
    firstWins: first.value,
    lastWins: last.value,
    rawText,
  }
}

/**
 * The one value of a canonical JSON text: a `unique` reading with no exact-numeral spelling that re-serializes
 * byte-identically (`JSON.stringify`), so re-serializing any member subset keeps every surviving spelling; else `null`.
 */
export function canonicalJsonValue(rawText: string): { readonly value: unknown } | null {
  const wj = parseWireJsonText(rawText)
  return wj.kind === 'unique' && wj.exactNumerals.size === 0 && JSON.stringify(wj.value) === rawText
    ? { value: wj.value }
    : null
}

/** The reading that may earn credit: only an unambiguous, complete document (fail closed `null` otherwise). */
export function creditReading(wj: WireJson): { readonly value: unknown } | null {
  return wj.kind === 'unique' ? { value: wj.value } : null
}

/** A JSON value whose objects keep EVERY member in wire order, a repeated key included (never first- or last-wins). */
export type WireJsonNode =
  | string
  | number
  | boolean
  | null
  | readonly WireJsonNode[]
  | { readonly members: readonly (readonly [string, WireJsonNode])[] }

/**
 * Every member occurrence of a decoded document. The first-wins and last-wins readings of a `duplicate_key` text both
 * miss a middle copy (`{"k":"a","k":"b","k":"a"}`); this reading keeps all three.
 */
export function orderedJsonReading(
  wj: Exclude<WireJson, { kind: 'invalid_or_truncated' }>,
): WireJsonNode {
  return decodeOrThrow(wj.rawText, 'every_member', 'decoded').value as WireJsonNode
}

/** One string / number leaf of a {@link spelledJsonReading}, spelled as it crossed the wire. */
export type SpelledJsonLeaf = {
  readonly valueType: 'json_string' | 'json_number'
  /** A string's decoded text (never re-escaped, never quoted); a number's verbatim wire numeral (`1.0` stays `1.0`). */
  readonly spelling: string
}

/** One-character wire-type tags {@link spelledJsonReading} prefixes to every string / number leaf. */
const STRING_TAG = 's'
const NUMBER_TAG = 'n'

/**
 * A `unique` reading re-decoded with every string / number leaf replaced by a wire-type-tagged string spelling it as it
 * crossed the wire ({@link readSpelledLeaf} reads one back): `1`, `1.0`, `1e0` and `10E-1` are one double but distinct
 * wire values a strict decoder tells apart. Same shape, keys and container order as `wj.value`; booleans and `null`
 * stay as decoded.
 */
export function spelledJsonReading(wj: Extract<WireJson, { kind: 'unique' }>): unknown {
  return decodeOrThrow(wj.rawText, 'last_wins', 'spelled').value
}

/** One tagged leaf of a {@link spelledJsonReading}; `null` for any other string (fail closed). */
export function readSpelledLeaf(tagged: string): SpelledJsonLeaf | null {
  const spelling = tagged.slice(1)
  if (tagged.startsWith(STRING_TAG)) return { valueType: 'json_string', spelling }
  if (tagged.startsWith(NUMBER_TAG)) return { valueType: 'json_number', spelling }
  return null
}

/** True when the UTF-8 encoding of `s` (a lone surrogate encodes as U+FFFD, 3 bytes) exceeds the ceiling. */
function exceedsCeilingBytes(s: string): boolean {
  if (s.length > WIRE_JSON_CEILING_BYTES) return true
  if (s.length * 3 <= WIRE_JSON_CEILING_BYTES) return false
  let bytes = 0
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    if (c < 0x80) bytes += 1
    else if (c < 0x800) bytes += 2
    else if ((c & 0xfc00) === 0xd800 && (s.charCodeAt(i + 1) & 0xfc00) === 0xdc00) {
      bytes += 4
      i++
    } else bytes += 3
  }
  return bytes > WIRE_JSON_CEILING_BYTES
}

/** `every_member`: an object decodes to its ordered `members` instead of a record ({@link orderedJsonReading}). */
type DuplicateMode = 'first_wins' | 'last_wins' | 'every_member'
/** `spelled`: every string / number leaf becomes its wire-type-tagged wire spelling ({@link spelledJsonReading}). */
type LeafMode = 'decoded' | 'spelled'
type Decoded =
  | {
      readonly ok: true
      readonly value: unknown
      readonly duplicatePaths: readonly string[]
      readonly exactNumerals: ReadonlyMap<string, string>
    }
  | { readonly ok: false; readonly reason: 'truncated' | 'malformed' }
type Frame =
  | {
      readonly kind: 'array'
      readonly segment: string
      readonly target: unknown[]
      path: string | null
    }
  | {
      readonly kind: 'object'
      readonly segment: string
      readonly target: Record<string, unknown>
      /** Every member in wire order (`every_member` only, else `null`). */
      readonly members: (readonly [string, unknown])[] | null
      key: string
      path: string | null
    }
type Lexer = { readonly s: string; i: number; fail: 'truncated' | 'malformed' | null }

const CH_TAB = 0x09
const CH_LF = 0x0a
const CH_CR = 0x0d
const CH_SPACE = 0x20
const CH_QUOTE = 0x22
const CH_PLUS = 0x2b
const CH_COMMA = 0x2c
const CH_MINUS = 0x2d
const CH_DOT = 0x2e
const CH_0 = 0x30
const CH_9 = 0x39
const CH_COLON = 0x3a
const CH_LBRACKET = 0x5b
const CH_BACKSLASH = 0x5c
const CH_RBRACKET = 0x5d
const CH_LBRACE = 0x7b
const CH_RBRACE = 0x7d
const CH_UPPER_E = 0x45
const CH_LOWER_E = 0x65
const CH_LOWER_U = 0x75

const SIMPLE_ESCAPES: ReadonlyMap<number, string> = new Map([
  [0x22, '"'],
  [0x5c, '\\'],
  [0x2f, '/'],
  [0x62, '\b'],
  [0x66, '\f'],
  [0x6e, '\n'],
  [0x72, '\r'],
  [0x74, '\t'],
])
const LITERALS: ReadonlyMap<number, { readonly word: string; readonly value: unknown }> = new Map<
  number,
  { readonly word: string; readonly value: unknown }
>([
  [0x74, { word: 'true', value: true }],
  [0x66, { word: 'false', value: false }],
  [0x6e, { word: 'null', value: null }],
])

function decodeOrThrow(
  s: string,
  dup: DuplicateMode,
  leaves: LeafMode,
): Extract<Decoded, { ok: true }> {
  const d = decode(s, dup, leaves)
  if (!d.ok) throw new Error(`wire-json: re-decode of an already-decoded text failed (${d.reason})`)
  return d
}

function decode(s: string, dup: DuplicateMode, leaves: LeafMode): Decoded {
  const n = s.length
  const lx: Lexer = { s, i: skipWs(s, 0), fail: null }
  if (lx.i >= n) return { ok: false, reason: 'malformed' }
  const stack: Frame[] = []
  const duplicatePaths: string[] = []
  const exactNumerals = new Map<string, string>()
  const failed = (): Decoded => ({ ok: false, reason: lx.fail ?? 'malformed' })
  for (;;) {
    // Value position.
    if (lx.i >= n) return { ok: false, reason: 'truncated' }
    const c = s.charCodeAt(lx.i)
    let value: unknown
    if (c === CH_LBRACE || c === CH_LBRACKET) {
      const close = c === CH_LBRACE ? CH_RBRACE : CH_RBRACKET
      lx.i = skipWs(s, lx.i + 1)
      if (lx.i >= n) return { ok: false, reason: 'truncated' }
      if (s.charCodeAt(lx.i) === close) {
        lx.i++
        value = c === CH_LBRACKET ? [] : dup === 'every_member' ? { members: [] } : {}
      } else {
        const segment = childSegment(stack)
        if (c === CH_LBRACKET) {
          stack.push({ kind: 'array', segment, target: [], path: null })
          continue
        }
        const key = readMemberKey(lx)
        if (key === null) return failed()
        const members = dup === 'every_member' ? [] : null
        stack.push({ kind: 'object', segment, target: {}, members, key, path: null })
        continue
      }
    } else if (c === CH_QUOTE) {
      const text = readString(lx)
      if (text === null) return failed()
      value = leaves === 'spelled' ? `${STRING_TAG}${text}` : text
    } else if (c === CH_MINUS || (c >= CH_0 && c <= CH_9)) {
      const raw = readNumeral(lx)
      if (raw === null) return failed()
      const x = Number(raw)
      if (!numeralIsLossless(raw, x)) exactNumerals.set(stackPath(stack) + childSegment(stack), raw)
      value = leaves === 'spelled' ? `${NUMBER_TAG}${raw}` : x
    } else {
      const literal = LITERALS.get(c)
      if (literal === undefined || !readWord(lx, literal.word)) return failed()
      value = literal.value
    }
    // After-value position: attach to the open container, then close containers or open the next member.
    for (;;) {
      const top = stack.at(-1)
      if (top === undefined) {
        lx.i = skipWs(s, lx.i)
        return lx.i < n
          ? { ok: false, reason: 'malformed' }
          : { ok: true, value, duplicatePaths, exactNumerals }
      }
      if (top.kind === 'array') top.target.push(value)
      else if (top.members !== null) top.members.push([top.key, value])
      else {
        const repeated = Object.hasOwn(top.target, top.key)
        if (repeated) duplicatePaths.push(`${frameP(stack, top)}/${escapePointerToken(top.key)}`)
        // CreateDataProperty semantics (as JSON.parse): `__proto__` is an own data member, never a prototype write.
        const write = { value, writable: true, enumerable: true, configurable: true }
        if (!repeated || dup === 'last_wins') Object.defineProperty(top.target, top.key, write)
      }
      lx.i = skipWs(s, lx.i)
      if (lx.i >= n) return { ok: false, reason: 'truncated' }
      const d = s.charCodeAt(lx.i)
      if (d === CH_COMMA) {
        lx.i = skipWs(s, lx.i + 1)
        if (top.kind === 'object') {
          const key = readMemberKey(lx)
          if (key === null) return failed()
          top.key = key
        }
        break
      }
      if (d !== (top.kind === 'array' ? CH_RBRACKET : CH_RBRACE))
        return { ok: false, reason: 'malformed' }
      lx.i++
      stack.pop()
      value = top.kind === 'object' && top.members !== null ? { members: top.members } : top.target
    }
  }
}

/** Pointer token (with leading `/`) of the next child of the innermost open container; `''` at the document root. */
function childSegment(stack: readonly Frame[]): string {
  const top = stack.at(-1)
  if (top === undefined) return ''
  return top.kind === 'array' ? `/${top.target.length}` : `/${escapePointerToken(top.key)}`
}

/** JSON Pointer of the innermost open container (`''` at the root). */
function stackPath(stack: readonly Frame[]): string {
  const top = stack.at(-1)
  return top === undefined ? '' : frameP(stack, top)
}

/** Lazily joined (and cached) pointer of `frame`, which must be the innermost frame of `stack`. */
function frameP(stack: readonly Frame[], frame: Frame): string {
  if (frame.path === null) frame.path = stack.map(f => f.segment).join('')
  return frame.path
}

function escapePointerToken(token: string): string {
  return token.replaceAll('~', '~0').replaceAll('/', '~1')
}

function skipWs(s: string, from: number): number {
  let i = from
  for (;;) {
    const c = s.charCodeAt(i)
    if (c !== CH_SPACE && c !== CH_TAB && c !== CH_LF && c !== CH_CR) return i
    i++
  }
}

/** At a member-key position: read `"key"` then `:` and whitespace, leaving the lexer at the member value. */
function readMemberKey(lx: Lexer): string | null {
  if (lx.i >= lx.s.length) return failWith(lx, 'truncated')
  if (lx.s.charCodeAt(lx.i) !== CH_QUOTE) return failWith(lx, 'malformed')
  const key = readString(lx)
  if (key === null) return null
  lx.i = skipWs(lx.s, lx.i)
  if (lx.i >= lx.s.length) return failWith(lx, 'truncated')
  if (lx.s.charCodeAt(lx.i) !== CH_COLON) return failWith(lx, 'malformed')
  lx.i = skipWs(lx.s, lx.i + 1)
  return key
}

/** Decode the string token at `lx.i` (an opening quote), escapes resolved exactly as `JSON.parse` resolves them. */
function readString(lx: Lexer): string | null {
  const { s } = lx
  const n = s.length
  let i = lx.i + 1
  let runStart = i
  let out = ''
  for (;;) {
    if (i >= n) return failWith(lx, 'truncated')
    const c = s.charCodeAt(i)
    if (c === CH_QUOTE) {
      lx.i = i + 1
      return out + s.slice(runStart, i)
    }
    if (c < CH_SPACE) return failWith(lx, 'malformed')
    if (c !== CH_BACKSLASH) {
      i++
      continue
    }
    out += s.slice(runStart, i)
    if (i + 1 >= n) return failWith(lx, 'truncated')
    const e = s.charCodeAt(i + 1)
    const simple = SIMPLE_ESCAPES.get(e)
    if (simple !== undefined) {
      out += simple
      i += 2
    } else if (e === CH_LOWER_U) {
      let unit = 0
      for (let k = i + 2; k < i + 6; k++) {
        if (k >= n) return failWith(lx, 'truncated')
        const h = hexValue(s.charCodeAt(k))
        if (h < 0) return failWith(lx, 'malformed')
        unit = unit * 16 + h
      }
      out += String.fromCharCode(unit)
      i += 6
    } else return failWith(lx, 'malformed')
    runStart = i
  }
}

function hexValue(c: number): number {
  if (c >= CH_0 && c <= CH_9) return c - CH_0
  const lower = c | 0x20
  return lower >= 0x61 && lower <= 0x66 ? lower - 0x61 + 10 : -1
}

/** Read the numeral token at `lx.i` per the RFC 8259 number grammar; returns its verbatim wire text. */
function readNumeral(lx: Lexer): string | null {
  const { s } = lx
  const start = lx.i
  let i = start
  if (s.charCodeAt(i) === CH_MINUS) i++
  if (i >= s.length) return failWith(lx, 'truncated')
  if (s.charCodeAt(i) === CH_0) i++
  else {
    const after = skipDigits(s, i)
    if (after === i) return failWith(lx, 'malformed')
    i = after
  }
  if (s.charCodeAt(i) === CH_DOT) {
    const after = skipDigits(s, i + 1)
    if (after === i + 1) return failWith(lx, after >= s.length ? 'truncated' : 'malformed')
    i = after
  }
  const e = s.charCodeAt(i)
  if (e === CH_LOWER_E || e === CH_UPPER_E) {
    i++
    const sign = s.charCodeAt(i)
    if (sign === CH_PLUS || sign === CH_MINUS) i++
    const after = skipDigits(s, i)
    if (after === i) return failWith(lx, after >= s.length ? 'truncated' : 'malformed')
    i = after
  }
  lx.i = i
  return s.slice(start, i)
}

function skipDigits(s: string, from: number): number {
  let i = from
  for (;;) {
    const c = s.charCodeAt(i)
    if (!(c >= CH_0 && c <= CH_9)) return i
    i++
  }
}

/** Match the literal `word` at `lx.i`; a strict prefix of it at end of input reads as truncated. */
function readWord(lx: Lexer, word: string): boolean {
  if (lx.s.startsWith(word, lx.i)) {
    lx.i += word.length
    return true
  }
  const rest = lx.s.slice(lx.i)
  lx.fail = rest.length < word.length && word.startsWith(rest) ? 'truncated' : 'malformed'
  return false
}

function failWith(lx: Lexer, reason: 'truncated' | 'malformed'): null {
  lx.fail = reason
  return null
}

/**
 * True when the double `x = Number(raw)` loses no wire information: its shortest round-trip decimal (`String(x)`)
 * denotes exactly the decimal value of `raw`. Overflow to an infinity, underflow to zero, and any digit the double
 * cannot carry (`9007199254740993`, a 30-digit fraction) are lossy; `1.0`, `1e2`, `0.1`, and `-0` are lossless.
 */
function numeralIsLossless(raw: string, x: number): boolean {
  if (!Number.isFinite(x)) return false
  const wire = normalizeNumeral(raw)
  if (wire.digits === '') return true
  if (x === 0) return false
  if (raw === String(x)) return true
  const read = normalizeNumeral(String(x))
  return (
    wire.negative === read.negative &&
    wire.digits === read.digits &&
    wire.exponent === read.exponent
  )
}

/** Sign, significant digits (no leading/trailing zeros), and the decimal exponent of the first significant digit. */
function normalizeNumeral(numeral: string): {
  negative: boolean
  digits: string
  exponent: number
} {
  const negative = numeral.charCodeAt(0) === CH_MINUS
  const body = negative ? numeral.slice(1) : numeral
  const lowerE = body.indexOf('e')
  const eAt = lowerE < 0 ? body.indexOf('E') : lowerE
  const mantissa = eAt < 0 ? body : body.slice(0, eAt)
  const exponentPart = eAt < 0 ? 0 : Number(body.slice(eAt + 1))
  const dotAt = mantissa.indexOf('.')
  const intPart = dotAt < 0 ? mantissa : mantissa.slice(0, dotAt)
  const all = dotAt < 0 ? mantissa : intPart + mantissa.slice(dotAt + 1)
  let lead = 0
  while (lead < all.length && all.charCodeAt(lead) === CH_0) lead++
  let end = all.length
  while (end > lead && all.charCodeAt(end - 1) === CH_0) end--
  return {
    negative,
    digits: all.slice(lead, end),
    exponent: exponentPart + intPart.length - lead - 1,
  }
}
