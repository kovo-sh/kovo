/**
 * Proof Kernel — owner binding of a cross-tenant read on an object-ID-free (self-scoped) request (R3-05).
 *
 * A request that addresses no object (no identifier in path, query or body, and no victim-only value named) is scoped
 * by the caller's own session: two principals in different tenants each read THEIR OWN view of the route. A value both
 * views carry (a member of both organizations, a seeded default row, a shared identity) is therefore never evidence that
 * the probe read the victim's record. On such a read the victim binds ONLY through:
 *   - a host-minted canary registered to the victim tenant (`isVictimCanary`, supplied by the caller), or
 *   - victim write provenance: values the victim principal itself wrote through a successful mutating exchange recorded
 *     before the probe, fresh at write time (absent from every earlier exchange), never carried by a non-victim exchange
 *     other than the probe, and co-located in ONE probe record (at least two distinct values), so a single coincident
 *     label/enum the probe's own rows also hold can never bind.
 */

import { decodeRecordedBody } from '../core/http/body-observation.ts'
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
} from '../core/http/decoded-param-plane.ts'
import { headerCI, type HeaderBag } from '../core/http/header-read.ts'
import { decodeHtmlCharRefs } from '../core/http/html-char-refs.ts'
import { htmlWireValues } from '../core/http/html-wire-codec.ts'
import { carriesBrokerCutMark, isNdjsonMediaType } from '../core/http/stream-horizon.ts'
import { parseWireJsonText, type WireJson } from '../core/json/wire-json.ts'
import { stepRequestBody } from '../core/receipts/recorded-request-body.ts'
import {
  assessEnvelopeCompleteness,
  declaredBodyBytes,
  decodeRawWireJson,
  frameResponseWireBody,
} from '../kernel/evidence-view/wire-completeness.ts'
import { hasSubstantiveJson } from '../kernel/fact-graph/predicates.ts'
import { namesToken } from '../kernel/support/response-leaves.ts'
import { assertNever } from '../kernel/wire-body-dispatch.ts'
import { htmlVetoText } from '../kernel/wire-html-leaves.ts'
import {
  decodeComponentOrNull,
  extractWireLeafSet,
  MAX_WIRE_BODY_CHARS,
} from '../kernel/wire-leaves.ts'
import { decodeMultipartEnvelope } from '../protocol/multipart-envelope.ts'
import type { ActorIdentity, ImpactStep } from '../kernel/ir/oracle-invariants-types.ts'
import { walkJsonLeavesBounded } from '../kernel/support/bounded-json-walk.ts'
import {
  isStepReadOp,
  isSuccessStatus,
  sameOperationSteps,
} from '../kernel/support/non-public-wire-stage.ts'
import { flattenJson } from '../kernel/support/origin-and-body-primitives.ts'

/** Scalar wire leaves that never bind an owner: the empty string, `0`, and the JSON / JS literal names. */
// @syntactic-regex: wire-grammar RFC 8259 §3 literal names (`null` / `true` / `false`) plus `''`, `0`, `undefined`
export const TRIVIAL_VALUES: ReadonlySet<string> = new Set([
  '',
  '0',
  'null',
  'true',
  'false',
  'undefined',
])

export function deRedactIdentityValue(value: string): string {
  return value.replace(/\[persona:([a-z0-9_.-]+):secret\]/gi, '$1').toLowerCase()
}

/** Not trivial and not a bare denial token (whitespace-insensitive). */
export const isContentValue = (v: string): boolean =>
  !TRIVIAL_VALUES.has(v) && hasSubstantiveJson(v.replace(/\s+/g, ''))
export const normVal = (v: string | null | undefined): string =>
  deRedactIdentityValue((v ?? '').trim())

/**
 * De-redacted scalar leaves of a JSON payload (`[[indexFreePath, value]]`), every copy of a repeated path kept. A leaf in
 * `seen` is on the wire whatever the `kind`; only a `complete` reading proves a value absent. A veto therefore reads
 * `exhausted` (a walk past the registered budget) as "the unseen remainder may carry the counter-evidence".
 */
export interface LeafReading {
  readonly kind: 'complete' | 'exhausted'
  readonly seen: readonly (readonly [path: string, value: string])[]
}
export const NO_LEAVES: LeafReading = { kind: 'complete', seen: [] }
export function leaves(json: unknown): LeafReading {
  if (!json || typeof json !== 'object') return NO_LEAVES
  const seen: [string, string][] = []
  const walk = walkJsonLeavesBounded(json, leaf => {
    seen.push([leaf.path.replace(/\[\d+\]/g, '[]'), normVal(String(leaf.value))])
    return false
  })
  return { kind: walk.kind === 'exhausted' ? 'exhausted' : 'complete', seen }
}

/** Raw target / form text at every delimiter: the undecoded spellings, always beside a decoded reading. */
const rawTokens = (text: string): string[] => text.split(/[/?&=#;]/)

/**
 * What an exchange carried on the wire, normalized: `exact` holds whole decoded values, `texts` the texts with no value
 * boundaries (plain text, rendered markup), where a value counts when it stands as a delimited token. Each text maps to
 * the numbers it spells ({@link numbersIn}), so none is ever held in its sent spelling alone.
 */
interface CarriedValues {
  readonly exact: Set<string>
  readonly texts: Map<string, ReadonlySet<string>>
}
const noValues = (): CarriedValues => ({ exact: new Set(), texts: new Map() })

// @syntactic-regex: wire-grammar Unicode letter / digit, the word boundary of `namesToken`
const wordAt = (text: string, at: number): boolean => /^[\p{L}\p{N}]/u.test(text.slice(at, at + 2))

/** Whether `text` holds `token` ending where a word ends. Its left edge is free: `token` opens with an escape. */
function endsAsToken(text: string, token: string): boolean {
  for (let at = text.indexOf(token); at >= 0; at = text.indexOf(token, at + 1))
    if (!wordAt(text, at + token.length)) return true
  return false
}

/**
 * The numerals of JSON and ECMA-262 source standing as tokens. Zero padding counts only before a fraction (`0012.50`):
 * the `07` of a date is no number. A minifier writes `return.5`, so a leading point may follow a letter.
 */
const NUMERALS =
  // @syntactic-regex: wire-grammar RFC 8259 §6 number and ECMA-262 NumericLiteral
  /(?<![\p{L}\p{N}])(?:(?<bigint>0x[\da-f]+|0o[0-7]+|0b[01]+|0|[1-9]\d*)n|0x[\da-f]+|0o[0-7]+|0b[01]+|(?:0|[1-9]\d*|\d+(?=\.\d))(?:\.\d*)?(?:e[+-]?\d+)?)(?![\p{L}\p{N}])|(?<![\p{N}.])\.\d+(?:e[+-]?\d+)?(?![\p{L}\p{N}])/giu

/**
 * Every number a text spells, as the double a JSON leaf reads (`1240.50` and `1.2405e3` are `1240.5`). An ECMA-262 BigInt
 * literal also counts in full: `9007199254740993n` is the ID a JSON writer sends as a string, not the double beside it.
 * A `-` before a number may be a sign or a dash, so both readings count.
 */
function numbersIn(text: string): ReadonlySet<string> {
  const out = new Set<string>()
  for (const m of text.matchAll(NUMERALS)) {
    const bigint = m.groups?.bigint,
      numbers = [normVal(String(Number(bigint ?? m[0])))]
    if (bigint !== undefined) numbers.push(BigInt(bigint).toString())
    for (const number of numbers) {
      out.add(number)
      if (text[m.index - 1] === '-') out.add(`-${number}`)
    }
  }
  return out
}

/**
 * The number a written string spells with a fraction or an exponent (`"1240.50"`), as {@link numbersIn} reads it, else
 * `null`. A plain integer has one spelling; as a double, a long ID would equal its neighbours.
 */
const writtenNumber = (v: string): string | null =>
  // @syntactic-regex: wire-grammar RFC 8259 §6 number with a fraction or an exponent
  /^-?(?:\d+\.\d*|\.\d+|\d+(?=e))(?:e[+-]?\d+)?$/i.test(v) ? normVal(String(Number(v))) : null

/**
 * Whether the exchange may have carried `v`. A number counts in any spelling: a text keeps a column's fixed scale, a
 * JSON leaf does not. A text does not say which grammar its backslashes follow, so `v` also counts folded as
 * {@link addText} folds the text, alone and as the end of a path (`C:\vault` holds `vault`, though its `\v` folds to one
 * character). A value that is nothing but backslashes tells nothing.
 */
function carries(c: CarriedValues, v: string): boolean {
  const number = writtenNumber(v)
  if (c.exact.has(v) || (number !== null && c.exact.has(number))) return true
  const folded = foldBackslashes(v).toLowerCase(),
    pathEnd = foldBackslashes(`\\${v}`).toLowerCase()
  if (folded === '') return true
  return [...c.texts].some(
    ([h, numbers]) =>
      numbers.has(v) ||
      (number !== null && numbers.has(number)) ||
      (h.includes(v) && namesToken(h, v)) ||
      (h.includes(folded) && namesToken(h, folded)) ||
      endsAsToken(h, pathEnd),
  )
}

// Every reader below adds what it decoded to `out` and returns false when the text may carry a value it could not read.

/**
 * A text, what markup in it renders as, and its text runs one space apart: `htmlVetoText` joins the runs of adjacent
 * cells or paragraphs into one word (`7731</p><p>Kestrel`), where no value stands as a token.
 */
const addRendered = (out: CarriedValues, text: string): void => {
  const runs = text.includes('<')
    ? htmlWireValues(text).values.flatMap(v => (v.kind === 'text' ? [v.raw] : []))
    : []
  // @syntactic-regex: wire-grammar WHATWG inter-element white space, rendered as one space
  const spaced = decodeHtmlCharRefs(runs.join(' '), 'text').replace(/\s+/g, ' ')
  // Untrimmed: a folded escape may open the text.
  for (const t of [text, htmlVetoText(text), spaced]) {
    const read = deRedactIdentityValue(t)
    if (!out.texts.has(read)) out.texts.set(read, numbersIn(read))
  }
}

/** The one-character backslash escapes of JSON, JavaScript and GraphQL strings. */
// @syntactic-regex: wire-grammar RFC 8259 §7 and ECMA-262 SingleEscapeCharacter string escapes
const SIMPLE_ESCAPES: ReadonlyMap<string, string> = new Map([
  ['"', '"'],
  ["'", "'"],
  ['\\', '\\'],
  ['/', '/'],
  ['b', '\b'],
  ['f', '\f'],
  ['n', '\n'],
  ['r', '\r'],
  ['t', '\t'],
  ['v', '\v'],
])
const LAST_CODE_POINT = 0x10ffff
const HEX_DIGITS = '0123456789abcdef'
const hexDigit = (c: string | undefined): number =>
  c === undefined ? -1 : HEX_DIGITS.indexOf(c.toLowerCase())

/**
 * The character a `\xHH`, `\uHHHH` or `\u{H+}` escape names, and where it ends; else `null`. Its backslash is at `at`, and
 * `letter` is the one after it, as the caller reads its case.
 */
function hexEscapeAt(
  text: string,
  at: number,
  letter: string | undefined,
): { char: string; end: number } | null {
  const braced = letter === 'u' && text[at + 2] === '{',
    from = at + (braced ? 3 : 2),
    width = braced ? Infinity : letter === 'u' ? 4 : letter === 'x' ? 2 : 0
  let i = from,
    code = 0
  for (; i - from < width; i++) {
    const digit = hexDigit(text[i])
    if (digit < 0) break
    code = Math.min(code * 16 + digit, LAST_CODE_POINT + 1)
  }
  if (i === from || code > LAST_CODE_POINT) return null
  if (braced) return text[i] === '}' ? { char: String.fromCodePoint(code), end: i + 1 } : null
  return i - from === width ? { char: String.fromCharCode(code), end: i } : null
}

/** ECMA-262 LineContinuation: a backslash before a line terminator stands for nothing. */
// @syntactic-regex: wire-grammar ECMA-262 LineTerminatorSequence
const LINE_ENDS: readonly string[] = ['\r\n', '\n', '\r', '\u2028', '\u2029']

/**
 * What the backslash at `at` and the characters it governs name, and where they end. Past the named, hex and octal
 * escapes, ECMA-262 has a backslash before any other character name that character (a template literal's `` \` `` and
 * `\$`). A cut or malformed `\x` / `\u` names nothing and stays as sent, as does a backslash that ends the text.
 */
function escapeAt(text: string, at: number): { char: string; end: number } {
  const next = text[at + 1],
    simple = next === undefined ? undefined : SIMPLE_ESCAPES.get(next),
    asSent = { char: '\\', end: at + 1 }
  if (next === undefined) return asSent
  if (simple !== undefined) return { char: simple, end: at + 2 }
  if (next === 'x' || next === 'u') return hexEscapeAt(text, at, next) ?? asSent
  const lineEnd = LINE_ENDS.find(end => text.startsWith(end, at + 1))
  if (lineEnd !== undefined) return { char: '', end: at + 1 + lineEnd.length }
  // LegacyOctalEscapeSequence, one byte at most: `\0`, `\351`.
  let code = 0,
    end = at + 1
  for (; end < at + 4; end++) {
    const digit = hexDigit(text[end])
    if (digit < 0 || digit > 7 || code * 8 + digit > 0xff) break
    code = code * 8 + digit
  }
  return end > at + 1 ? { char: String.fromCharCode(code), end } : { char: '', end: at + 1 }
}

/** The same under a grammar (Python, PHP, lenient JSON) that keeps a backslash it gives no meaning: `C:\qux` is as sent. */
function lenientEscapeAt(text: string, at: number): { char: string; end: number } {
  const next = text[at + 1],
    simple = SIMPLE_ESCAPES.get(next ?? '')
  if (simple !== undefined) return { char: simple, end: at + 2 }
  return hexEscapeAt(text, at, next) ?? { char: '\\', end: at + 1 }
}

/**
 * The same with no grammar assumed. Writers disagree on which escapes exist and on whether a lone backslash is escaped
 * (`C:\vault` beside a `\u00e9`), so a run of backslashes of any length, `\u005c` included, folds with what follows it: to
 * the character a named or hex escape names, else to one backslash before a letter or digit (`C:\qux`) and none before
 * anything else: a writer may escape a `$` or a backtick and no backslash, and a value may stop before a quote. Letter
 * case is ignored, as `normVal` drops it. A value and a text that spells it at any escape level fold alike
 * ({@link carries}).
 */
function foldedEscapeAt(text: string, at: number): { char: string; end: number } {
  for (let last = at; ;) {
    while (text[last + 1] === '\\') last += 1
    const letter = text[last + 1]?.toLowerCase(),
      simple = letter === undefined ? undefined : SIMPLE_ESCAPES.get(letter)
    if (simple !== undefined) return { char: simple, end: last + 2 }
    const hex = hexEscapeAt(text, last, letter)
    if (hex === null) return { char: wordAt(text, last + 1) ? '\\' : '', end: last + 1 }
    if (hex.char !== '\\') return { char: last > at ? `\\${hex.char}` : hex.char, end: hex.end }
    last = hex.end - 1
  }
}

/** One left-to-right pass over the backslash escapes of a string or template literal, as `read` reads each. */
function decodeBackslashEscapes(text: string, read: typeof escapeAt): string {
  let out = '',
    from = 0
  for (let at = text.indexOf('\\'); at >= 0; at = text.indexOf('\\', from)) {
    const escape = read(text, at)
    out += text.slice(from, at) + escape.char
    from = escape.end
  }
  return out + text.slice(from)
}

const foldBackslashes = (text: string): string => decodeBackslashEscapes(text, foldedEscapeAt)

// kovo-cap: physical:OWNER_BINDING_DECODED_CHARS — characters of deep decoded spellings read per exchange across every
// escape level; an exchange past it is unread (fail closed). A level can peel one escape off the whole text, so it bounds
// time.
const MAX_DECODED_CHARS = 16 * MAX_WIRE_BODY_CHARS
// kovo-cap: physical:OWNER_BINDING_DECODED_CHARS — decoded spellings each text reads before it draws on the shared budget
// above, so size alone never makes a body unread: they cost time linear in the body. JSON in the string literals of a
// script, beside percent-encoded links, has 14.
const LINEAR_SPELLINGS = 16

/**
 * What reading one exchange has cost: JSON nodes (documents inside strings included) and the deep decoded spellings of
 * texts. `spellings` holds every one already read into the exchange's values, so no text is read twice.
 */
interface WalkBudget {
  nodes: number
  decodedChars: number
  readonly spellings: Set<string>
}

/**
 * Every run of percent escapes decoded where it stands, `+` kept and as a space: the parts of a URL in a text are encoded
 * once more. In place, a raw delimiter `encodeURI` leaves in a value and a stray `%` beside it hide nothing.
 */
const percentDecoded = (text: string): string[] =>
  text.includes('%') || text.includes('+')
    ? [text, text.replaceAll('+', ' ')].map(reading =>
        // @syntactic-regex: wire-grammar RFC 3986 §2.1 pct-encoded
        reading.replace(/(?:%[0-9a-f]{2})+/gi, run => decodeComponentOrNull(run) ?? run),
      )
    : []

/**
 * A text (source code, or JSON read as text) at every level of backslash and percent escapes, down to where decoding
 * changes nothing: a JSON document in a string literal is escaped twice. Each level counts, as a value may itself hold a
 * backslash, and so does the grammar-free fold. `false` past the budget: the escapes left may hide a value.
 */
function addText(out: CarriedValues, text: string, budget: WalkBudget): boolean {
  const { spellings } = budget
  if (spellings.has(text)) return true
  spellings.add(text)
  const added = [text],
    folds = new Set<string>()
  const withinBudget = (decoded: string): boolean => {
    if (added.length + folds.size > LINEAR_SPELLINGS) budget.decodedChars += decoded.length
    return budget.decodedChars <= MAX_DECODED_CHARS
  }
  // `for...of` also visits what is pushed while it runs. Each decoding shortens the text or turns `+` into a space.
  for (const spelling of added)
    for (const next of [
      decodeBackslashEscapes(spelling, escapeAt),
      decodeBackslashEscapes(spelling, lenientEscapeAt),
      ...percentDecoded(spelling),
    ]) {
      if (spellings.has(next)) continue
      if (!withinBudget(next)) return false
      spellings.add(next)
      added.push(next)
    }
  // The fold spells every level at once, so it is compared and not decoded further. Most folds are a spelling read above.
  for (const spelling of added) {
    const folded = foldBackslashes(spelling)
    if (spellings.has(folded) || folds.has(folded)) continue
    if (!withinBudget(folded)) return false
    folds.add(folded)
  }
  // Rendering costs the most, so a text past the budget is never rendered.
  for (const spelling of [...added, ...folds]) addRendered(out, spelling)
  return true
}

const decodeJsonText = (text: string) =>
  decodeRawWireJson({
    kind: 'raw_wire',
    text,
    wireBytes: Buffer.byteLength(text, 'utf8'),
    declaredBytes: null,
    captureTruncated: false,
  })

/** Numerals a double cannot carry, as sent: `9007199254740993` is that value, not only the double it folds to. */
const addNumerals = (out: CarriedValues, wj: Extract<WireJson, { kind: 'unique' }>): void => {
  for (const numeral of wj.exactNumerals.values()) out.exact.add(normVal(numeral))
}

/**
 * Every key and leaf of a decoded value. A string counts whole, as a text (a value may stand inside a list or a URL), and
 * as the JSON document it may hold (tRPC / GraphQL over GET, a JSON form field). The stack is explicit, so depth costs
 * heap and never hides a value; a wire body has fewer nodes than characters, so its ceiling bounds the nodes too.
 */
function addValue(out: CarriedValues, root: unknown, budget: WalkBudget): boolean {
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    budget.nodes += 1
    if (budget.nodes > MAX_WIRE_BODY_CHARS) return false
    if (node === null || node === undefined) continue
    if (typeof node === 'string') {
      out.exact.add(normVal(node))
      if (!addText(out, node, budget)) return false
      const lead = node.trimStart()[0]
      if (lead !== '{' && lead !== '[' && lead !== '"') continue
      const wj = parseWireJsonText(node)
      switch (wj.kind) {
        case 'unique':
          addNumerals(out, wj)
          stack.push(wj.value)
          break
        case 'duplicate_key':
          return false
        case 'invalid_or_truncated':
          // Text that only looks like JSON (`[draft] plan`) is prose, read above.
          if (wj.reason === 'budget_exceeded') return false
          break
        default:
          return assertNever(wj)
      }
    } else if (typeof node === 'boolean') {
      out.exact.add(node ? 'true' : 'false')
    } else if (typeof node === 'number') {
      // The double, as the victim's leaves read it (`addNumerals` holds a spelling it loses), and past 2^53 in full digits.
      out.exact.add(normVal(String(node)))
      if (Number.isInteger(node) && !Number.isSafeInteger(node))
        out.exact.add(BigInt(node).toString())
    } else if (Array.isArray(node)) {
      for (const item of node) stack.push(item)
    } else if (typeof node === 'object') {
      const proto: unknown = Object.getPrototypeOf(node)
      if (proto !== Object.prototype && proto !== null) return false
      for (const [key, value] of Object.entries(node)) {
        out.exact.add(normVal(key))
        stack.push(value)
      }
    } else return false
  }
  return true
}

/** One decoded field value. */
const addField = (out: CarriedValues, value: string, budget: WalkBudget): boolean =>
  addValue(out, value, budget)

/** `k=v` pairs of a query or form: servers disagree on `+` and on `;` as a separator, so every reading counts. */
function addParams(out: CarriedValues, raw: string, budget: WalkBudget): boolean {
  for (const token of rawTokens(raw)) out.exact.add(normVal(token))
  for (const text of raw.includes(';') ? [raw, raw.replaceAll(';', '&')] : [raw])
    for (const plane of [parseDecodedFormUrlEncodedPlane(text), parseDecodedQueryPlane(text)]) {
      if (plane.kind === 'malformed_percent_encoding') return false
      for (const [key, value] of plane.entries) {
        out.exact.add(normVal(key))
        if (!addField(out, value, budget)) return false
      }
    }
  return true
}

function addTarget(out: CarriedValues, target: string, budget: WalkBudget): boolean {
  const hashAt = target.indexOf('#'),
    base = hashAt < 0 ? target : target.slice(0, hashAt),
    queryAt = base.indexOf('?'),
    path = queryAt < 0 ? base : base.slice(0, queryAt),
    query = queryAt < 0 ? '' : base.slice(queryAt + 1)
  if (query.includes('?')) return false // two readings of where the query starts
  for (const token of rawTokens(target)) out.exact.add(normVal(token))
  const fragment = hashAt < 0 ? '' : target.slice(hashAt + 1)
  // Whole segments, then their matrix parameters (`/a;title=x`).
  for (const raw of [...path.split('/'), ...rawTokens(path), fragment]) {
    const decoded = decodeComponentOrNull(raw)
    if (decoded === null) return false
    out.exact.add(normVal(raw)).add(normVal(decoded))
    if (!addText(out, decoded, budget)) return false
  }
  return addParams(out, query, budget)
}

function addMultipart(
  out: CarriedValues,
  text: string,
  contentType: string,
  budget: WalkBudget,
): boolean {
  const envelope = decodeMultipartEnvelope(contentType, text)
  if (envelope === null) return false
  // The whole text holds the part headers; markup in a part may swallow the epilogue, so both ends also stand alone.
  for (const t of [text, envelope.preamble, envelope.epilogue])
    if (!addText(out, t, budget)) return false
  return envelope.parts.every(part => {
    for (const v of [part.name ?? '', ...part.headerValues]) out.exact.add(normVal(v))
    // RFC 7578 4.4: a part that declares no type is a plain text field.
    if (!addField(out, part.rawBody, budget)) return false
    const type = part.partContentType
    return type === undefined || addBody(out, part.rawBody, type, 'part', budget)
  })
}

function addHtml(out: CarriedValues, text: string, budget: WalkBudget): boolean {
  const { values, truncated } = htmlWireValues(text)
  // An HTML reader leaves a DTD-declared entity unexpanded; an XML one would not.
  if (truncated || text.includes('<!ENTITY') || !addText(out, text, budget)) return false
  return values.every(
    v =>
      v.kind === 'markup' || // comments and dropped attributes: the text above holds their source
      (addField(out, decodeHtmlCharRefs(v.raw, 'attribute'), budget) &&
        addField(out, decodeHtmlCharRefs(v.raw, 'text'), budget)),
  )
}

/**
 * XML, NDJSON, Flight and SSE through the shared wire-leaf codec. `sniffed` (no declared type): text no strict grammar
 * claims is plain text; under a declared type it is unread.
 */
function addWireLeaves(
  out: CarriedValues,
  body: string,
  contentType: string,
  budget: WalkBudget,
): boolean {
  const set = extractWireLeafSet({ body, contentType }),
    sniffed = contentType === ''
  if (set.truncated) return false
  for (const leaf of set.leaves) {
    out.exact.add(normVal(leaf.key))
    if (!addField(out, leaf.value, budget)) return false
  }
  switch (set.bodyFormat) {
    case 'xml':
    case 'ndjson':
    case 'flight':
    case 'sse':
      return addText(out, body, budget)
    default:
      return sniffed && addText(out, body, budget)
  }
}

const mediaTypeOf = (contentType: string): string =>
  (contentType.split(';', 1)[0] ?? '').trim().toLowerCase()
const isJsonType = (type: string): boolean =>
  type === 'application/json' || type === 'text/json' || type.endsWith('+json')
/** The media types {@link addWireLeaves} reads (RFC 7303 XML, NDJSON, WHATWG event streams, RSC Flight). */
const isLeafCodecType = (type: string): boolean =>
  type === 'application/xml' ||
  type === 'text/xml' ||
  type.endsWith('+xml') ||
  type === 'text/event-stream' ||
  type === 'text/x-component' ||
  isNdjsonMediaType(type)
/** The `application/*` types whose body is source text (RFC 9239 scripts, GraphQL documents). */
const isTextApplicationType = (type: string): boolean =>
  type === 'application/javascript' ||
  type === 'application/x-javascript' ||
  type === 'application/ecmascript' ||
  type === 'application/graphql'
const startsJson = (trimmed: string): boolean => trimmed[0] === '{' || trimmed[0] === '['

/** One message body under its declared type (`''`: read by its shape). Binary and unknown types are unread. */
function addBody(
  out: CarriedValues,
  text: string,
  contentType: string,
  level: 'message' | 'part',
  budget: WalkBudget,
): boolean {
  const t = text.trim(),
    type = mediaTypeOf(contentType)
  if (t === '') return true
  if (text.length > MAX_WIRE_BODY_CHARS) return false
  if (type === 'text/html' || type === 'application/xhtml+xml') return addHtml(out, text, budget)
  if (isLeafCodecType(type)) return addWireLeaves(out, text, contentType, budget)
  // A DTD-declared entity stays unexpanded in a text reading.
  const addPlain = (): boolean => !text.includes('<!ENTITY') && addText(out, text, budget)
  if (isJsonType(type) || startsJson(t)) {
    const wj = parseWireJsonText(text)
    switch (wj.kind) {
      case 'unique':
        addNumerals(out, wj)
        return addValue(out, wj.value, budget)
      case 'duplicate_key':
        return false
      case 'invalid_or_truncated':
        if (wj.reason !== 'malformed') return false
        // Whole text that is no JSON: a bare `Forbidden` under a JSON type; else its own type below reads it (a GraphQL
        // document, a form opening with `[0][title]=x`, `[draft]` prose).
        if (isJsonType(type)) return addPlain()
        break
      default:
        return assertNever(wj)
    }
  }
  if (type === 'application/x-www-form-urlencoded')
    return addText(out, text, budget) && addParams(out, text, budget)
  if (type.startsWith('multipart/') || (type === '' && t.startsWith('--')))
    return level === 'message' && addMultipart(out, text, contentType, budget)
  if (type !== '') return (type.startsWith('text/') || isTextApplicationType(type)) && addPlain()
  if (t.startsWith('<')) return addHtml(out, text, budget)
  if (t.includes('=') && !t.includes('\n'))
    return addText(out, text, budget) && addParams(out, text, budget)
  // The leaf codec reads malformed JSON as cut; here it is prose.
  if (startsJson(t)) return addPlain()
  return addWireLeaves(out, text, '', budget)
}

/**
 * C60: the request body as the wire carried it (`stepRequestBody`: raw text always wins over a pre-parsed record), or
 * `null` when it is not whole and readable: a lossy record, a digest stand-in, a cut mark, a content coding, or a
 * declared length the recorded bytes do not match.
 */
function wholeRequestBody(step: ImpactStep): string | null {
  const text = stepRequestBody({ step }),
    headers: HeaderBag = step.requestHeaders
  if (text === null || text.length > MAX_WIRE_BODY_CHARS || carriesBrokerCutMark(headers))
    return null
  const codings = headerCI(headers, 'content-encoding').toLowerCase().split(',')
  if (codings.some(c => c.trim() !== '' && c.trim() !== 'identity')) return null
  const declared = declaredBodyBytes(Object.entries(headers ?? {}))
  if (declared !== null && declared !== Buffer.byteLength(text, 'utf8')) {
    // A decoded JSON record is re-rendered, so its length is not the sent one; a cut document would not have parsed.
    const type = mediaTypeOf(headerCI(headers, 'content-type'))
    const rendered = startsJson(text) && !isLeafCodecType(type) && decodeJsonText(text).ok
    if (declared <= 0 || !rendered) return null
  }
  return decodeRecordedBody(text).kind === 'text' ? text : null
}

/** The JSON document a request sent, the only body that earns write credit; `undefined` for any other body. */
function requestJsonValue(step: ImpactStep): unknown {
  const text = wholeRequestBody(step)
  const decoded = text === null ? null : decodeJsonText(text)
  return decoded?.ok ? decoded.value : undefined
}

function addResponse(out: CarriedValues, step: ImpactStep, budget: WalkBudget): boolean {
  if (carriesBrokerCutMark(step.responseHeaders)) return false
  if (step.body !== undefined) {
    if (step.body.length > MAX_WIRE_BODY_CHARS) return false
    if (step.status !== null) {
      const framed = frameResponseWireBody(
        step.body,
        undefined,
        {
          method: step.method.toUpperCase(),
          status: step.status,
          target: step.pathAndQuery ?? step.route ?? '/',
          requestHeaders: Object.entries(step.requestHeaders ?? {}),
          responseHeaders: Object.entries(step.responseHeaders ?? {}),
        },
        false,
      )
      if (assessEnvelopeCompleteness(framed).kind !== 'complete') return false
    }
    if (decodeRecordedBody(step.body).kind !== 'text') return false
  }
  if (step.json !== undefined && step.json !== null) {
    const wj = parseWireJsonText(step.body ?? '')
    if (wj.kind === 'unique') addNumerals(out, wj)
    return addValue(out, step.json, budget)
  }
  return addBody(
    out,
    step.body ?? '',
    headerCI(step.responseHeaders, 'content-type'),
    'message',
    budget,
  )
}

/**
 * Every value an exchange carried on the wire (decoded request target and body, response body); `null` when any of them
 * has no single whole reading (`isUnread`: a cut or repeated-key response) or runs past the walk budget, so it may have
 * carried anything (fail closed).
 */
function carried(step: ImpactStep, isUnread: (step: ImpactStep) => boolean): CarriedValues | null {
  const request = wholeRequestBody(step),
    out = noValues(),
    budget: WalkBudget = { nodes: 0, decodedChars: 0, spellings: new Set() }
  if (request === null || isUnread(step)) return null
  const whole =
    addTarget(out, step.pathAndQuery ?? step.route ?? '', budget) &&
    addBody(out, request, headerCI(step.requestHeaders, 'content-type'), 'message', budget) &&
    addResponse(out, step, budget)
  return whole ? out : null
}

/** A served control read of the probe's own operation and target: what the publicness veto compares the probe with. */
const isOwnerReference = (step: ImpactStep, probe: ImpactStep): boolean =>
  step.arm === 'control' &&
  isSuccessStatus(step.status) &&
  isStepReadOp(step) &&
  (step.pathAndQuery === undefined ||
    probe.pathAndQuery === undefined ||
    step.pathAndQuery === probe.pathAndQuery) &&
  sameOperationSteps(step, probe)

/**
 * The publicness veto compares an owner reference with the probe leaf by leaf within the walk budget, and skips one with no
 * JSON reading. So whole text is not enough here: a reference past that budget, or a JSON or script body that did not
 * decode to JSON, may be the broadcast the veto cannot see.
 */
function ownerReferenceReadable(
  step: ImpactStep,
  isUnread: (step: ImpactStep) => boolean,
): boolean {
  if (carried(step, isUnread) === null) return false
  if (step.json !== undefined && step.json !== null) return leaves(step.json).kind === 'complete'
  const text = step.body ?? '',
    t = text.trim(),
    type = mediaTypeOf(headerCI(step.responseHeaders, 'content-type'))
  if (t === '') return true
  if (isTextApplicationType(type)) return false
  const ownGrammar =
    type === 'text/html' || type === 'application/xhtml+xml' || isLeafCodecType(type)
  if (ownGrammar || !(isJsonType(type) || startsJson(t))) return true
  const wj = parseWireJsonText(text)
  return wj.kind === 'unique' && leaves(wj.value).kind === 'complete'
}

/**
 * Fresh victim-written values: content values a victim principal wrote (JSON request body) through a successful mutating
 * exchange recorded before the probe that no earlier exchange carried, minus anything a non-victim exchange (other than
 * the probe) carried anywhere in the transcript. C60: bodies are wire text (`wholeRequestBody`). A victim exchange with
 * no single reading stops the collection: it and every later write bind nothing, earlier writes keep their values. A
 * non-victim one, or an owner reference of the probe (`isOwnerReference`: the publicness veto cannot read it, so the record
 * may be served to everyone), empties the set wherever it was recorded (only a victim-tenant canary can still bind).
 */
export function victimWrittenValues(args: {
  probe: ImpactStep
  steps: readonly ImpactStep[]
  isVictim: (actor: ActorIdentity) => boolean
  isWrite: (step: ImpactStep) => boolean
  isUnread: (step: ImpactStep) => boolean
}): Set<string> {
  const { probe, steps, isVictim, isWrite, isUnread } = args
  const probeAt = steps.indexOf(probe),
    prior = noValues(),
    out = new Set<string>()
  for (const [i, st] of steps.entries()) {
    if (probeAt >= 0 && i >= probeAt) break
    const seen = carried(st, isUnread)
    // C60: an unreadable body proves no value written from here on fresh; values already collected had a full `prior`.
    if (!seen) break
    if (st !== probe && isVictim(st.actor) && isWrite(st)) {
      // Credit needs the whole record: a write past the walk budget binds nothing.
      const sent = leaves(requestJsonValue(st))
      if (sent.kind === 'complete')
        for (const [, v] of sent.seen) if (isContentValue(v) && !carries(prior, v)) out.add(v)
    }
    for (const v of seen.exact) prior.exact.add(v)
    for (const [text, numbers] of seen.texts) prior.texts.set(text, numbers)
  }
  for (const st of steps) {
    if (st === probe) continue
    // C60: an unreadable non-victim body or owner reference may carry any value.
    if (isVictim(st.actor)) {
      if (isOwnerReference(st, probe) && !ownerReferenceReadable(st, isUnread)) return new Set()
      continue
    }
    const seen = carried(st, isUnread)
    if (!seen) return new Set()
    for (const v of out) if (carries(seen, v)) out.delete(v)
  }
  return out
}

/** Record key of a flattened JSON path: everything up to its innermost array index (`''` = the whole document). */
const recordOf = (path: string): string => /^(.*\[\d+\])/.exec(path)?.[1] ?? ''

/**
 * Object-ID-free read binding: the probe's served payload carries a victim-tenant canary, or one record carrying at
 * least two distinct fresh victim-written values. `excluded` drops request echoes and protocol-structure leaves.
 */
export function objectFreeReadBindsVictim(args: {
  probe: ImpactStep
  written: ReadonlySet<string>
  isVictimCanary: (value: string) => boolean
  excluded: (path: string, value: string) => boolean
}): boolean {
  const { probe, written, isVictimCanary, excluded } = args
  if (!probe.json || typeof probe.json !== 'object') return isVictimCanary(normVal(probe.body))
  const perRecord = new Map<string, Set<string>>()
  for (const [path, raw] of flattenJson(probe.json)) {
    const v = normVal(raw)
    if (!isContentValue(v) || excluded(path, v)) continue
    if (isVictimCanary(v)) return true
    if (!written.has(v)) continue
    const rec = recordOf(path),
      seen = perRecord.get(rec) ?? new Set<string>()
    perRecord.set(rec, seen.add(v))
    if (seen.size > 1) return true
  }
  return false
}
