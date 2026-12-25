/**
 * C84-W1 (M4): request address planes, the pure grammar under `object-address.ts` (k2 support leaf).
 *
 * One decode turns a raw wire request into the flat list of value slots it carries, in every plane that can address an
 * object: path segments, query pairs, form fields, JSON body leaves (any JSON envelope, GraphQL / tRPC / JSON-RPC
 * alike: one grammar, no per-protocol member lists) and header values.
 * Nothing here guesses which slot "is the id": no key names, no segment shapes, no word lists. Every plane the grammar
 * cannot read exactly is an explicit gap, never an empty plane:
 *   - `duplicate_key`: a repeated query / form / JSON / header name (a first-wins and a last-wins reader disagree);
 *   - `unreadable_plane`: malformed percent escapes, malformed JSON (decoded losslessly by `core/json/wire-json.ts`),
 *     a JSON numeral a double cannot carry, a walk past the registered JSON ceilings, a pre-parsed-only body, or a
 *     body with a digest-only / lossy leaf (`sealedBodyText`: bytes the host hashed but never read, c60-fb45f55456);
 *   - `unmodeled_envelope`: a body media type, path shape (dot / empty / matrix segment, encoded separator) or request
 *     target (fragment, second `?`, non-origin form) the grammar does not model, or a body with no `content-type` that
 *     is not a complete JSON object / array (OB-W2A prep 6: an undeclared JSON container reads as JSON).
 * OB-R3 (GraphQL inline-argument plane): a JSON string leaf that IS one executable GraphQL document (the one spec parser,
 * `core/graphql/lexer.ts`) lifts each inline argument literal to its own body slot ({@link graphqlDocumentSlots}); the
 * leaf keeps the document with every lifted literal a hole, so any other spelling of a value still embeds in it.
 * C106: a query value spelling ONE syntactic `key:scalar` filter term (`query-filter-term.ts`) adds a second query slot
 * for its scalar (`filterKey` = the term's folded key) beside the whole-value slot, so the scalar is an exact slot that still
 * shares its plane with the value embedding it. The response side ({@link responseUriSlot}, {@link htmlAttrAddressSlots})
 * reads `Location`-style URI references and HTML start-tag attribute values for first sight.
 * DJ6-S1: a `multipart/form-data` body (RFC 7578) reads as the `form` plane when every part is one plain text field
 * (`Content-Disposition: form-data; name="x"`, optional `text/plain` type); a `filename`, a non-text or nested part, any
 * other part header, a duplicate field name, a preamble or a missing close delimiter is `unmodeled_envelope`
 * ({@link multipartPlane}). A query / form value embedding a key as ONE whole token (`?q=ID 5`) is an isolated
 * {@link TokenSlot} ({@link selectorTokenSlots}), computed per key and never part of `slots`, so no slot reader sees it.
 * The header plane arrives already folded through {@link foldRequestHeaders} (the same duplicate-aware fold
 * `request-credentials.ts` reads), so a repeated header name is a typed `duplicate_key` before any slot is read.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
} from '../../core/http/decoded-param-plane.ts'
import type { DecodedParamPlaneParse } from '../../core/http/decoded-param-plane.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
  type SpelledJsonLeaf,
} from '../../core/json/wire-json.ts'
import {
  parseGraphqlExecutableDocument,
  type GraphqlSelection,
  type GraphqlValue,
} from '../../core/graphql/lexer.ts'
import {
  decodeMultipartEnvelope,
  type MultipartEnvelope,
  type MultipartPart,
} from '../../protocol/codecs/multipart-envelope.ts'
import { parseQueryFilterTerm } from '../../protocol/query-filter-term.ts'
import { sealedBodyText } from './body-presence.ts'
import { collectJsonLeavesBounded, KERNEL_JSON_WALK_MAX_DEPTH } from './bounded-json-walk.ts'
import { decodeHtmlAttrPlane } from './html-attr-planes.ts'
import { carriesToken } from './carries-token.ts'
import {
  decodeKeyCarriers,
  type DecodedKeyAddressPlane,
  type KeyCarrierBody,
} from './key-address-planes.ts'

/** A raw request as host custody recorded it (the `SealInputRequest` planes plus the raw request target). */
export interface AddressRequest {
  readonly method: string
  /** Raw origin-form request target as sent (`/path?query`). */
  readonly target: string
  /** The request header plane, folded by {@link foldRequestHeaders} (a repeated name stays an explicit arm). */
  readonly headers: FoldedHeaderPlane
  /** Header names the host attested as principal-credential carriers. */
  readonly attestedAuthHeaders: readonly string[]
  /** Raw body text (`null` = no body; `pre_parsed_lossy` = custody kept only a pre-parsed record: never decodes). */
  readonly body: string | null | { readonly kind: 'pre_parsed_lossy' }
}

/** Where one value slot sits. `terminal` = last path segment; `listed` = under a multi-element JSON array. */
export type AddressCarrier =
  | { readonly plane: 'path'; readonly index: number; readonly terminal: boolean }
  | { readonly plane: 'query' | 'form'; readonly foldedKey: string }
  | { readonly plane: 'query'; readonly foldedKey: string; readonly filterKey: string }
  | { readonly plane: 'body_json'; readonly slotPath: string; readonly listed: boolean }
  | { readonly plane: 'header'; readonly name: string }

/**
 * One decoded value slot; `folded` is the lower-cased decoded value (never trimmed: padding is a different value) and
 * `exact` the same decoded value verbatim, case kept: a case-sensitive server tells `Ab` from `ab`, so an operation
 * identity (`sameOperation`) compares `exact`, never the lossy `folded` search key. `valueType` is the value's wire type
 * (a JSON body leaf keeps its JSON type: a type-validating server tells the string `"42"` from the number `42`); it is
 * never spelled into `exact`, so a canary span matched over `exact` only ever covers decoded value bytes. A JSON number's
 * `exact` is its verbatim wire numeral (`1.0` is not `1`: a strict integer decoder refuses one and takes the other).
 * Every terminal of a JSON body is a slot: a boolean, `null`, `{}` or `[]` is a `json_literal` slot spelled as its JSON
 * text, so two bodies differing only there (`"admin":true` vs `false`, `null` vs `{}`) never share an identity.
 */
export interface AddressSlot {
  readonly carrier: AddressCarrier
  readonly folded: string
  readonly exact: string
  /**
   * `text`: a path / query / form / header value; `json_string` / `json_number`: a JSON body leaf of that JSON type;
   * `json_literal`: a JSON body boolean, `null`, or empty object / array, `exact` its JSON text (`true`, `null`, `{}`),
   * or a lifted GraphQL inline `true` / `false` / `null` literal (the same spelling, never an object address);
   * `graphql_document`: a JSON string leaf read as one GraphQL document, `exact` the document with each lifted inline
   * literal a hole (it carries no value of its own: names, `$var` references, punctuation, comments);
   * `graphql_string` / `graphql_number`: one lifted GraphQL inline argument literal, `exact` its decoded string or its
   * verbatim number lexeme.
   */
  readonly valueType:
    | 'text'
    | 'json_string'
    | 'json_number'
    | 'json_literal'
    | 'graphql_document'
    | 'graphql_string'
    | 'graphql_number'
}

const slotOf = (carrier: AddressCarrier, exact: string): AddressSlot => ({
  carrier,
  folded: exact.toLowerCase(),
  exact,
  valueType: 'text',
})

export type AddressPlaneGap = 'duplicate_key' | 'unreadable_plane' | 'unmodeled_envelope'

export type DecodedAddressPlanes =
  | {
      readonly kind: 'decoded'
      readonly slots: readonly AddressSlot[]
      /** Lower-cased texts that can embed a value without being a slot: query / form / JSON object keys. */
      readonly incidental: readonly string[]
      /** Raw planes (target, body text, address-header values) for decoded presence / absence searches. */
      readonly rawPlanes: readonly string[]
      readonly readOnly: boolean
    }
  | { readonly kind: 'undecidable'; readonly gap: AddressPlaneGap }

export type FoldedHeaderPlane =
  | { readonly kind: 'folded'; readonly entries: ReadonlyMap<string, string> }
  | { readonly kind: 'duplicate_key' }

function foldedHeaderMap(
  raw: Readonly<Record<string, string>>,
): ReadonlyMap<string, string> | null {
  const entries = new Map<string, string>()
  for (const [name, value] of Object.entries(raw)) {
    const lower = name.trim().toLowerCase()
    if (entries.has(lower)) return null
    entries.set(lower, value)
  }
  return entries
}

/** Header names trimmed and lower-cased; a name repeated after that fold is `duplicate_key` (never last-wins). */
export function foldRequestHeaders(
  raw: Readonly<Record<string, string>> | null | undefined,
): FoldedHeaderPlane {
  const entries = foldedHeaderMap(raw ?? {})
  return entries === null ? { kind: 'duplicate_key' } : { kind: 'folded', entries }
}

type PlaneResult = { readonly kind: 'ok' } | { readonly kind: 'gap'; readonly gap: AddressPlaneGap }
const OK: PlaneResult = { kind: 'ok' }
const gapOf = (gap: AddressPlaneGap): PlaneResult => ({ kind: 'gap', gap })

interface Sink {
  readonly slots: AddressSlot[]
  readonly incidental: string[]
}

function pathPlane(path: string, sink: Sink): PlaneResult {
  if (!path.startsWith('/')) return gapOf('unmodeled_envelope')
  const segments = path.slice(1).split('/')
  if (segments.length > 1 && segments[segments.length - 1] === '') segments.pop()
  if (segments.length === 1 && segments[0] === '') return OK
  const decoded: string[] = []
  for (const raw of segments) {
    if (raw === '' || raw.includes(';')) return gapOf('unmodeled_envelope')
    let seg: string
    try {
      seg = decodeURIComponent(raw)
    } catch (err) {
      if (err instanceof URIError) return gapOf('unreadable_plane')
      throw err
    }
    if (seg === '.' || seg === '..' || seg.includes('/') || seg.includes('\\'))
      return gapOf('unmodeled_envelope')
    decoded.push(seg)
  }
  decoded.forEach((seg, index) =>
    sink.slots.push(slotOf({ plane: 'path', index, terminal: index === decoded.length - 1 }, seg)),
  )
  return OK
}

function paramPlane(
  parse: DecodedParamPlaneParse,
  plane: 'query' | 'form',
  sink: Sink,
): PlaneResult {
  if (parse.kind === 'malformed_percent_encoding') return gapOf('unreadable_plane')
  if (parse.kind === 'ambiguous_duplicate_key') return gapOf('duplicate_key')
  for (const [foldedKey, value] of parse.entries) {
    sink.slots.push(slotOf({ plane, foldedKey }, value))
    sink.incidental.push(foldedKey)
    const term = plane === 'query' ? parseQueryFilterTerm(value) : null
    if (term?.kind === 'term') {
      const filterKey = term.key.toLowerCase()
      sink.slots.push(slotOf({ plane, foldedKey, filterKey }, term.scalar))
    }
  }
  return OK
}

const isSchemeChar = (c: string, lead: boolean): boolean =>
  (c >= 'a' && c <= 'z') ||
  (c >= 'A' && c <= 'Z') ||
  (!lead && ((c >= '0' && c <= '9') || c === '+' || c === '-' || c === '.'))

/**
 * C106: one response URI reference with its origin authority dropped (`scheme://host:port` or `//host:port`): the
 * authority names the server, never an object, so only the path, query and fragment remain. Any other text is kept whole.
 */
export function responseUriLocal(ref: string): string {
  const sep = ref.indexOf('//')
  const scheme = sep > 1 && ref[sep - 1] === ':' ? ref.slice(0, sep - 1) : null
  const schemeOk = scheme !== null && [...scheme].every((c, i) => isSchemeChar(c, i === 0))
  if (sep !== 0 && !schemeOk) return ref
  const rest = ref.slice(sep + 2)
  const end = [...rest].findIndex(c => c === '/' || c === '?' || c === '#')
  return end < 0 ? '' : rest.slice(end)
}

/**
 * C106: the folded terminal path segment one response URI reference names (a `Location` value, an HTML attribute URL):
 * authority ({@link responseUriLocal}), fragment and query dropped, empty segments skipped. Null for a root reference, a
 * malformed escape, or a segment that decodes to a separator (the decoded and the raw path disagree on the terminal).
 */
export function responseUriSlot(ref: string): string | null {
  const path = responseUriLocal(ref).split('#', 1)[0]!.split('?', 1)[0]!
  const seg = path
    .split('/')
    .filter(s => s !== '')
    .at(-1)
  if (seg === undefined) return null
  let decoded: string
  try {
    decoded = decodeURIComponent(seg)
  } catch (err) {
    if (err instanceof URIError) return null
    throw err
  }
  return decoded.includes('/') || decoded.includes('\\') ? null : decoded.toLowerCase()
}

/**
 * C106: the folded exact address slots of one HTML response body: every start-tag attribute value whole, plus the
 * {@link responseUriSlot} terminal of a value carrying `/` when it differs. A value carrying a character reference (`&`)
 * is never a slot (its raw and decoded spellings differ). Null when the attribute plane is `undecidable`.
 */
export function htmlAttrAddressSlots(text: string): readonly string[] | null {
  const plane = decodeHtmlAttrPlane(text)
  if (plane.kind === 'undecidable') return null
  return plane.attrs.flatMap(({ value }) => {
    if (value.includes('&')) return []
    const whole = value.toLowerCase()
    const terminal = value.includes('/') ? responseUriSlot(value) : null
    return terminal === null || terminal === whole ? [whole] : [whole, terminal]
  })
}

/** A JSON body terminal: a spelled string / number ({@link spelledJsonReading}) or a literal ({@link literalLeaves}). */
type BodyLeaf =
  | SpelledJsonLeaf
  | {
      readonly valueType: 'json_literal'
      readonly spelling: 'true' | 'false' | 'null' | '{}' | '[]'
    }

/** The tag {@link literalLeaves} prefixes to a literal terminal (the spelled reading tags only `s` and `n`). */
const LITERAL_TAG = 'l'
const literalOf = (spelling: 'true' | 'false' | 'null' | '{}' | '[]'): string =>
  `${LITERAL_TAG}${spelling}`

/**
 * The spelled reading with every terminal the bounded leaf walk would skip (a boolean, `null`, `{}`, `[]`) replaced by
 * its tagged JSON text, so `collectJsonLeavesBounded` reports it at its path: an operation identity (`exactList`)
 * then sees every terminal of the body, never only its strings and numbers. A container at or past the registered
 * depth ceiling stays as decoded, so the walk exhausts there exactly as on the untagged reading.
 */
function literalLeaves(node: unknown, depth: number): unknown {
  if (node === null) return literalOf('null')
  if (typeof node === 'boolean') return literalOf(node ? 'true' : 'false')
  if (typeof node !== 'object' || depth >= KERNEL_JSON_WALK_MAX_DEPTH) return node
  if (Array.isArray(node))
    return node.length === 0 ? literalOf('[]') : node.map(x => literalLeaves(x, depth + 1))
  const entries = Object.entries(node)
  if (entries.length === 0) return literalOf('{}')
  return Object.fromEntries(entries.map(([k, v]) => [k, literalLeaves(v, depth + 1)]))
}

/** One tagged terminal of {@link literalLeaves}; `null` for any other string (fail closed). */
function readBodyLeaf(tagged: string): BodyLeaf | null {
  if (!tagged.startsWith(LITERAL_TAG)) return readSpelledLeaf(tagged)
  const spelling = tagged.slice(LITERAL_TAG.length)
  switch (spelling) {
    case 'true':
    case 'false':
    case 'null':
    case '{}':
    case '[]':
      return { valueType: 'json_literal', spelling }
    default:
      return null
  }
}

/**
 * One body terminal's slot: a string's `exact` is its decoded text verbatim (never re-escaped, never quoted), a number's
 * its verbatim wire numeral (`1.0` is not `1`: a strict integer decoder refuses one and takes the other), a literal's
 * its JSON text; a number's `folded` search key is its shortest round-trip numeral (`1.0` still finds `1`).
 * The JSON type rides in `valueType`, never as delimiter bytes in `exact`: a worker-claimed canary spanning such bytes
 * would let a control of the other type fill the span.
 */
function jsonLeafSlot(carrier: AddressCarrier, leaf: BodyLeaf): AddressSlot {
  const { valueType, spelling } = leaf
  const folded = valueType === 'json_number' ? String(Number(spelling)) : spelling
  return { carrier, folded: folded.toLowerCase(), exact: spelling, valueType }
}

/** The hole a lifted literal leaves in its document; a document already holding U+0000 never lifts. */
const LITERAL_HOLE = '\u0000'

/** The argument value leaves of a document's selection sets, and what makes the document keep its leaf whole. */
interface ArgumentWalk {
  /** Each leaf's `keyPath` (`.`-joined as the lexer spells it) and whether it sits under a multi-element list. */
  readonly paths: [string, boolean][]
  /** Directives the walk met (the `@` count of the document must match: a variable-definition directive does not). */
  directives: number
  /** An enum argument value: a value the lexer records no literal span for, so it would hide in the document. */
  enumValue: boolean
}

function valuePaths(v: GraphqlValue, path: string, listed: boolean, walk: ArgumentWalk): void {
  if (v.kind === 'list' && v.items.length > 0) {
    const many = listed || v.items.length > 1
    v.items.forEach((x, i) => valuePaths(x, `${path}.${i}`, many, walk))
  } else if (v.kind === 'object' && v.fields.length > 0) {
    for (const f of v.fields) valuePaths(f.value, `${path}.${f.name}`, listed, walk)
  } else {
    walk.enumValue ||= v.kind === 'enum'
    walk.paths.push([path, listed])
  }
}

/** Every field and selection-directive argument value leaf of `selections`, any depth. */
function selectionPaths(selections: readonly GraphqlSelection[], walk: ArgumentWalk): void {
  for (const s of selections) {
    walk.directives += s.directives.length
    const args = s.kind === 'field' ? s.args : []
    for (const a of [...args, ...s.directives.flatMap(d => d.args)])
      valuePaths(a.value, a.name, false, walk)
    if (s.kind !== 'spread') selectionPaths(s.selections, walk)
  }
}

/**
 * OB-R3: the slots of a JSON string leaf (`slotPath`, `listed`) that is one executable GraphQL document, or `null` to
 * keep the leaf whole. Each inline argument literal (`core/graphql/lexer.ts` `literalSpans`) becomes its own slot at
 * `<slotPath>(<keyPath>)`: `exact` the decoded string, the verbatim number lexeme, or `true` / `false` / `null` (a
 * `json_literal`: the same spelling as JSON's); `folded` a number's round-trip numeral. The leaf itself becomes a `graphql_document` slot whose `exact` is the document with
 * each lifted literal replaced by {@link LITERAL_HOLE}, so a value spelled by any other token or comment still embeds
 * there, and the holes with the lifted slots spell the document back (a hole's `keyPath` is read off its context).
 * Only a document whose every value is a lifted literal lifts, so the `graphql_document` slot carries no value: names,
 * `$var` references, punctuation, comments and holes. The leaf stays whole (fail closed) on: a parse failure or a
 * past-budget document; more than one operation (which runs is not this grammar's to pick); an argument path bound
 * twice anywhere (a first-wins and a last-wins reader disagree, and two slot carriers would alias); an enum argument
 * value, a variable default, an operation / fragment directive argument or a variable-definition directive (values the
 * lexer records no literal span for); a string or number token outside a literal span (a description); a number a
 * double cannot carry; no literal at all.
 */
function graphqlDocumentSlots(
  text: string,
  slotPath: string,
  listed: boolean,
): AddressSlot[] | null {
  if (text.includes(LITERAL_HOLE)) return null
  const doc = parseGraphqlExecutableDocument(text, null)
  if (!doc.ok || doc.operations.length !== 1 || doc.literalSpans.length === 0) return null
  const { operations, fragments } = doc.definitions
  const walk: ArgumentWalk = { paths: [], directives: 0, enumValue: false }
  for (const d of [...operations, ...fragments.values()]) {
    if (d.directives.some(x => x.args.length > 0)) return null
    walk.directives += d.directives.length
    selectionPaths(d.selections, walk)
  }
  const listedAt = new Map(walk.paths)
  const marks = doc.tokens.filter(t => t.kind === 'punct' && t.value === '@').length
  const defaulted = operations.some(op => op.variables.some(x => x.defaultValue !== null))
  if (
    walk.enumValue ||
    defaulted ||
    marks !== walk.directives ||
    listedAt.size !== walk.paths.length
  )
    return null
  const starts = new Set(doc.literalSpans.map(s => s.start))
  const valued = (t: { readonly kind: string }) => t.kind !== 'name' && t.kind !== 'punct'
  if (doc.tokens.some(t => valued(t) && !starts.has(t.start))) return null
  const slots: AddressSlot[] = []
  let skeleton = ''
  let from = 0
  for (const span of doc.literalSpans) {
    const keyPath = span.keyPath.join('.')
    const under = listedAt.get(keyPath)
    const numeric = span.valueKind === 'number'
    if (under === undefined || span.start < from || (numeric && typeof span.value !== 'number'))
      return null
    const lexeme = text.slice(span.start, span.end)
    const exact = span.valueKind === 'string' ? String(span.value) : lexeme
    const valueType = numeric
      ? 'graphql_number'
      : span.valueKind === 'string'
        ? 'graphql_string'
        : 'json_literal'
    const carrier: AddressCarrier = {
      plane: 'body_json',
      slotPath: `${slotPath}(${keyPath})`,
      listed: listed || under,
    }
    const folded = (numeric ? String(span.value) : exact).toLowerCase()
    slots.push({ carrier, folded, exact, valueType })
    skeleton += text.slice(from, span.start) + LITERAL_HOLE
    from = span.end
  }
  skeleton += text.slice(from)
  const carrier: AddressCarrier = { plane: 'body_json', slotPath, listed }
  const document: AddressSlot = {
    carrier,
    folded: skeleton.toLowerCase(),
    exact: skeleton,
    valueType: 'graphql_document',
  }
  return [document, ...slots]
}

function jsonLeaves(root: unknown, sink: Sink): PlaneResult {
  const leaves = collectJsonLeavesBounded(literalLeaves(root, 0))
  if (leaves.kind === 'exhausted') return gapOf('unreadable_plane')
  for (const leaf of leaves.value) {
    // Every terminal is a tagged string: anything else is a reading this grammar does not know (fail closed).
    const read = typeof leaf.value === 'string' ? readBodyLeaf(leaf.value) : null
    if (read === null) return gapOf('unreadable_plane')
    const carrier: AddressCarrier = { plane: 'body_json', slotPath: leaf.path, listed: leaf.listed }
    const lifted =
      read.valueType === 'json_string'
        ? graphqlDocumentSlots(read.spelling, leaf.path, leaf.listed)
        : null
    sink.slots.push(...(lifted ?? [jsonLeafSlot(carrier, read)]))
    if (leaf.key) sink.incidental.push(leaf.key.toLowerCase())
  }
  return OK
}

function jsonBodyPlane(text: string, sink: Sink): PlaneResult {
  return jsonDocumentPlane(parseWireJsonText(text), sink)
}

function jsonDocumentPlane(wire: ReturnType<typeof parseWireJsonText>, sink: Sink): PlaneResult {
  if (wire.kind === 'duplicate_key') return gapOf('duplicate_key')
  // A numeral the double cannot carry would compare as a different value: the plane is unreadable, never rounded.
  if (wire.kind === 'invalid_or_truncated' || wire.exactNumerals.size > 0)
    return gapOf('unreadable_plane')
  // A `unique`, lossless document: its spelled reading has `wire.value`'s exact shape, numerals spelled as sent.
  return jsonLeaves(spelledJsonReading(wire), sink)
}

/**
 * OB-W2A prep 6: a body sent with NO `content-type` header. Its bytes alone decide the reading: a complete JSON object or
 * array (decoded losslessly: a duplicate key or an inexact numeral is a gap, as under a JSON media type) is read as
 * that JSON document, the only grammar those bytes spell as a container, so the request `PUT /api/records/<id>`
 * with an undeclared `{"body": ...}` keeps one exact address. Any other undeclared body (a bare scalar, form-like or
 * free text) stays `unmodeled_envelope`: no reading is guessed.
 */
function undeclaredBodyPlane(body: string, sink: Sink): PlaneResult {
  const wire = parseWireJsonText(body)
  const container =
    wire.kind === 'duplicate_key' ||
    (wire.kind === 'unique' && wire.value !== null && typeof wire.value === 'object')
  return container ? jsonDocumentPlane(wire, sink) : gapOf('unmodeled_envelope')
}

function bodyPlane(
  req: AddressRequest,
  headers: ReadonlyMap<string, string>,
  query: Sink,
  sink: Sink,
): PlaneResult {
  const body = req.body
  if (body === null) return OK
  if (typeof body !== 'string') return gapOf('unreadable_plane')
  if (body.trim() === '') return OK
  if (sealedBodyText(body) === null) return gapOf('unreadable_plane')
  const declared = headers.get('content-type')
  if (declared === undefined) return undeclaredBodyPlane(body, sink)
  const media = trimLws(declared.split(';')[0]!).toLowerCase()
  if (media === 'application/json' || media.endsWith('+json')) return jsonBodyPlane(body, sink)
  const form =
    media === 'multipart/form-data'
      ? multipartPlane(body, declared, sink)
      : media === 'application/x-www-form-urlencoded'
        ? paramPlane(parseDecodedFormUrlEncodedPlane(body, { caseFoldKeys: true }), 'form', sink)
        : gapOf('unmodeled_envelope')
  if (form.kind === 'gap') return form
  // A form field shadowing a query key is parameter pollution across planes: two readers can disagree.
  const queryKeys = new Set(
    query.slots.flatMap(s => (s.carrier.plane === 'query' ? [s.carrier.foldedKey] : [])),
  )
  return sink.slots.some(s => s.carrier.plane === 'form' && queryKeys.has(s.carrier.foldedKey))
    ? gapOf('duplicate_key')
    : OK
}

const isLws = (c: string | undefined): boolean => c === ' ' || c === '\t'
function trimLws(s: string): string {
  let a = 0
  let b = s.length
  while (a < b && isLws(s[a])) a++
  while (b > a && isLws(s[b - 1])) b--
  return s.slice(a, b)
}

/** Visible ASCII only: any other character outside quotes is one some servers trim or split at and others keep. */
const isVisibleAscii = (s: string): boolean => [...s].every(c => c > ' ' && c <= '~')

/**
 * The strict `;`-separated `name=value` parameters of `text`, or `null`. Outside quotes a name or value
 * is visible ASCII once space / tab is trimmed: a no-break space or control character left on a name is a padded repeat
 * to a server that trims Unicode whitespace. A quoted value carries no escape.
 */
function strictParams(text: string): ReadonlyMap<string, string> | null {
  const out = new Map<string, string>()
  const n = text.length
  let i = 0
  while (i < n) {
    while (isLws(text[i])) i++
    if (i >= n) break
    if (text[i] !== ';') return null
    const eq = text.indexOf('=', i)
    if (eq < 0) return null
    const spelled = trimLws(text.slice(i + 1, eq))
    const name = spelled.toLowerCase()
    if (name === '' || name.includes(';') || name.includes('"') || out.has(name)) return null
    if (!isVisibleAscii(spelled)) return null
    i = eq + 1
    let value: string
    if (text[i] === '"') {
      const close = text.indexOf('"', i + 1)
      if (close < 0) return null
      value = text.slice(i + 1, close)
      if (value.includes('\\')) return null
      i = close + 1
    } else {
      const semi = text.indexOf(';', i)
      const end = semi < 0 ? n : semi
      value = trimLws(text.slice(i, end))
      if (value.includes('"') || !isVisibleAscii(value)) return null
      i = end
    }
    out.set(name, value)
  }
  return out
}

/**
 * Whether `params` declare at most ONE `boundary` to every server. Beside it only a plain `charset` may stand: an extended
 * spelling (`boundary*`, `boundary*0`) overrides it where RFC 2231 is decoded, and a substring search finds it in any other
 * name or value. A `,` / `=` or outer space in the boundary itself ends it early on some servers.
 */
function soleBoundary(params: ReadonlyMap<string, string>): boolean {
  if (!params.has('boundary')) return true
  return [...params].every(([name, value]) => {
    if (name !== 'boundary' && name !== 'charset') return false
    const inner = [...value].every(c => c >= ' ' && c <= '~' && c !== ',' && c !== '=')
    return inner && trimLws(value) === value
  })
}

/**
 * One header value as its lower-cased first `item` and its parameters (names lower-cased, quotes dropped); `params` is
 * `null` on any parameter servers may read apart: repeated, valueless, escaped, unterminated, padded with anything but
 * space / tab, or able to name a second `boundary` ({@link soleBoundary}).
 */
export function strictHeaderValue(value: string): {
  readonly item: string
  readonly params: ReadonlyMap<string, string> | null
} {
  const semi = value.indexOf(';')
  const end = semi < 0 ? value.length : semi
  const params = strictParams(value.slice(end))
  return {
    item: trimLws(value.slice(0, end)).toLowerCase(),
    params: params !== null && soleBoundary(params) ? params : null,
  }
}

/**
 * The one kernel admissibility check over the shared `multipart/*` decoder (`decodeMultipartEnvelope`) for a body sent
 * under the declared `boundary`: `null` unless the body is spelled exactly as its decoded parts with CRLF framing. The
 * decoder also reads a bare LF, padding after a delimiter and a boundary inferred from the body, and takes a line that
 * only starts with the delimiter as text; servers disagree on each, so none is a reading here.
 */
export function strictMultipartEnvelope(boundary: string, body: string): MultipartEnvelope | null {
  const env = decodeMultipartEnvelope(`multipart/form-data; boundary="${boundary}"`, body)
  if (env === null || env.boundarySource !== 'header' || env.boundary !== boundary) return null
  if (env.preamble !== '' && !env.preamble.endsWith('\r\n')) return null
  const delimiter = `\r\n--${boundary}`
  const parts = env.parts.map(p => `\r\n${p.rawHeaders}\r\n\r\n${p.rawBody}`)
  if (parts.some(p => p.includes(delimiter))) return null
  const spelled = parts.map(p => p + delimiter).join('')
  return `${env.preamble}--${boundary}${spelled}--${env.epilogue}` === body ? env : null
}

/** {@link strictHeaderValue} parameters whose values are all plain: an empty value, `;` or `\` is never guessed. */
function plainParams(
  params: ReadonlyMap<string, string> | null,
): ReadonlyMap<string, string> | null {
  const plain = (v: string): boolean => v !== '' && !v.includes(';') && !v.includes('\\')
  return params !== null && [...params.values()].every(plain) ? params : null
}

/** One multipart part's field name, or null when the part is not ONE plain text field (see {@link multipartPlane}). */
function multipartFieldName(part: MultipartPart): string | null {
  let name: string | null = null
  let typed = false
  for (const line of part.rawHeaders.split('\r\n')) {
    const colon = line.indexOf(':')
    if (colon <= 0) return null
    const header = line.slice(0, colon).trim().toLowerCase()
    const value = strictHeaderValue(line.slice(colon + 1))
    const params = plainParams(value.params)
    if (params === null) return null
    if (header === 'content-type') {
      const charsetOnly = [...params.keys()].every(k => k === 'charset')
      if (typed || value.item !== 'text/plain' || !charsetOnly) return null
      typed = true
    } else if (header === 'content-disposition') {
      if (name !== null || value.item !== 'form-data' || params.size !== 1) return null
      name = params.get('name') ?? null
      if (name === null) return null
    } else return null
  }
  // The shared decoder must read the same name: a spelling the two grammars read apart is ambiguous.
  return name === part.name ? name : null
}

/**
 * DJ6-S1: a `multipart/form-data` body (RFC 7578) as the `form` plane: one slot per part, keyed by its folded field
 * name, valued by its verbatim text. `unmodeled_envelope` on any part this grammar does not read exactly: a `filename`
 * (a file upload), a non-`text/plain` or nested multipart part, any other part header or parameter, a repeated field
 * name, an ambiguous or missing `boundary`, a preamble, an epilogue, or framing {@link strictMultipartEnvelope} refuses.
 */
function multipartPlane(body: string, declared: string, sink: Sink): PlaneResult {
  const boundary = plainParams(strictHeaderValue(declared).params)?.get('boundary')
  const env = boundary === undefined ? null : strictMultipartEnvelope(boundary, body)
  if (env === null || env.parts.length === 0 || env.preamble !== '')
    return gapOf('unmodeled_envelope')
  if (env.epilogue !== '' && env.epilogue !== '\r\n') return gapOf('unmodeled_envelope')
  const seen = new Set<string>()
  for (const part of env.parts) {
    const foldedKey = multipartFieldName(part)?.toLowerCase()
    if (foldedKey === undefined || seen.has(foldedKey)) return gapOf('unmodeled_envelope')
    seen.add(foldedKey)
    sink.slots.push(slotOf({ plane: 'form', foldedKey }, part.rawBody))
    sink.incidental.push(foldedKey)
  }
  return OK
}

/**
 * DJ6-S1: an isolated selector token carrier: a whole query / form value that embeds a key as exactly ONE whole token
 * (`carriesToken`: `?q=ID 5`, `?ids=5`, never `?q=ID 55` or `?q=5 and 5`). Never a member of `slots`.
 */
export interface TokenSlot {
  readonly carrier: {
    readonly plane: 'query' | 'form'
    readonly foldedKey: string
    readonly token: true
  }
  /** The whole folded value that embeds the token. */
  readonly folded: string
}

/** The {@link TokenSlot}s of decoded `planes` embedding the folded `key` once (a value equal to `key` is a whole slot). */
export function selectorTokenSlots(
  planes: Extract<DecodedAddressPlanes, { readonly kind: 'decoded' }>,
  key: string,
): readonly TokenSlot[] {
  return planes.slots.flatMap(s => {
    const c = s.carrier
    if ((c.plane !== 'query' && c.plane !== 'form') || 'filterKey' in c || s.folded === key)
      return []
    return carriesToken(s.folded, key) && !carriesToken(s.folded, key, 2)
      ? [
          {
            carrier: { plane: c.plane, foldedKey: c.foldedKey, token: true as const },
            folded: s.folded,
          },
        ]
      : []
  })
}

/**
 * Decodes every address plane of one request. `isAddressHeader(lowerName)` selects the header plane (the caller drops
 * principal-credential and volatile transport headers); every selected header value becomes a slot.
 */
export function decodeAddressPlanes(
  req: AddressRequest,
  isAddressHeader: (lowerName: string) => boolean,
): DecodedAddressPlanes {
  const folded = req.headers
  if (folded.kind === 'duplicate_key') return { kind: 'undecidable', gap: 'duplicate_key' }
  if (req.target.includes('#')) return { kind: 'undecidable', gap: 'unmodeled_envelope' }
  const q = req.target.indexOf('?')
  const path = q < 0 ? req.target : req.target.slice(0, q)
  const query = q < 0 ? '' : req.target.slice(q + 1)
  if (query.includes('?')) return { kind: 'undecidable', gap: 'unmodeled_envelope' }
  const sink: Sink = { slots: [], incidental: [] }
  const querySink: Sink = { slots: [], incidental: [] }
  const steps: Array<() => PlaneResult> = [
    () => pathPlane(path, sink),
    () =>
      query === ''
        ? OK
        : paramPlane(parseDecodedQueryPlane(query, { caseFoldKeys: true }), 'query', querySink),
    () => bodyPlane(req, folded.entries, querySink, sink),
  ]
  for (const step of steps) {
    const r = step()
    if (r.kind === 'gap') return { kind: 'undecidable', gap: r.gap }
  }
  const headerValues: string[] = []
  for (const [name, value] of folded.entries) {
    if (!isAddressHeader(name)) continue
    sink.slots.push(slotOf({ plane: 'header', name }, value))
    headerValues.push(value)
  }
  const bodyText = typeof req.body === 'string' ? [req.body] : []
  return {
    kind: 'decoded',
    slots: [...querySink.slots, ...sink.slots],
    incidental: [...querySink.incidental, ...sink.incidental],
    rawPlanes: [req.target, ...bodyText, ...headerValues],
    readOnly: isReplaySafeReadMethod(req.method),
  }
}

/** DJ-BHW S1: the isolated map-key carrier types (`./key-address-planes.ts`); never members of {@link DecodedAddressPlanes}. */
export type {
  DecodedKeyAddressPlane,
  KeyAddressCarrier,
  KeyAddressSlot,
} from './key-address-planes.ts'

/**
 * DJ-BHW S1: the isolated map-key planes of one request (query and form / JSON body keys). The envelope reads as
 * {@link decodeAddressPlanes} does (a repeated header, a fragment or second `?`, a lossy or digest-only body, an
 * unmodeled media type is a gap); a body without `content-type` reads as JSON only when it is a JSON container.
 */
export function decodeKeyAddressSlots(req: AddressRequest): DecodedKeyAddressPlane {
  const gap = (g: AddressPlaneGap): DecodedKeyAddressPlane => ({
    slots: [],
    incidental: [],
    gap: g,
  })
  if (req.headers.kind === 'duplicate_key') return gap('duplicate_key')
  const q = req.target.indexOf('?')
  const query = q < 0 ? '' : req.target.slice(q + 1)
  if (req.target.includes('#') || query.includes('?')) return gap('unmodeled_envelope')
  const raw = req.body
  if (raw !== null && typeof raw !== 'string') return gap('unreadable_plane')
  if (raw === null || raw.trim() === '') return decodeKeyCarriers(query, { kind: 'none' })
  if (sealedBodyText(raw) === null) return gap('unreadable_plane')
  const declared = req.headers.entries.get('content-type')
  const media = declared === undefined ? undefined : trimLws(declared.split(';')[0]!).toLowerCase()
  const wire = media === undefined ? parseWireJsonText(raw) : null
  const body: KeyCarrierBody | null =
    media === 'application/json' || media?.endsWith('+json') === true
      ? { kind: 'json', text: raw }
      : media === 'application/x-www-form-urlencoded'
        ? { kind: 'form', text: raw }
        : wire !== null &&
            (wire.kind === 'duplicate_key' ||
              (wire.kind === 'unique' && typeof wire.value === 'object' && wire.value !== null))
          ? { kind: 'json', text: raw }
          : null
  return body === null ? gap('unmodeled_envelope') : decodeKeyCarriers(query, body)
}
