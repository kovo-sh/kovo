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
 *     a JSON numeral a double cannot carry, a walk past the registered JSON ceilings, or a pre-parsed-only body;
 *   - `unmodeled_envelope`: a body media type, path shape (dot / empty / matrix segment, encoded separator) or request
 *     target (fragment, second `?`, non-origin form) the grammar does not model, or a body with no `content-type` that
 *     is not a complete JSON object / array (OB-W2A prep 6: an undeclared JSON container reads as JSON).
 * C106: a query value spelling ONE syntactic `key:scalar` filter term (`query-filter-term.ts`) adds a second query slot
 * for its scalar (`filterKey` = the term's folded key) beside the whole-value slot, so the scalar is an exact slot that still
 * shares its plane with the value embedding it. The response side ({@link responseUriSlot}, {@link htmlAttrAddressSlots})
 * reads `Location`-style URI references and HTML start-tag attribute values for first sight.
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
import { parseQueryFilterTerm } from '../../protocol/query-filter-term.ts'
import { collectJsonLeavesBounded, KERNEL_JSON_WALK_MAX_DEPTH } from './bounded-json-walk.ts'
import { decodeHtmlAttrPlane } from './html-attr-planes.ts'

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
   * `json_literal`: a JSON body boolean, `null`, or empty object / array, `exact` its JSON text (`true`, `null`, `{}`).
   */
  readonly valueType: 'text' | 'json_string' | 'json_number' | 'json_literal'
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

function jsonLeaves(root: unknown, sink: Sink): PlaneResult {
  const leaves = collectJsonLeavesBounded(literalLeaves(root, 0))
  if (leaves.kind === 'exhausted') return gapOf('unreadable_plane')
  for (const leaf of leaves.value) {
    // Every terminal is a tagged string: anything else is a reading this grammar does not know (fail closed).
    const read = typeof leaf.value === 'string' ? readBodyLeaf(leaf.value) : null
    if (read === null) return gapOf('unreadable_plane')
    const carrier: AddressCarrier = { plane: 'body_json', slotPath: leaf.path, listed: leaf.listed }
    sink.slots.push(jsonLeafSlot(carrier, read))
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
  const declared = headers.get('content-type')
  if (declared === undefined) return undeclaredBodyPlane(body, sink)
  const media = declared.split(';')[0]!.trim().toLowerCase()
  if (media === 'application/json' || media.endsWith('+json')) return jsonBodyPlane(body, sink)
  if (media !== 'application/x-www-form-urlencoded') return gapOf('unmodeled_envelope')
  const form = paramPlane(
    parseDecodedFormUrlEncodedPlane(body, { caseFoldKeys: true }),
    'form',
    sink,
  )
  if (form.kind === 'gap') return form
  // A form field shadowing a query key is parameter pollution across planes: two readers can disagree.
  const queryKeys = new Set(
    query.slots.flatMap(s => (s.carrier.plane === 'query' ? [s.carrier.foldedKey] : [])),
  )
  return sink.slots.some(s => s.carrier.plane === 'form' && queryKeys.has(s.carrier.foldedKey))
    ? gapOf('duplicate_key')
    : OK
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
