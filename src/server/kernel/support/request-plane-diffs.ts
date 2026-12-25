/**
 * Pure request-plane value diffs shared by the one control / readback pairing primitive (`evidence-binding.ts`
 * `sameTargetExceptValue`): RFC 3986 unreserved-escape folding, key-sorted query / urlencoded pairs, and scalar JSON
 * leaf diffs over one shape (exact wire numerals, masked leaves never equal).
 *
 * Arm-identity W1 R3 Part B (c60-8c7ee98750) also keeps here the ONE body / argument relation of a denied control to its
 * probe (`evidence-binding.ts` `sameTargetExceptValue` `denied_control` / `csrf_valid_control`). A body field or a decoded
 * argument can select another object behind one route, so a denied control's refusal proves nothing about the probe's
 * own request unless the control re-sends it: every probe key, value and array element, and nothing added. Credential
 * custody never relaxes it (an anonymous or credential-free control swapping `{"org":"org-a"}` for `{"org":"org-b"}`
 * is refused for another object, not for its missing credential), and a body with no single field reading (mixed JSON
 * / urlencoded encodings, multipart, text, malformed or cut JSON) never binds unless byte-identical; only the CSRF
 * relations read a urlencoded probe beside a flat scalar JSON control pair by pair ({@link JsonFieldReading}), or two
 * text-only `multipart/form-data` envelopes field by field ({@link multipartCsrfBinds}).
 *
 * Every widening is named by the calling oracle ({@link DeniedControlBody}): `factor_added` (a step-up wrong-factor
 * control and its anonymous replay: the probe's body plus exactly the host-attested factor field(s),
 * `stepUpFactorTwinOf`), `one_leaf_caller_bound` / `shape_caller_bound` (twins whose differing leaves the oracle binds
 * itself: a rotated password, a redemption's client and secret), `not_credited` (a login-stage unauth body) and
 * `canary_leaves` (a CSRF unauth control writing its own value in the probe's canary slots). Pure and synchronous.
 */
import { hasMediaType } from '../../core/http/header-read.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
  type WireJson,
} from '../../core/json/wire-json.ts'
import { decodeMultipartEnvelope } from '../../protocol/operation-ir.ts'
import { isObservedOperation, operationsAgree, requestOperation } from './observed-operation.ts'
import { isMaskedWireValue, type HeaderPlane } from './request-credentials.ts'

/** R3-05: decodes only `%XX` escapes of RFC 3986 unreserved chars (equal in every decoder); `+` stays raw (never `%20`). */
export function foldUnreservedEscapes(s: string): string {
  let out = ''
  for (let i = 0; i < s.length; i++) {
    const hex = s[i] === '%' ? s.slice(i + 1, i + 3) : ''
    const ch = hex.length === 2 ? String.fromCharCode(Number(`0x${hex}`)) : ''
    const alnum = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
    if (ch && (alnum || '-._~'.includes(ch))) {
      out += ch
      i += 2
    } else out += s[i]
  }
  return out
}

/**
 * `key=value` pairs of a query / urlencoded body stably sorted by key (repeated keys keep their wire order). Only
 * unreserved escapes fold ({@link foldUnreservedEscapes}): `+` vs `%20` read differently across servers, never equal.
 */
export function sortedPairs(text: string): (readonly [string, string])[] {
  const pairs = text.split('&').map(raw => {
    const seg = foldUnreservedEscapes(raw)
    const eq = seg.indexOf('=')
    return eq < 0 ? ([seg, ''] as const) : ([seg.slice(0, eq), seg.slice(eq)] as const)
  })
  return pairs.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
}

/** The request-target's query pairs (`[]` when it carries no `?`). */
export function sortedQuery(pathAndQuery: string): (readonly [string, string])[] {
  const at = pathAndQuery.indexOf('?')
  return at < 0 ? [] : sortedPairs(pathAndQuery.slice(at + 1))
}

/** Differing values of two key-aligned pair lists (`null` = a key or arity differs: another request). */
export function pairValueDiffs(
  a: readonly (readonly [string, string])[],
  b: readonly (readonly [string, string])[],
): number | null {
  if (a.length !== b.length) return null
  let diffs = 0
  for (let i = 0; i < a.length; i++) {
    if (a[i]![0] !== b[i]![0]) return null
    if (a[i]![1] !== b[i]![1]) diffs += 1
  }
  return diffs
}

const isJsonContainer = (v: unknown): v is object => typeof v === 'object' && v !== null

/** RFC 6901 pointer token of one object key / array index (`parseWireJsonText`'s `exactNumerals` keys). */
const pointerToken = (k: string): string => `/${k.replaceAll('~', '~0').replaceAll('/', '~1')}`

/** No exact-numeral side table: every number leaf is exactly its double (a decoded record, never wire text). */
const NO_EXACT_NUMERALS: ReadonlyMap<string, string> = new Map()

/**
 * Differing scalar leaves of two JSON values of one shape (`null` = keys, arity or container shape differ, or a leaf is
 * masked). c60-80c664c601: a numeral the IEEE-754 double cannot carry (`9007199254740993`) compares by its exact wire
 * text from `exactNumerals` (JSON pointer -> verbatim numeral), never as the double it rounds to.
 */
export function jsonLeafDiffs(
  a: unknown,
  b: unknown,
  exactA: ReadonlyMap<string, string> = NO_EXACT_NUMERALS,
  exactB: ReadonlyMap<string, string> = NO_EXACT_NUMERALS,
): number | null {
  const walk = leafWalk(a, b, exactA, exactB, 'same_keys')
  return walk === null || walk.masked ? null : walk.diffs.length
}

/**
 * One scalar-leaf walk of `x` against `y` at the same RFC 6901 paths: `same_keys` (one key set, arity and container
 * kind at every step) or `y_may_add` (`y` carries every key path of `x` and may add object keys, never array
 * elements). `diffs` keys each differing leaf by its two readings (`[x, y]`; an exact wire numeral never reads as the
 * double it rounds to); `masked` = some compared leaf is a masked / redacted placeholder (it hides the wire value);
 * `null` = the shapes differ.
 */
function leafWalk(
  x0: unknown,
  y0: unknown,
  exactX: ReadonlyMap<string, string>,
  exactY: ReadonlyMap<string, string>,
  keys: 'same_keys' | 'y_may_add',
): { readonly diffs: readonly string[]; readonly masked: boolean } | null {
  const stack: [unknown, unknown, string][] = [[x0, y0, '']]
  const diffs: string[] = []
  let masked = false
  while (stack.length > 0) {
    const [x, y, at] = stack.pop()!
    if (!isJsonContainer(x) || !isJsonContainer(y)) {
      if (isJsonContainer(x) || isJsonContainer(y)) return null
      if ([x, y].some(v => typeof v === 'string' && isMaskedWireValue(v))) masked = true
      const [ex, ey] = [exactX.get(at), exactY.get(at)]
      if (x !== y || ex !== ey) diffs.push(JSON.stringify([leafReading(x, ex), leafReading(y, ey)]))
      continue
    }
    if (Array.isArray(x) !== Array.isArray(y)) return null
    const kx = Object.keys(x)
    if (keys === 'same_keys') {
      const ky = Object.keys(y).sort()
      if (kx.length !== ky.length || [...kx].sort().some((k, i) => k !== ky[i])) return null
    } else if (Array.isArray(y) && y.length !== (x as readonly unknown[]).length) return null
    for (const k of kx) {
      if (!Object.hasOwn(y, k)) return null
      const [xv, yv] = [(x as Record<string, unknown>)[k], (y as Record<string, unknown>)[k]]
      stack.push([xv, yv, at + pointerToken(k)])
    }
  }
  return { diffs, masked }
}

/** One scalar leaf's reading: its exact wire numeral (`#`) or its JSON text (`=`), never equal across the two. */
const leafReading = (v: unknown, exact: string | undefined): string =>
  exact === undefined ? `=${JSON.stringify(v)}` : `#${exact}`

/**
 * systemic-26480daf7e: `outer` carries every key path of `inner` (one reading each) with the same container kind at
 * every step; `outer` may add object keys (the accepted CSRF control's own anti-forgery body field), never array
 * elements (c60-8c7ee98750: every array keeps `inner`'s arity, so no second object id rides a list). A denied control
 * binds the probe's body exactly instead ({@link deniedBodyBinds}). `values: 'equal'` also binds every `inner` scalar
 * leaf to `outer`'s exactly (exact wire numerals from `exactOuter` / `exactInner`; a masked leaf equals nothing);
 * `'free'` leaves them free. A container where `inner` holds a scalar (or the reverse) or a missing key never covers.
 */
export function jsonShapeCovers(
  outer: unknown,
  inner: unknown,
  values: 'equal' | 'free',
  exactOuter: ReadonlyMap<string, string> = NO_EXACT_NUMERALS,
  exactInner: ReadonlyMap<string, string> = NO_EXACT_NUMERALS,
): boolean {
  const walk = leafWalk(inner, outer, exactInner, exactOuter, 'y_may_add')
  if (walk === null) return false
  return values === 'free' || (!walk.masked && walk.diffs.length === 0)
}

/**
 * Every pair of `inner` appears in `outer` at least as often (repeated keys count): by key alone (`values: 'free'`) or
 * by exact `key=value` (`'equal'`; a masked value equals nothing).
 */
export function pairKeysCover(
  outer: readonly (readonly [string, string])[],
  inner: readonly (readonly [string, string])[],
  values: 'equal' | 'free',
): boolean {
  if (values === 'equal' && [...outer, ...inner].some(([, v]) => isMaskedWireValue(v))) return false
  const keyOf = ([k, v]: readonly [string, string]): string => (values === 'equal' ? `${k}${v}` : k)
  const counts = new Map<string, number>()
  for (const p of outer) counts.set(keyOf(p), (counts.get(keyOf(p)) ?? 0) + 1)
  for (const p of inner) {
    const left = counts.get(keyOf(p)) ?? 0
    if (left === 0) return false
    counts.set(keyOf(p), left - 1)
  }
  return true
}

// ---- The denied-control body / argument relation (c60-8c7ee98750) ----

/** How a `denied_control`'s body and decoded arguments relate to the probe's (module doc). */
export type DeniedControlBody =
  /** Every probe body key, value and array element, nothing added (the default denied control). */
  | { readonly kind: 'equal' }
  /**
   * The probe's body plus only (any of) these host-attested factor fields (RFC 6901 pointers through object keys to a
   * scalar leaf), which the probe omits or fills with its own scalar factor value (an empty factor): a step-up
   * wrong-factor control, or its anonymous replay. Every other key, value and element binds by value.
   */
  | { readonly kind: 'factor_added'; readonly fields: readonly string[] }
  /** Same keys and shape; at most one leaf value differs, and the calling oracle binds that value itself. */
  | { readonly kind: 'one_leaf_caller_bound' }
  /**
   * Same keys, arity and containers; every leaf value is the calling oracle's to bind (a leaked-credential redemption's
   * own-client / wrong-secret twins differ in the client and secret leaves the oracle binds through its custody checks).
   */
  | { readonly kind: 'shape_caller_bound' }
  /**
   * The calling oracle credits nothing to this control's body (a login-stage step-up unauth control: every arm is
   * sessionless, so its refusal proves no missing credential; the attested wrong-factor twin, the enrollment witness
   * and the host-attested jar transition carry the proof). Its target, headers and identity still bind.
   */
  | { readonly kind: 'not_credited' }
  /**
   * Same keys and shape; a leaf may differ only where the probe's value is exactly the host-minted `canary` (a CSRF
   * unauth control writes its own value in the probe's canary slots; the oracle refuses a control carrying the canary).
   * `replayOf` is the raw request body of the accepted control this one may replay anonymously (`null` = none): a key
   * or form pair the probe omits binds only when that body carries it with the identical value (a body-carried
   * anti-forgery field the host's anonymous replay keeps), never any other addition.
   */
  | { readonly kind: 'canary_leaves'; readonly canary: string; readonly replayOf: string | null }

/** {@link DeniedControlBody}, or the accepted same-origin CSRF control (keys and arity bound, values free). */
export type DeniedBodyRelation = DeniedControlBody | { readonly kind: 'csrf_valid' }

/** A relation that reads the bodies (every one but `not_credited`). */
type ReadBodyRelation = Exclude<DeniedBodyRelation, { readonly kind: 'not_credited' }>

export const DENIED_BODY_EQUAL: DeniedControlBody = Object.freeze({ kind: 'equal' })

/** The request planes this relation reads (`null` = unobserved; a `null` body is the caller's operation verdict). */
interface BodyPlanes {
  readonly origin: string | null
  readonly method: string | null
  readonly pathAndQuery: string | null
  readonly headers: HeaderPlane | null
  readonly body: string | null
}

const declaresForm = (p: BodyPlanes): boolean =>
  p.headers !== null && hasMediaType(p.headers.requestHeaders, 'application/x-www-form-urlencoded')

const operationOf = (p: BodyPlanes) =>
  p.method === null || p.pathAndQuery === null || p.headers === null
    ? null
    : requestOperation({
        origin: p.origin ?? '',
        method: p.method,
        pathAndQuery: p.pathAndQuery,
        requestHeaders: p.headers.requestHeaders,
        requestBody: p.body ?? undefined,
      })

/** Differing leaves within `relation`'s budget (`equal`: none; `one_leaf_caller_bound`: at most one). */
const withinLeafBudget = (
  diffs: number | null,
  relation: Extract<ReadBodyRelation, { readonly kind: 'equal' | 'one_leaf_caller_bound' }>,
): boolean => diffs !== null && diffs <= (relation.kind === 'one_leaf_caller_bound' ? 1 : 0)

/**
 * `probe` and `control` share one JSON shape (keys, arity, container kinds) and every leaf is equal (exact numerals) or
 * one whose probe value is exactly `canary`; a masked leaf equals nothing.
 */
function differsOnlyAtCanary(
  probe: unknown,
  control: unknown,
  canary: string,
  exactP: ReadonlyMap<string, string>,
  exactC: ReadonlyMap<string, string>,
): boolean {
  const stack: [unknown, unknown, string][] = [[probe, control, '']]
  while (stack.length > 0) {
    const [p, c, at] = stack.pop()!
    const [pc, cc] = [typeof p === 'object' && p !== null, typeof c === 'object' && c !== null]
    if (!pc || !cc) {
      if (pc || cc) return false
      if ([p, c].some(v => typeof v === 'string' && isMaskedWireValue(v))) return false
      if ((p !== c || exactP.get(at) !== exactC.get(at)) && p !== canary) return false
      continue
    }
    if (Array.isArray(p) !== Array.isArray(c)) return false
    const [kp, kc] = [Object.keys(p as object).sort(), Object.keys(c as object).sort()]
    if (kp.length !== kc.length || kp.some((k, i) => k !== kc[i])) return false
    for (const k of kp)
      stack.push([
        (p as Record<string, unknown>)[k],
        (c as Record<string, unknown>)[k],
        `${at}/${escapePointerToken(k)}`,
      ])
  }
  return true
}

/**
 * c60-96d53360f6 G3 / c60-8c7ee98750: a denied control runs the probe's decoded operation over the probe's own body.
 * REST binds its body fields ({@link restBodyBinds}). A body- or carrier-addressed operation (GraphQL, tRPC, JSON-RPC)
 * binds its canonical arguments by value (`equal`: none differs; an added, dropped, renamed, swapped or masked argument
 * never binds), its raw JSON body minus the attested factor fields (`factor_added`), or its argument shape alone (the
 * accepted CSRF control writes its own value beside the probe's canary). An unobserved body or undecoded / other
 * operation on either side is the caller's own decoded-operation verdict (every caller binds `armOperation`).
 *
 * c60-1aea7042f6: the decoded arguments never carry the whole wire body (a GraphQL inline literal, `operationName` or
 * selection set, a JSON-RPC `id`, a numeral past 2^53 read as its double), so the raw body also binds under the same
 * relation ({@link restBodyBinds}, exact wire numerals), and a relation that frees leaf values frees only the leaves
 * the decoded arguments themselves vary ({@link wireDiffsAreArguments}).
 */
export function deniedBodyBinds(
  probe: BodyPlanes,
  control: BodyPlanes,
  relation: DeniedBodyRelation,
): boolean {
  if (probe.body === null || control.body === null || relation.kind === 'not_credited') return true
  const [a, b] = [operationOf(probe), operationOf(control)]
  if (a?.transport === 'rest' && b?.transport === 'rest')
    return restBodyBinds(probe, control, relation)
  if (!isObservedOperation(a) || !isObservedOperation(b) || !operationsAgree(a, b)) return true
  switch (relation.kind) {
    case 'factor_added':
      return probe.body === control.body || restBodyBinds(probe, control, relation)
    case 'canary_leaves':
      return (
        differsOnlyAtCanary(a.args, b.args, relation.canary, NO_NUMERALS, NO_NUMERALS) &&
        restBodyBinds(probe, control, relation)
      )
    case 'equal':
      return jsonLeafDiffs(a.args, b.args) === 0 && restBodyBinds(probe, control, relation)
    case 'one_leaf_caller_bound':
    case 'csrf_valid':
    case 'shape_caller_bound': {
      const args = leafWalk(a.args, b.args, NO_NUMERALS, NO_NUMERALS, 'same_keys')
      if (args === null || args.masked) return false
      if (relation.kind === 'one_leaf_caller_bound' && args.diffs.length > 1) return false
      return (
        restBodyBinds(probe, control, relation) && wireDiffsAreArguments(probe, control, args.diffs)
      )
    }
    default:
      return assertNeverRelation(relation)
  }
}

const NO_NUMERALS: ReadonlyMap<string, string> = new Map()

/**
 * c60-1aea7042f6: every raw body leaf where the control differs from the probe is one differing decoded argument
 * (`argDiffs`, multiset by both readings), so no wire leaf outside the arguments (a GraphQL `query` / `operationName`,
 * a JSON-RPC `id`, an exact numeral) ever spends a freed or caller-bound leaf. A leaf packing several arguments (a
 * JSON-text `variables`) is no argument reading. Equal text binds; two bodies that are not both unique JSON, a masked
 * leaf, or a probe key path the control lacks never bind.
 */
function wireDiffsAreArguments(
  probe: BodyPlanes,
  control: BodyPlanes,
  argDiffs: readonly string[],
): boolean {
  if (probe.body === control.body) return true
  const [jp, jc] = [parseWireJsonText(probe.body!), parseWireJsonText(control.body!)]
  if (jp.kind !== 'unique' || jc.kind !== 'unique') return false
  const wire = leafWalk(jp.value, jc.value, jp.exactNumerals, jc.exactNumerals, 'y_may_add')
  if (wire === null || wire.masked) return false
  const left = new Map<string, number>()
  for (const d of argDiffs) left.set(d, (left.get(d) ?? 0) + 1)
  for (const d of wire.diffs) {
    const n = left.get(d) ?? 0
    if (n === 0) return false
    left.set(d, n - 1)
  }
  return true
}

/**
 * systemic-26480daf7e / c60-8c7ee98750: a REST denied control's body under `relation`. Equal text binds; empty binds
 * only empty; two unique JSON bodies relate leaf by leaf ({@link jsonBodiesRelate}); two bodies both unparsed as JSON
 * relate as urlencoded pairs only when BOTH sealed `content-type`s declare it; a repeated JSON key, a masked body, or
 * any other reading (mixed encodings, multipart, text, malformed or budget-cut JSON) never binds.
 */
function restBodyBinds(
  probe: BodyPlanes,
  control: BodyPlanes,
  relation: ReadBodyRelation,
): boolean {
  const [a, b] = [probe.body!, control.body!]
  const [ja, jb] = [parseWireJsonText(a), parseWireJsonText(b)]
  const bothJson = ja.kind === 'unique' && jb.kind === 'unique'
  const csrf = relation.kind === 'csrf_valid' || relation.kind === 'canary_leaves'
  // Two JSON texts read as JSON whatever type they declare; any other body beside a declared multipart is its envelope.
  if (csrf && !bothJson && (declaresMultipart(probe) || declaresMultipart(control)))
    return multipartCsrfBinds(probe, control, relation)
  if (isMaskedWireValue(a) || isMaskedWireValue(b)) return false
  if (a === b) return true
  if (relation.kind === 'factor_added' && a === '' && b !== '')
    return bodylessProbeFactorBinds(control, relation)
  if (a === '' || b === '') return false
  if (bothJson) return jsonBodiesRelate(ja, jb, relation)
  if (csrf) {
    // A CSRF probe is a cross-site form (a CORS simple request) beside the app's own JSON write and its anonymous
    // replay: one flat field reading each (a urlencoded body, or a flat scalar JSON object) relates pair by pair.
    const leaves: JsonFieldReading = relation.kind === 'csrf_valid' ? 'keys_only' : 'form_text'
    const [pa, pb] = [fieldPairsOf(probe, ja, leaves), fieldPairsOf(control, jb, leaves)]
    return pa !== null && pb !== null && formBodiesRelate(pa, pb, relation)
  }
  if (ja.kind !== 'invalid_or_truncated' || jb.kind !== 'invalid_or_truncated') return false
  if (!declaresForm(probe) || !declaresForm(control)) return false
  return formBodiesRelate(sortedPairs(a), sortedPairs(b), relation)
}

/** One plain text field of a {@link TextMultipart}: its decoded name, its value and its verbatim part text. */
interface TextPart {
  readonly name: string
  readonly value: string
  readonly raw: string
}
interface TextMultipart {
  readonly parts: readonly TextPart[]
  readonly epilogue: string
}

/** RFC 7578 §4.4: the types a part's text reads under as plain UTF-8 text (an absent type is `text/plain`), as clients write them. */
const PLAIN_TEXT_PART_TYPES: readonly string[] = [
  'text/plain',
  'text/plain;charset=utf-8',
  'text/plain; charset=utf-8',
]
/** RFC 2046 §5.1.1 boundary characters that are also RFC 2045 token characters: one reading quoted or bare. */
const BOUNDARY_CHARS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'+_-."

/**
 * The envelope's `Content-Type` spells `boundary` the one way every parser reads: no other or empty parameter, no space
 * around `=`, and an RFC 2046 boundary (at most 70 characters). A strict parser reads no form at all under any other.
 */
const canonicalFormType = (contentType: string, boundary: string): boolean => {
  const at = contentType.indexOf(';')
  const param = contentType.slice(at + 1)
  const spelled = [`boundary=${boundary}`, `boundary="${boundary}"`]
  return (
    contentType.slice(0, at).toLowerCase() === 'multipart/form-data' &&
    spelled.some(x => param === x || param === ` ${x}`) &&
    boundary.length <= 70 &&
    [...boundary].every(c => BOUNDARY_CHARS.includes(c))
  )
}

/** The parts of `m` framed as RFC 2046 writes them under the one delimiter `line`: CRLF everywhere, no padding, no preamble. */
const framedUnder = (line: string, m: TextMultipart): string =>
  `${m.parts.map(x => `${line}\r\n${x.raw}\r\n`).join('')}${line}--${m.epilogue}`

/**
 * A part's header block is exactly the disposition naming `name` as RFC 7578 writes it, plus at most one plain text
 * `Content-Type` line, CRLF between them. The shared decoder also reads an unquoted or spaced `name`, an empty parameter
 * or padding, where a strict parser errors and drops the part.
 */
const canonicalPartHeaders = (rawHeaders: string, name: string): boolean => {
  const lines = rawHeaders.split('\r\n')
  return (
    lines.length <= 2 &&
    !name.includes('\r') &&
    lines.every(line => {
      const at = line.indexOf(': ')
      const [header, value] = [line.slice(0, Math.max(at, 0)).toLowerCase(), line.slice(at + 2)]
      return header === 'content-disposition'
        ? value === `form-data; name="${name}"`
        : header === 'content-type' && PLAIN_TEXT_PART_TYPES.includes(value.toLowerCase())
    })
  )
}

/**
 * V6C-N2: THE one field reading of a `multipart/form-data` body, over the shared RFC 2046 codec: every part a named
 * plain text field, in wire order (a repeated name keeps every copy; the caller decides). `null` = more than one
 * reading or an unread part: a boundary the `Content-Type` does not itself declare, an unclosed envelope, text outside
 * the parts, a nameless, file, non-text or otherwise-headed part, an escaped part header (parsers unescape differently),
 * a value that spells the delimiter, or any framing byte that is not canonical: the shared decoder also accepts a bare LF
 * or padding on each delimiter line, where a strict parser reads other fields, so the body must equal its parts re-framed,
 * and each part's header lines and the envelope's own `Content-Type` must be canonical too.
 */
export function textMultipartOf(contentType: string, body: string): TextMultipart | null {
  if (!hasMediaType({ 'content-type': contentType }, 'multipart/form-data')) return null
  const env = decodeMultipartEnvelope(contentType, body)
  if (env === null || env.boundarySource !== 'header') return null
  if (!canonicalFormType(contentType, env.boundary)) return null
  if (env.epilogue !== '' && env.epilogue !== '\r\n') return null
  const parts: TextPart[] = []
  for (const p of env.parts) {
    if (p.name === null || p.rawHeaders.includes('\\')) return null
    if (!canonicalPartHeaders(p.rawHeaders, p.name)) return null
    if (p.headerSeparator !== '\r\n\r\n' || p.rawBody.includes(`--${env.boundary}`)) return null
    const raw = `${p.rawHeaders}${p.headerSeparator}${p.rawBody}`
    parts.push({ name: p.name, value: p.rawBody, raw })
  }
  const read: TextMultipart = { parts, epilogue: env.epilogue }
  return parts.length > 0 && body === framedUnder(`--${env.boundary}`, read) ? read : null
}

/** Every recorded `Content-Type` value of the plane (a repeated header keeps each copy). */
const contentTypesOf = (p: BodyPlanes): readonly string[] =>
  Object.entries(p.headers?.requestHeaders ?? {})
    .filter(([k]) => k.trim().toLowerCase() === 'content-type')
    .map(([, v]) => v)
const declaresMultipart = (p: BodyPlanes): boolean =>
  contentTypesOf(p).some(v => hasMediaType({ 'content-type': v }, 'multipart/form-data'))

/**
 * V6C-N2: a CSRF control and its probe as two multipart forms. Both sides must read as one text-only envelope under
 * their own single declared boundary (another encoding on either side is another request); the boundaries themselves are
 * random per send and never compared. The accepted control covers every probe field name (`csrf_valid`); the unauth
 * control repeats every non-canary field by exact value and adds none, unless it is the accepted control re-sent
 * verbatim ({@link replaysVerbatim}), whose own extra fields (the anti-forgery part) it keeps.
 */
function multipartCsrfBinds(
  probe: BodyPlanes,
  control: BodyPlanes,
  relation: Extract<ReadBodyRelation, { readonly kind: 'csrf_valid' | 'canary_leaves' }>,
): boolean {
  const [p, c] = [probe, control].map(x => {
    const types = contentTypesOf(x)
    return types.length === 1 ? textMultipartOf(types[0]!, x.body!) : null
  })
  if (!p || !c) return false
  if ([...p.parts, ...c.parts].some(x => [x.name, x.value].some(isMaskedWireValue))) return false
  const [pp, cp] = [multipartPairs(p), multipartPairs(c)]
  if (relation.kind === 'csrf_valid') return pairKeysCover(cp, pp, 'free')
  const names = new Set(p.parts.map(x => x.name))
  const replay = relation.replayOf !== null && replaysVerbatim(c, relation.replayOf)
  const kept = replay ? cp.filter(([k]) => names.has(k)) : cp
  return pairsDifferOnlyAtCanary(pp, kept, relation.canary)
}

/** The envelope's fields as {@link sortedPairs} aligns them (key-sorted, wire order kept, value led by `=`). */
const multipartPairs = (m: TextMultipart): Pairs =>
  m.parts
    .map(x => [x.name, `=${x.value}`] as const)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))

/**
 * `source` is exactly `m`'s parts, in order and byte for byte, framed under one other delimiter line. The parts come
 * only from `m`'s own declared boundary: `source` is compared whole, never decoded by a boundary its body suggests.
 */
function replaysVerbatim(m: TextMultipart, source: string): boolean {
  const line = source.slice(0, Math.max(source.indexOf('\r\n'), 0))
  if (!line.startsWith('--') || line.length < 3 || m.parts.some(x => x.raw.includes(line)))
    return false
  return source === framedUnder(line, m)
}

/**
 * recall-f8b85e7df6: a bodyless probe sends no field, so its `factor_added` control binds only when it carries nothing
 * but the attested factor fields: a unique JSON body relates exactly as against a `{}` probe (an empty object after the
 * scalar factor leaves are cut; a nested remnant, array or scalar body never binds), and a urlencoded body its sealed
 * `content-type` declares relates against no pairs. Every other reading (masked, multipart, text, cut JSON) never binds.
 */
function bodylessProbeFactorBinds(
  control: BodyPlanes,
  relation: Extract<ReadBodyRelation, { readonly kind: 'factor_added' }>,
): boolean {
  const json = parseWireJsonText(control.body!)
  if (json.kind === 'unique') {
    const none: UniqueJson = { kind: 'unique', value: {}, exactNumerals: new Map(), rawText: '{}' }
    return jsonBodiesRelate(none, json, relation)
  }
  if (json.kind !== 'invalid_or_truncated' || !declaresForm(control)) return false
  return formBodiesRelate([], sortedPairs(control.body!), relation)
}

/**
 * The body's one flat field reading as sorted urlencoded pairs: a body its sealed `content-type` declares urlencoded
 * that is no JSON, or an undeclared flat JSON object of scalar leaves read by `leaves` (percent-encoded `key=value`
 * pairs); `null` = any other reading (nested JSON, a JSON text declared urlencoded, multipart, text, malformed or cut
 * JSON).
 */
function fieldPairsOf(p: BodyPlanes, json: WireJson, leaves: JsonFieldReading): Pairs | null {
  const form = declaresForm(p)
  if (json.kind === 'invalid_or_truncated') return form ? sortedPairs(p.body!) : null
  return form || json.kind !== 'unique' ? null : jsonFieldPairs(json, leaves)
}

/**
 * recall-5fc3893cf9: how a flat JSON object's scalar leaves read as form fields. `keys_only` (`csrf_valid`: keys and
 * arity bind, values are free): every scalar leaf (string, number, `true` / `false` / `null`) is one field, so the
 * verdict never turns on a free leaf's JSON type. `form_text` (`canary_leaves`: values bind pair by pair against
 * urlencoded text): a string by its decoded text, a number by its verbatim wire numeral (`1.0` never reads as `1`); a
 * `true` / `false` / `null` literal has no form text reading (a form decoder reads `false` as a non-empty string), so it
 * never binds.
 */
type JsonFieldReading = 'keys_only' | 'form_text'

/** A flat JSON object of scalar leaves as sorted urlencoded pairs (`null` = nested, unread by `leaves`, or no object). */
function jsonFieldPairs(json: UniqueJson, leaves: JsonFieldReading): Pairs | null {
  const spelled = spelledJsonReading(json)
  if (!isPlainObject(spelled)) return null
  const fields: string[] = []
  for (const [k, v] of Object.entries(spelled)) {
    const text = fieldTextOf(v, leaves)
    if (text === null) return null
    fields.push(`${encodeURIComponent(k)}=${encodeURIComponent(text)}`)
  }
  return fields.length === 0 ? null : sortedPairs(fields.join('&'))
}

/** One spelled scalar leaf's form text under `leaves` (`null` = a container, or a literal `form_text` cannot read). */
function fieldTextOf(v: unknown, leaves: JsonFieldReading): string | null {
  if (typeof v === 'string') return readSpelledLeaf(v)?.spelling ?? null
  if (typeof v === 'boolean' || v === null) return leaves === 'keys_only' ? String(v) : null
  return null
}

type UniqueJson = Extract<WireJson, { readonly kind: 'unique' }>

function jsonBodiesRelate(
  probe: UniqueJson,
  control: UniqueJson,
  relation: ReadBodyRelation,
): boolean {
  switch (relation.kind) {
    case 'csrf_valid':
      return jsonShapeCovers(control.value, probe.value, 'free')
    case 'shape_caller_bound':
      return jsonLeafDiffs(probe.value, control.value) !== null
    case 'factor_added': {
      const stripped = withoutFactorFields(control.value, probe.value, relation.fields)
      return (
        stripped !== null &&
        jsonLeafDiffs(
          stripped.probe,
          stripped.control,
          probe.exactNumerals,
          control.exactNumerals,
        ) === 0
      )
    }
    case 'canary_leaves': {
      const src = relation.replayOf === null ? null : parseWireJsonText(relation.replayOf)
      const ctrl =
        src?.kind === 'unique'
          ? withoutReplayedAdditions(control.value, probe.value, src.value)
          : control.value
      return differsOnlyAtCanary(
        probe.value,
        ctrl,
        relation.canary,
        probe.exactNumerals,
        control.exactNumerals,
      )
    }
    case 'equal':
    case 'one_leaf_caller_bound':
      return withinLeafBudget(
        jsonLeafDiffs(probe.value, control.value, probe.exactNumerals, control.exactNumerals),
        relation,
      )
    default:
      return assertNeverRelation(relation)
  }
}

type Pairs = readonly (readonly [string, string])[]

function formBodiesRelate(probe: Pairs, control: Pairs, relation: ReadBodyRelation): boolean {
  if (relation.kind === 'csrf_valid') return pairKeysCover(control, probe, 'free')
  if (relation.kind === 'shape_caller_bound') return pairValueDiffs(probe, control) !== null
  if ([...probe, ...control].some(([, v]) => isMaskedWireValue(v))) return false
  if (relation.kind === 'canary_leaves') {
    const replayed = new Set(replayedPairs(relation.replayOf).map(([k, v]) => `${k}${v}`))
    const probeKeys = new Set(probe.map(([k]) => k))
    const kept = control.filter(([k, v]) => probeKeys.has(k) || !replayed.has(`${k}${v}`))
    return pairsDifferOnlyAtCanary(probe, kept, relation.canary)
  }
  if (relation.kind !== 'factor_added')
    return withinLeafBudget(pairValueDiffs(probe, control), relation)
  // The attested factor pair(s) the control carries: dropped from both sides (the probe omits them or sends its own).
  const factor = (k: string): boolean => relation.fields.includes(`/${escapePointerToken(k)}`)
  const sent = new Set(control.filter(([k]) => factor(k)).map(([k]) => k))
  const rest = (pairs: Pairs) => pairs.filter(([k]) => !sent.has(k))
  return pairValueDiffs(rest(probe), rest(control)) === 0
}

/** The replayed accepted control's field pairs (a flat scalar JSON body reads as its `form_text` urlencoded pairs). */
function replayedPairs(raw: string | null): Pairs {
  if (raw === null) return []
  const json = parseWireJsonText(raw)
  return json.kind === 'unique' ? (jsonFieldPairs(json, 'form_text') ?? []) : sortedPairs(raw)
}

/** Key-aligned pairs (`sortedPairs`: each value keeps its leading `=`) differing only where the probe's is the canary. */
function pairsDifferOnlyAtCanary(probe: Pairs, control: Pairs, canary: string): boolean {
  if (probe.length !== control.length) return false
  return probe.every(
    ([k, v], i) => control[i]![0] === k && (control[i]![1] === v || v === `=${canary}`),
  )
}

const escapePointerToken = (k: string): string => k.replaceAll('~', '~0').replaceAll('/', '~1')

/** RFC 6901 tokens of a pointer (`null` = not a pointer: no leading `/`, or an empty pointer). */
function pointerTokens(pointer: string): readonly string[] | null {
  if (!pointer.startsWith('/') || pointer.length < 2) return null
  return pointer
    .slice(1)
    .split('/')
    .map(t => t.replaceAll('~1', '/').replaceAll('~0', '~'))
}

const isPlainObject = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/**
 * Both bodies without each attested factor field the control carries as a scalar leaf (`null` = a field is no RFC 6901
 * pointer). The probe either omits it, or carries its own scalar factor value there (a factorless probe sending an
 * empty factor: the factor slot is the one host-attested variation). A field the control omits, or that holds a
 * container on either side, stays in place, so it still compares (an added container never binds).
 */
function withoutFactorFields(
  control: unknown,
  probe: unknown,
  fields: readonly string[],
): { readonly control: unknown; readonly probe: unknown } | null {
  let [c, p] = [control, probe]
  for (const field of fields) {
    const tokens = pointerTokens(field)
    if (tokens === null) return null
    const cut = removedAt(c, tokens)
    if (cut === null) continue
    if (!reaches(p, tokens)) c = cut
    else {
      const probeCut = removedAt(p, tokens)
      if (probeCut !== null) [c, p] = [cut, probeCut]
    }
  }
  return { control: c, probe: p }
}

/**
 * `control` without each object key the probe omits (at the same path) that `source` carries with an identical value
 * (`jsonLeafDiffs` 0): the additions an anonymous replay of `source` keeps. Any other addition stays, so it still
 * fails the shape compare.
 */
function withoutReplayedAdditions(control: unknown, probe: unknown, source: unknown): unknown {
  if (!isPlainObject(control) || !isPlainObject(probe)) return control
  const src = isPlainObject(source) ? source : null
  const out = new Map<string, unknown>()
  for (const [k, v] of Object.entries(control)) {
    if (!Object.hasOwn(probe, k)) {
      if (src !== null && Object.hasOwn(src, k) && jsonLeafDiffs(src[k], v) === 0) continue
      out.set(k, v)
    } else out.set(k, withoutReplayedAdditions(v, probe[k], src?.[k]))
  }
  return Object.fromEntries(out)
}

/** Whether `v` carries an own value at `tokens` (object keys only). */
function reaches(v: unknown, tokens: readonly string[]): boolean {
  let at = v
  for (const t of tokens) {
    if (!isPlainObject(at) || !Object.hasOwn(at, t)) return false
    at = at[t]
  }
  return true
}

/** A copy of `v` without its scalar leaf at `tokens` (`null` = no such scalar leaf through object keys). */
function removedAt(v: unknown, tokens: readonly string[]): unknown | null {
  const [head, ...rest] = tokens
  if (head === undefined || !isPlainObject(v) || !Object.hasOwn(v, head)) return null
  const child = v[head]
  const copy: Record<string, unknown> = { ...v }
  if (rest.length === 0) {
    if (typeof child === 'object' && child !== null) return null
    delete copy[head]
    return copy
  }
  const inner = removedAt(child, rest)
  if (inner === null) return null
  copy[head] = inner
  return copy
}

function assertNeverRelation(r: never): never {
  throw new TypeError(`unknown denied-control body relation ${JSON.stringify(r)}`)
}
