/**
 * Explicit settlement bindings for `CodingProveHost` proof scripts (`layer: verify`, selection only).
 *
 *   - `kovo.bind({ probe, variant, baseline, ..., controls, parallel, serial, fkLeafPath, params })` names WHICH
 *     recorded exchange of the round fills each kernel slot (an `exchangeId` string or the `kovo.http` response
 *     itself; `controls` / `parallel` / `serial` take arrays); `control: res` is the one-exchange spelling of
 *     `controls: [res]`. `role:` tags on `kovo.http` are the send-time spelling of the same slots: binding rewrites the
 *     round's slot tags, so tenancy, RBAC and secondary-FK settlement (and every rejection diagnostic) read ONE
 *     authoritative slot assignment. An id that is not a recorded exchange of the round, or an exchange already
 *     holding a different slot, fails closed at bind time (`ProveSandboxApiMisuseError`).
 *   - `fkLeafPath` (JSON pointer `/a/b`, dotted `a.b` or `['a', 'b']`) names the probe body leaf carrying the other
 *     tenant's foreign key; it becomes the kernel's `secondaryFkField` verbatim (no host name canonicalization).
 *   - `params` (and the same keys top-level: `fkLeafPath`, `statePath`, ...) is the settlement-param store
 *     `normalizeConfigureInput` builds: it overlays `--args`; a value disagreeing with it or an earlier bind fails closed.
 *   - `kovo.bind({ guardAnchor: 'relPath:line', guardScope?: 'target' | 'sibling' })` is the in-script spelling of
 *     `--guard-anchor` / `--guard-scope`: the RBAC settlement host-verifies it per round exactly like the flag.
 *   - `adoptRecordedValue(exchange, pointer, { from? })` (a host adopt; RFC 6901 `/a/0/b` or dotted `a.0.b`,
 *     both root-relative) returns a target-generated scalar from a recorded authenticated, tenant-attributed response
 *     and records its provenance, so settlement binds it as a `victim_baseline_id` anchored on that exact exchange
 *     instead of guessing which response produced it. `from: 'body'` (the default on a 2xx) reads the parsed JSON body,
 *     never shadowed by the `Location` header; `from: 'location'` reads the created-object `Location` of a `201` /
 *     `302` / `303` (`/location/path/<i>`, `/location/query/<name>`); a PRG `302` / `303` defaults to its `Location`
 *     only when it names an id-shaped segment (a listing redirect does not; the owner's readback page is read with
 *     `from: 'text'`).
 *
 * The untouched confirmation kernel still judges every binding (tenancy, ordering, publicness, readbacks).
 */
import type { ProofScriptGuardAnchor } from '../../core/ports/kovo-scan-runtime.ts'
import { decodeHtmlAndNumericEntities } from '../../proof-kernel/reflection.ts'
import { isNamedTenant } from '../inline/live-tenancy-baseline-helpers.ts'
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import {
  ARRAY_SLOTS,
  CONTROL_SLOT,
  HOST_CONTROL_TAGS,
  isExclusiveTag,
  isOwnKey,
  SINGLE_SLOT_KEYS,
  SINGLE_SLOTS,
} from './prove-explicit-binding-keys.ts'
import { CONFIGURE_PARAM_KINDS } from './prove-bind-param-kinds.ts'
import { htmlIdAttributeFacts, isIdToken } from './prove-adopt-html-facts.ts'
import { jsonPointerMissFacts, maskedPreviewFacts, textSpanValue } from './prove-adopt-text-span.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { createdLocationDocument, type CreatedLocationDocument } from './prove-redirect-create.ts'
import { retagRecordedExchange } from './prove-wire-body.ts'

export { ARRAY_SLOTS, SINGLE_SLOTS } from './prove-explicit-binding-keys.ts'

const PARAMS_KEY = 'params'
/** Non-slot `kovo.bind` keys (control alias, the secondary-FK leaf, the RBAC guard anchor, settlement params). */
const EXTRA_BIND_KEYS: ReadonlySet<string> = new Set([
  CONTROL_SLOT,
  'guardAnchor',
  'guardScope',
  PARAMS_KEY,
  ...CONFIGURE_PARAM_KINDS.keys(),
])
type GuardScope = ProofScriptGuardAnchor['scope']
const GUARD_SCOPES: Readonly<Record<GuardScope, true>> = { target: true, sibling: true }
const KOVO_BIND_USAGE =
  'kovo.bind({ <slot>? (any KovoBindSlot of kovo.d.ts: a settlement role tag such as probe, privilegedControl), control?, ' +
  `${[...ARRAY_SLOTS.keys()].map(k => `${k}?: [..]`).join(', ')}, fkLeafPath?: '/a/b' | 'a.b' | ['a', 'b'], ` +
  "guardAnchor?: 'relPath:line', guardScope?: 'target' | 'sibling', params?: { .. } }) — each slot an " +
  'exchangeId or a kovo.http response of this round (binding a slot again in a later kovo.bind call adds that ' +
  'exchange, e.g. one freshState / beforeRead / afterRead per twin); params (or the same keys top-level: ' +
  `${[...CONFIGURE_PARAM_KINDS.keys()].join(', ')}) overlay kovo.args and must agree with --args`
const KOVO_ADOPT_USAGE =
  "adoptRecordedValue(exchange, '/id' | '/data/0/id' | 'data.0.id', { from?: 'body' | 'location' }) " +
  '(RFC 6901 pointer or dotted path, relative to the parsed JSON response root of the recorded authenticated tenant ' +
  "2xx owner create; from: 'location' reads the created-object Location of a 201 / 302 / 303 (a PRG 302 / 303 " +
  "defaults to it): '/location/path/<i>' | '/location/query/<name>'); an HTML / text 2xx body: " +
  "{ pointer: '<literal text right before the value>', from: 'text', until: '<literal text right after>', " +
  "near?: '<minted handle or literal unique to the value's row>' }"
/** Where a host adopt reads: the parsed JSON body, or the created-object `Location` header. */
type ProveAdoptSource = 'body' | 'location'
/** `adoptRecordedValue`'s parsed options: a structured source, or a literal text span of a 2xx (HTML / text) body. */
type ProveAdoptOptions =
  | { readonly kind: 'structured'; readonly from: ProveAdoptSource | undefined }
  | { readonly kind: 'text'; readonly until: string; readonly near: string | null }
/** Seam Edge E4: an `adoptRecordedValue(..., { from: 'location' })` value read from a `201 Created` `Location`. */
const ADOPT_LOCATION_201_COUNTER = 'prove.adopt.location_201'
/** An `adoptRecordedValue(..., { from: 'text', until })` value read from a literal span of a 2xx (HTML / text) body. */
const ADOPT_TEXT_SPAN_COUNTER = 'prove.adopt.text_span'
/** A text-span adoption that needed whitespace / quote-style tolerance (no exact literal occurred). */
const ADOPT_TEXT_SPAN_TOLERANT_COUNTER = 'prove.adopt.text_span_tolerant'
/** A text-span adoption anchored on its row by `near` (a listing page repeating the `before` markup). */
const ADOPT_TEXT_SPAN_NEAR_COUNTER = 'prove.adopt.text_span_near'

/** A script-adopted target-generated value and the recorded exchange it came from. */
export interface ProveAdoptedValue {
  readonly value: string
  readonly exchangeId: string
  readonly pointer: string
}

/** Per-round explicit-binding state (`kovo.bind` / host `adoptRecordedValue`), discarded with the round. */
export interface ProveRoundBindings {
  /** True once `kovo.bind` assigned at least one slot or control (settlement counter). */
  explicit: boolean
  /** `kovo.bind({ guardAnchor, guardScope })`: the round's script-named RBAC source guard (host-verified per round). */
  guardAnchor?: ProofScriptGuardAnchor
  readonly adopted: ProveAdoptedValue[]
  /** The CLI `--args` of the run (frozen): script params that disagree with them fail closed. */
  readonly cliArgs: Readonly<Record<string, unknown>>
  /** The ONE settlement-param store `kovo.bind({ params })` writes (normalized values). */
  readonly params: Map<string, unknown>
  /** Single slot -> the exchangeIds earlier `kovo.bind` calls of this round put in it (a repeat adds, never moves). */
  readonly boundSlots: Map<string, Set<string>>
}

/** Fresh round bindings; `cliArgs` is the run's `--args` (`{}` = the run passed none). */
export const newProveRoundBindings = (
  cliArgs: Readonly<Record<string, unknown>> = {},
): ProveRoundBindings => ({
  explicit: false,
  adopted: [],
  cliArgs: Object.freeze({ ...cliArgs }),
  params: new Map(),
  boundSlots: new Map(),
})

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

export function exchangeIdOf(raw: unknown, where: string, usage: string): string {
  const id = isPlainObject(raw) ? raw['exchangeId'] : raw
  if (typeof id === 'string' && id.length > 0) return id
  throw new ProveSandboxApiMisuseError(
    `${where}: expected an exchangeId or a kovo.http response`,
    usage,
  )
}

export function indexOfRecorded(
  exchanges: readonly RecordedProveExchange[],
  id: string,
  where: string,
  usage: string,
): number {
  const i = exchanges.findIndex(e => e.exchangeId === id)
  if (i >= 0) return i
  throw new ProveSandboxApiMisuseError(
    `${where}: ${id} is not a recorded exchange of this round`,
    usage,
  )
}

/**
 * Unescaped segments of a JSON pointer (`/a/b~1c`), dotted path (`a.b`) or non-empty segment array (`['a', 'b']`)
 * via the one `parseProveJsonPath` grammar — every JSON path binding; empty / whitespace segments fail closed.
 */
function pathSegmentsOf(raw: unknown, where: string, usage: string): string[] {
  if (typeof raw !== 'string' && !Array.isArray(raw)) {
    throw new ProveSandboxApiMisuseError(
      `${where}: expected a non-empty JSON pointer, dotted path or segment array`,
      usage,
    )
  }
  try {
    return [...parseProveJsonPath(raw as string | readonly string[])]
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    throw new ProveSandboxApiMisuseError(
      `${where}: expected a non-empty JSON pointer, dotted path or segment array — ${err.message} (${JSON.stringify(raw)})`,
      usage,
    )
  }
}

/**
 * Apply one `kovo.bind(...)` call: rewrites the round's slot tags in place (a bound single slot leaves every exchange
 * a send-time / `kovo.diff` / host tag put there, while a slot an earlier `kovo.bind` call of the round bound keeps
 * that exchange: binding `freshState` once per twin tags both twins; array slots tag every listed exchange), records `fkLeafPath`, the guard anchor and the
 * settlement params (`params` plus their top-level spelling). Unknown keys, unrecorded ids, slot conflicts and
 * params that disagree with `--args` or an earlier binding fail closed.
 */
export function applyProveBindCall(
  bindings: ProveRoundBindings,
  exchanges: RecordedProveExchange[],
  raw: unknown,
): void {
  if (!isPlainObject(raw)) {
    throw new ProveSandboxApiMisuseError('kovo.bind: expected one plain object', KOVO_BIND_USAGE)
  }
  const unknown = Object.keys(raw).filter(
    k => !isOwnKey(SINGLE_SLOT_KEYS, k) && !ARRAY_SLOTS.has(k) && !EXTRA_BIND_KEYS.has(k),
  )
  if (unknown.length > 0) {
    throw new ProveSandboxApiMisuseError(
      `kovo.bind: unknown key(s): ${unknown.join(', ')}`,
      KOVO_BIND_USAGE,
    )
  }
  // Params first: a conflicting param rejects the whole call before any slot tag is rewritten.
  const params = bindParamsOf(raw)
  if (params.size > 0) {
    mergeProveParams(bindings, params, 'kovo.bind', KOVO_BIND_USAGE)
    bindings.explicit = true
  }
  const assign = (slot: string, key: string, value: unknown): void => {
    const where = `kovo.bind ${key}`
    const i = indexOfRecorded(
      exchanges,
      exchangeIdOf(value, where, KOVO_BIND_USAGE),
      where,
      KOVO_BIND_USAGE,
    )
    const ex = exchanges[i]!
    const held = ex.roleTag
    const hostControl = slot === CONTROL_SLOT && held !== undefined && HOST_CONTROL_TAGS.has(held)
    if (held !== undefined && held !== slot && !hostControl && isExclusiveTag(held)) {
      throw new ProveSandboxApiMisuseError(
        `${where}: ${ex.exchangeId} already holds slot "${held}"`,
        KOVO_BIND_USAGE,
      )
    }
    if (isOwnKey(SINGLE_SLOT_KEYS, slot)) {
      const bound = bindings.boundSlots.get(slot) ?? new Set<string>()
      exchanges.forEach((other, j) => {
        if (j !== i && other.roleTag === slot && !bound.has(other.exchangeId))
          exchanges[j] = retagRecordedExchange(other)
      })
      bindings.boundSlots.set(slot, bound.add(ex.exchangeId))
    }
    if (!hostControl) exchanges[i] = retagRecordedExchange(ex, slot)
    bindings.explicit = true
  }
  for (const slot of SINGLE_SLOTS) if (raw[slot] !== undefined) assign(slot, slot, raw[slot])
  for (const [key, tag] of ARRAY_SLOTS) {
    const list = raw[key]
    if (list === undefined) continue
    if (!Array.isArray(list)) {
      throw new ProveSandboxApiMisuseError(`kovo.bind ${key}: expected an array`, KOVO_BIND_USAGE)
    }
    for (const member of list) assign(tag, key, member)
  }
  // `control: res` is the single-exchange alias of `controls: [res]`.
  if (raw[CONTROL_SLOT] !== undefined) assign(CONTROL_SLOT, 'controls', raw[CONTROL_SLOT])
  if (raw['guardAnchor'] !== undefined || raw['guardScope'] !== undefined) {
    bindings.guardAnchor = guardAnchorOf(raw['guardAnchor'], raw['guardScope'])
    bindings.explicit = true
  }
}

/** The settlement params of one `kovo.bind` call: `params` plus the top-level keys; a key given twice must agree. */
function bindParamsOf(raw: Readonly<Record<string, unknown>>): ReadonlyMap<string, unknown> {
  const nested =
    raw[PARAMS_KEY] === undefined
      ? new Map<string, unknown>()
      : normalizeConfigureInput(raw[PARAMS_KEY], 'kovo.bind params')
  const topLevel: Record<string, unknown> = {}
  for (const key of CONFIGURE_PARAM_KINDS.keys())
    if (raw[key] !== undefined) topLevel[key] = raw[key]
  const merged = new Map(nested)
  for (const [key, value] of normalizeConfigureInput(topLevel, 'kovo.bind')) {
    if (merged.has(key) && !sameJson(merged.get(key), value)) {
      throw new ProveSandboxApiMisuseError(
        `kovo.bind ${key}: the top-level value disagrees with params.${key}`,
        KOVO_BIND_USAGE,
      )
    }
    merged.set(key, value)
  }
  return merged
}

/**
 * Normalize one `kovo.bind({ params: opts })` (or top-level param) object into settlement params: `path` params
 * (RFC 6901 `'/a/b'`, dotted `'a.b'` or `['a', 'b']`) become segment arrays, `string` params must be non-empty
 * strings, `object` params plain objects; every value is a host-realm JSON copy (no sandbox prototype, getter or
 * function survives). `undefined` values are skipped; anything else malformed fails closed.
 */
export function normalizeConfigureInput(
  raw: unknown,
  where = 'kovo.bind params',
): ReadonlyMap<string, unknown> {
  if (!isPlainObject(raw)) {
    throw new ProveSandboxApiMisuseError(`${where}: expected one plain object`, KOVO_BIND_USAGE)
  }
  const out = new Map<string, unknown>()
  for (const [key, value] of Object.entries(raw)) {
    if (value !== undefined) out.set(key, normalizeParam(key, value, `${where} ${key}`))
  }
  return out
}

function normalizeParam(key: string, value: unknown, where: string): unknown {
  const kind = CONFIGURE_PARAM_KINDS.get(key)
  if (kind === 'path') return pathSegmentsOf(value, where, KOVO_BIND_USAGE)
  if (kind === 'string' && (typeof value !== 'string' || value.length === 0)) {
    throw new ProveSandboxApiMisuseError(`${where}: expected a non-empty string`, KOVO_BIND_USAGE)
  }
  if (kind === 'object' && !isPlainObject(value)) {
    throw new ProveSandboxApiMisuseError(`${where}: expected a plain object`, KOVO_BIND_USAGE)
  }
  return jsonCopy(value, where)
}

function jsonCopy(value: unknown, where: string): unknown {
  let text: string | undefined
  try {
    text = JSON.stringify(value)
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err)
    throw new ProveSandboxApiMisuseError(
      `${where}: not JSON-serializable (${why})`,
      KOVO_BIND_USAGE,
    )
  }
  if (text === undefined) {
    throw new ProveSandboxApiMisuseError(`${where}: not JSON-serializable`, KOVO_BIND_USAGE)
  }
  return JSON.parse(text) as unknown
}

/** JSON text with object keys sorted (key order never makes two equal params disagree). */
function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort()
    return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`
  }
  return JSON.stringify(value)
}

const sameJson = (a: unknown, b: unknown): boolean => canonicalJson(a) === canonicalJson(b)

/**
 * Merge normalized params into the round's ONE param store. A key the CLI `--args` also set must normalize to the
 * same value, and a key an earlier `kovo.bind` set must agree; every key is checked before any
 * is stored, so a rejected call leaves the store untouched.
 */
function mergeProveParams(
  bindings: ProveRoundBindings,
  incoming: ReadonlyMap<string, unknown>,
  where: string,
  usage: string,
): void {
  for (const [key, value] of incoming) {
    if (Object.hasOwn(bindings.cliArgs, key)) {
      const cli = cliParamOf(key, bindings.cliArgs[key], where, usage)
      if (!sameJson(cli, value)) {
        throw new ProveSandboxApiMisuseError(
          `${where} ${key}: conflicts with --args ${key}=${canonicalJson(cli)}; drop one of the two`,
          usage,
        )
      }
    }
    if (bindings.params.has(key) && !sameJson(bindings.params.get(key), value)) {
      throw new ProveSandboxApiMisuseError(
        `${where} ${key}: conflicts with the earlier binding ${canonicalJson(bindings.params.get(key))}`,
        usage,
      )
    }
  }
  for (const [key, value] of incoming) bindings.params.set(key, value)
}

/** The CLI `--args` value of `key`, normalized like a script param (a malformed one cannot be reconciled). */
function cliParamOf(key: string, raw: unknown, where: string, usage: string): unknown {
  try {
    return normalizeParam(key, raw, `--args ${key}`)
  } catch (err) {
    const why = err instanceof Error ? err.message : String(err)
    throw new ProveSandboxApiMisuseError(
      `${where} ${key}: --args ${key} is malformed (${why}), so the script value cannot be reconciled with it`,
      usage,
    )
  }
}

/** Settlement args of the round: the CLI `--args` overlaid with every `kovo.bind({ params })`. */
export function effectiveProveArgs(
  bindings: ProveRoundBindings,
): Readonly<Record<string, unknown>> {
  return Object.freeze({ ...bindings.cliArgs, ...Object.fromEntries(bindings.params) })
}

type SecondaryFkBindings =
  | { kind: 'resolved'; fkLeafPath: readonly string[] | undefined; adopted: ProveAdoptedValue[] }
  | { kind: 'rejected'; reasonCode: 'missing_fk_leaf_path'; hint: string }
/** `secondary_fk_write` bindings: `fkLeafPath` is the bound param (reconciled with `--args`), else `--args`. */
export function secondaryFkBindingsOf(bindings: ProveRoundBindings): SecondaryFkBindings {
  const raw = bindings.params.get('fkLeafPath') ?? bindings.cliArgs['fkLeafPath']
  try {
    const fkLeafPath =
      raw === undefined ? undefined : pathSegmentsOf(raw, 'fkLeafPath', KOVO_BIND_USAGE)
    return { kind: 'resolved', adopted: bindings.adopted, fkLeafPath }
  } catch (err) {
    if (!(err instanceof ProveSandboxApiMisuseError)) throw err
    return { kind: 'rejected', reasonCode: 'missing_fk_leaf_path', hint: `--args ${err.message}` }
  }
}

/**
 * `kovo.bind({ guardAnchor, guardScope })`: a non-empty `relPath:line` anchor and an optional `target` (default) /
 * `sibling` scope. The anchor's shape and AST guard are verified by the host at settlement, never trusted here.
 */
function guardAnchorOf(rawAnchor: unknown, rawScope: unknown): ProofScriptGuardAnchor {
  if (typeof rawAnchor !== 'string' || rawAnchor.trim().length === 0) {
    throw new ProveSandboxApiMisuseError(
      "kovo.bind guardAnchor: expected a non-empty 'relPath:line' string (guardScope needs a guardAnchor)",
      KOVO_BIND_USAGE,
    )
  }
  if (rawScope !== undefined && !isOwnKey(GUARD_SCOPES, rawScope)) {
    throw new ProveSandboxApiMisuseError(
      "kovo.bind guardScope: expected 'target' or 'sibling'",
      KOVO_BIND_USAGE,
    )
  }
  return { anchor: rawAnchor.trim(), scope: isOwnKey(GUARD_SCOPES, rawScope) ? rawScope : 'target' }
}

/** RFC 6901 lookup over parsed JSON (`""` is the document; array segments are decimal indices). */
function valueAtPointer(root: unknown, segs: readonly string[]): unknown {
  let cur = root
  for (const seg of segs) {
    // @syntactic-regex: rfc — RFC 6901 JSON Pointer array index token.
    if (Array.isArray(cur)) cur = /^(?:0|[1-9]\d*)$/.test(seg) ? cur[Number(seg)] : undefined
    else if (isPlainObject(cur)) cur = Object.hasOwn(cur, seg) ? cur[seg] : undefined
    else return undefined
  }
  return cur
}

/** The keys a JSON response root exposes: an object's own keys, else the first array element's keys. */
export function jsonRootKeys(json: unknown): { readonly where: string; readonly keys: string[] } {
  if (isPlainObject(json)) return { where: 'top-level', keys: Object.keys(json) }
  if (Array.isArray(json) && isPlainObject(json[0]))
    return { where: 'array[0]', keys: Object.keys(json[0]) }
  return { where: Array.isArray(json) ? 'array' : 'scalar', keys: [] }
}

/**
 * Pointer-miss facts: the response root's actual keys, for a `/json/...` pointer the root-relative spelling, then the
 * deepest resolved prefix's keys and the adoptable scalar pointers (paths only, minted leaves skipped).
 */
function pointerMissFacts(
  json: unknown,
  rawPointer: string,
  segs: readonly string[],
  carriesMintedSecret: (text: string) => boolean,
): string {
  const { where, keys } = jsonRootKeys(json)
  const prefix = rawPointer.startsWith('/json/')
    ? `; omit "/json" prefix (e.g. "/${rawPointer.slice(6)}") — pointers are relative to the JSON response root`
    : ''
  return `; ${where} keys: [${keys.join(', ')}]${prefix}${jsonPointerMissFacts(json, segs, carriesMintedSecret)}`
}

/** The pointers a `Location` source exposes: `/location/path/<i>` per path segment, `/location/query/<name>`. */
function locationPointerFacts(doc: CreatedLocationDocument): string {
  const { path, query } = doc.location
  return (
    `adopt from its Location via '/location/path/<i>' over ${path.length} segment(s) or ` +
    `'/location/query/<name>' over [${Object.keys(query).join(', ')}]`
  )
}

/** The recorded response `Content-Type` (header names compared case-insensitively), else `(none)`. */
export function responseContentType(ex: RecordedProveExchange): string {
  const hit = Object.entries(ex.responseHeaders).find(([k]) => k.toLowerCase() === 'content-type')
  return hit?.[1].trim() || '(none)'
}

/** A markup (HTML / XML / XHTML) response, whose text nodes and attribute values are entity-encoded on the wire. */
const isMarkupResponse = (ex: RecordedProveExchange): boolean => {
  const essence = responseContentType(ex).split(';')[0]!.trim().toLowerCase()
  return essence.endsWith('/html') || essence.endsWith('/xml') || essence.endsWith('+xml')
}

/**
 * Reason code of an `adoptRecordedValue` refusal whose source response is non-2xx or not JSON (status + preview facts).
 */
const ADOPT_UNUSABLE_RESPONSE: ProveSandboxMisuseCode = 'adopt_unusable_response'

/**
 * Structured facts of a response `adoptRecordedValue` cannot read: status, Content-Type, body length and a clipped
 * preview with every host-minted value masked as its handle ({@link maskedPreviewFacts}; the raw plaintext never
 * leaks).
 */
function unusableResponseFacts(
  ex: RecordedProveExchange,
  maskMinted: (text: string) => string,
  focusOffset: number | null = null,
): string {
  const body = ex.responseBody
  const head = `status=${ex.status} content-type=${responseContentType(ex)} body=${body.length} chars`
  const { href, action, value } = htmlIdAttributeFacts(body)
  const htmlFacts =
    href || action || value
      ? ` html-id-attributes: href=${href} action=${action} value=${value} (adopt one: ${TEXT_SPAN_ADOPT_HINT})`
      : ''
  const tail = `${locationFacts(ex)}${htmlFacts}`
  return body.length === 0
    ? `${head}${tail}`
    : `${head}${maskedPreviewFacts(body, maskMinted, focusOffset)}${tail}`
}

/** The text-span read the guidance names (an owner readback page repeats rows, so `near` anchors one). */
const TEXT_SPAN_ADOPT_HINT =
  "{ pointer: '<text right before the id>', from: 'text', until: '<text right after>', " +
  "near: '<minted handle in that row>' }"

/** After adopting from a listing page: the kernel binds an HTML owner readback only on a page whose path names the id. */
const SHOW_PAGE_READBACK_HINT =
  "then send two owner GETs of the object's own show page /<collection>/<id> (the adopted id in the path) that " +
  'return the minted canary without sending it (a listing page never binds; the kernel skips the first owner response)'

/**
 * Whether the response carries a `Location` and whether `{ from: 'location' }` can adopt an id from it (value never
 * echoed): a created Location naming no id-shaped segment (a listing redirect) points at the owner's readback page.
 */
function locationFacts(ex: RecordedProveExchange): string {
  const doc = createdLocationDocument(ex)
  if (doc !== null && locationNamesId(doc))
    return " location=adoptable ({ pointer: '/location/path/<i>', from: 'location' })"
  if (doc !== null)
    return (
      ` location=id-less (names no id segment: read the id from the owner's 2xx listing page with ` +
      `${TEXT_SPAN_ADOPT_HINT}, ${SHOW_PAGE_READBACK_HINT})`
    )
  const present = Object.keys(ex.responseHeaders).some(k => k.toLowerCase() === 'location')
  return present ? ' location=present (not a same-origin created Location)' : ' location=none'
}

/** A created-`Location` segment shaped like an id: a decimal / UUID token, or any token carrying a digit (prefixed, hex). */
// @syntactic-regex: wire-grammar — RFC 3986 path segment containing an ASCII digit.
const isIdShapedSegment = (s: string): boolean => isIdToken(s) || /\d/.test(s)

/**
 * Whether a created `Location` names an id-shaped path segment (a `/lists/` listing redirect names none; a query-only
 * Location is read deliberately with `{ from: 'location' }`).
 */
const locationNamesId = (doc: CreatedLocationDocument): boolean =>
  doc.location.path.some(isIdShapedSegment)

/**
 * An `adoptRecordedValue` runtime content miss: a well-formed call whose recorded response does not carry the value
 * where the script looked (non-2xx, not JSON, a pointer / text span naming nothing or several values). It narrows to
 * `adopt_unusable_response`, never the call-shape `sandbox_api_misuse` bucket, and its message states the response
 * facts and the repair instead of re-printing the API signature.
 */
export class ProveAdoptUnusableResponseError extends ProveSandboxApiMisuseError {
  constructor(problem: string) {
    super(problem, KOVO_ADOPT_USAGE, ADOPT_UNUSABLE_RESPONSE)
    this.name = 'ProveAdoptUnusableResponseError'
    this.message = problem
  }
}

/**
 * Host ports of one `adoptRecordedValue` call: the round's mint custody (`maskMinted` rewrites every host-minted
 * plaintext to its handle — a value carries a mint when it changes; `resolveHandles` maps handles in a `near` anchor
 * back to the plaintext the body carries, host-side only) and the run counter sink.
 */
export interface ProveAdoptPorts {
  readonly maskMinted: (text: string) => string
  readonly resolveHandles: (text: string) => string
  readonly onCounter: (name: string, delta: number) => void
}

const isNonEmptyString = (v: unknown): v is string => typeof v === 'string' && v.length > 0

/**
 * `adoptRecordedValue`'s optional third argument: `{ from?: 'body' | 'location' }`, or `{ from: 'text', until, near? }`
 * (a non-empty literal end delimiter and row anchor); anything else fails closed.
 */
function adoptOptionsOf(raw: unknown): ProveAdoptOptions {
  if (raw === undefined) return { kind: 'structured', from: undefined }
  const from = isPlainObject(raw) ? raw['from'] : null
  const until = isPlainObject(raw) ? raw['until'] : undefined
  const near = isPlainObject(raw) ? raw['near'] : undefined
  const allowed = from === 'text' ? ['from', 'until', 'near'] : ['from']
  const extra = isPlainObject(raw) ? Object.keys(raw).filter(k => !allowed.includes(k)) : []
  if (
    extra.length === 0 &&
    from === 'text' &&
    isNonEmptyString(until) &&
    (near === undefined || isNonEmptyString(near))
  )
    return { kind: 'text', until, near: near ?? null }
  if (extra.length === 0 && (from === undefined || from === 'body' || from === 'location'))
    return { kind: 'structured', from: from as ProveAdoptSource | undefined }
  const got = isPlainObject(raw)
    ? `keys [${Object.keys(raw).join(', ')}], from ${typeof from === 'string' ? `'${from}'` : typeof from}`
    : raw === null
      ? 'null'
      : typeof raw
  throw new ProveSandboxApiMisuseError(
    "adoptRecordedValue: options must be { from?: 'body' | 'location' } or { from: 'text', until: '<non-empty text>', " +
      "near?: '<non-empty text>' } " +
      `(got ${got})`,
    KOVO_ADOPT_USAGE,
  )
}

/**
 * The document `adoptRecordedValue` reads: `from: 'location'` -> the created-object `Location` (`201` / `302` / `303`)
 * or a refusal; `from: 'body'` -> the JSON body of a 2xx; omitted -> the JSON body of a 2xx (a `201` JSON `location`
 * key is never shadowed), else a PRG `302` / `303` `Location` naming an id-shaped segment (an id-less listing redirect
 * is refused toward the owner's readback page; `from: 'location'` still reads it). A non-2xx without an adoptable
 * `Location` fails closed.
 */
function adoptDocumentOf(
  ex: RecordedProveExchange,
  from: ProveAdoptSource | undefined,
  maskMinted: (text: string) => string,
): CreatedLocationDocument | null {
  const ok = ex.status >= 200 && ex.status < 300
  const located = from === 'body' || (from === undefined && ok) ? null : createdLocationDocument(ex)
  if (from === undefined && located !== null && !locationNamesId(located)) {
    throw new ProveAdoptUnusableResponseError(
      `adoptRecordedValue: ${ex.exchangeId}'s ${ex.status} Location names no id-shaped segment (a listing redirect), so it ` +
        `cannot name the created object; read the id from the owner's 2xx listing page: ${TEXT_SPAN_ADOPT_HINT}, ` +
        `${SHOW_PAGE_READBACK_HINT}; or pass { from: 'location' } to read a non-id segment deliberately ` +
        `[${unusableResponseFacts(ex, maskMinted)}]`,
    )
  }
  if (from === 'location' && located === null) {
    throw new ProveAdoptUnusableResponseError(
      `adoptRecordedValue: ${ex.exchangeId} names no adoptable created Location (${unusableResponseFacts(ex, maskMinted)}); ` +
        "from: 'location' needs a 201 Created / 302 / 303 with exactly one same-origin, non-login Location header " +
        '(never duplicated, clipped or cross-origin)',
    )
  }
  if (!ok && located === null) {
    throw new ProveAdoptUnusableResponseError(
      `adoptRecordedValue: ${ex.exchangeId} answered HTTP ${ex.status}, not 2xx (${unusableResponseFacts(ex, maskMinted)}); ` +
        'check res.status before adopting — a failed source never names a target-generated object',
    )
  }
  return located
}

/**
 * `adoptRecordedValue` refusal guidance for a server-derived value carrying a minted handle (a slug the server built
 * from a minted title): passing the handle cannot name that object, so the next step is a mint-free slug source or the
 * id.
 */
const MINTED_DERIVED_VALUE_HINT =
  'server-derived value embeds a minted handle; keep mints out of slug-source fields (title/name) or bind /id'

/**
 * `adoptRecordedValue(exchange, pointer, options)`: the scalar at `pointer` of a recorded authenticated,
 * tenant-attributed response of this round (its JSON body, or its created-object `Location` per
 * {@link adoptDocumentOf}). A value carrying a host-minted plaintext is refused (`carriesMintedSecret`), so adoption
 * never leaks a minted secret into the script realm. Both refusals say what to do next: a response the host could not
 * parse as structured JSON reports its actual `Content-Type` (and a `201` `Location` it could adopt instead), and a
 * minted value says to omit the bind for the bare handle, or, for a server-derived value such as a
 * `<id>-<slugified-title>` slug built from a minted title, to keep mints out of slug-source fields or bind the id
 * ({@link MINTED_DERIVED_VALUE_HINT}).
 */
export function adoptRecordedValue(
  bindings: ProveRoundBindings,
  exchanges: readonly RecordedProveExchange[],
  rawExchange: unknown,
  rawPointer: unknown,
  rawOptions: unknown,
  ports: ProveAdoptPorts,
): string {
  const { maskMinted } = ports
  const carriesMintedSecret = (text: string): boolean => maskMinted(text) !== text
  const id = exchangeIdOf(rawExchange, 'adoptRecordedValue', KOVO_ADOPT_USAGE)
  const ex = exchanges[indexOfRecorded(exchanges, id, 'adoptRecordedValue', KOVO_ADOPT_USAGE)]!
  const options = adoptOptionsOf(rawOptions)
  const from = options.kind === 'structured' ? options.from : 'body'
  // Prove mode never follows redirects: a PRG 302 / 303 or a header-only 201 names its object in its `Location`.
  const located = adoptDocumentOf(ex, from, maskMinted)
  if (ex.credentialFingerprint === null || !isNamedTenant(ex.actorTenant)) {
    throw new ProveSandboxApiMisuseError(
      `adoptRecordedValue: ${id} was not sent by an authenticated persona with a configured tenant`,
      KOVO_ADOPT_USAGE,
    )
  }
  if (options.kind === 'text') {
    if (!isNonEmptyString(rawPointer)) {
      throw new ProveSandboxApiMisuseError(
        "adoptRecordedValue: { from: 'text' } needs the pointer argument to be the non-empty literal text right before the value",
        KOVO_ADOPT_USAGE,
      )
    }
    const near = options.near === null ? null : ports.resolveHandles(options.near)
    const span = textSpanValue(
      ex.responseBody,
      { before: rawPointer, until: options.until, near },
      id,
      (what, focusOffset) =>
        new ProveAdoptUnusableResponseError(
          `adoptRecordedValue: ${what} [${unusableResponseFacts(ex, maskMinted, focusOffset)}]`,
        ),
    )
    // A markup span is entity-encoded on the wire: adopt the value a browser shows or submits, not its spelling.
    const value = isMarkupResponse(ex) ? decodeHtmlAndNumericEntities(span.value) : span.value
    const tolerant = span.tolerant
    refuseMintedAdopt(value, rawPointer, id, carriesMintedSecret)
    ports.onCounter(ADOPT_TEXT_SPAN_COUNTER, 1)
    if (tolerant) ports.onCounter(ADOPT_TEXT_SPAN_TOLERANT_COUNTER, 1)
    if (near !== null) ports.onCounter(ADOPT_TEXT_SPAN_NEAR_COUNTER, 1)
    bindings.adopted.push({ value, exchangeId: id, pointer: rawPointer })
    return value
  }
  if (typeof rawPointer !== 'string') {
    throw new ProveSandboxApiMisuseError(
      'adoptRecordedValue: pointer must be an RFC 6901 JSON pointer or a dotted path string',
      KOVO_ADOPT_USAGE,
    )
  }
  const segs =
    rawPointer === '' ? [] : pathSegmentsOf(rawPointer, 'adoptRecordedValue', KOVO_ADOPT_USAGE)
  const v = valueAtPointer(located ?? ex.responseJson, segs)
  const value =
    typeof v === 'string' ? v : typeof v === 'number' && Number.isFinite(v) ? String(v) : null
  if (located === null && ex.responseJson === undefined) {
    const created = from === undefined ? createdLocationDocument(ex) : null
    const hint =
      created !== null && locationNamesId(created)
        ? `; its ${ex.status} names a created Location: { pointer: '/location/path/<i>', from: 'location' }`
        : ''
    // An empty body (a 204, a header-only 201) names nothing to read as text: point at the Location or a readback.
    if (ex.responseBody.trim().length === 0)
      throw new ProveAdoptUnusableResponseError(
        `adoptRecordedValue: ${id} response has an empty body (HTTP ${ex.status}, ${ex.responseBody.length} chars)` +
          (hint ||
            "; read the id from an owner readback GET (the object's listing / show response), or omit " +
              'the bind (a minted handle or an id you already hold can name the object directly)') +
          ` [${unusableResponseFacts(ex, maskMinted)}]`,
      )
    throw new ProveAdoptUnusableResponseError(
      `adoptRecordedValue: ${id} response is not JSON (Content-Type: ${responseContentType(ex)}); a server-rendered ` +
        "app names its object in HTML or a redirect, so read it there: { pointer: '<text right before " +
        "the id>', from: 'text', until: '<text right after>', near? } over this 2xx body or the owner's 2xx " +
        "readback page, or { from: 'location' } on a 201 / PRG 302 / 303 create; or omit the bind " +
        `(a minted handle or an id you already hold can name the object directly)${hint} ` +
        `[${unusableResponseFacts(ex, maskMinted)}]`,
    )
  }
  if (value === null || value.length === 0) {
    const problem =
      `adoptRecordedValue: ${rawPointer || '""'} of ${id} is not a non-empty string or number ` +
      (located
        ? `(Location of HTTP ${ex.status}: ${locationPointerFacts(located)})`
        : `(Content-Type: ${responseContentType(ex)})${pointerMissFacts(ex.responseJson, rawPointer, segs, carriesMintedSecret)}`)
    // A `/json/...` pointer misreads the API (pointers are root-relative): a call-shape misuse, not a content miss.
    if (located === null && rawPointer.startsWith('/json/'))
      throw new ProveSandboxApiMisuseError(problem, KOVO_ADOPT_USAGE)
    throw new ProveAdoptUnusableResponseError(problem)
  }
  refuseMintedAdopt(value, rawPointer, id, carriesMintedSecret)
  if (located !== null && ex.status === 201) ports.onCounter(ADOPT_LOCATION_201_COUNTER, 1)
  bindings.adopted.push({ value, exchangeId: id, pointer: rawPointer })
  return value
}

/**
 * Custody refusal shared by every `adoptRecordedValue` source: an adopted value never carries a host-minted plaintext.
 */
function refuseMintedAdopt(
  value: string,
  rawPointer: unknown,
  id: string,
  carriesMintedSecret: (text: string) => boolean,
): void {
  if (!carriesMintedSecret(value)) return
  throw new ProveSandboxApiMisuseError(
    `adoptRecordedValue: ${String(rawPointer)} of ${id} reflects a host-minted value; omit the bind when it is the bare ` +
      'minted handle (the minted handle already names this object and carries host custody). Otherwise it is a ' +
      `${MINTED_DERIVED_VALUE_HINT}`,
    KOVO_ADOPT_USAGE,
  )
}
