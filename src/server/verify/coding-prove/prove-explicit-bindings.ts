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
 *   - `params` (and the same keys top-level, `statePath`, `tamperKind`, ...) is the settlement-param store
 *     `normalizeConfigureInput` builds: it overlays `--args` for settlement, and a value
 *     that disagrees with `--args` or an earlier binding fails closed.
 *   - `kovo.bind({ guardAnchor: 'relPath:line', guardScope?: 'target' | 'sibling' })` is the in-script spelling of
 *     `--guard-anchor` / `--guard-scope`: the RBAC settlement host-verifies it per round exactly like the flag.
 *   - `kovo.adopt(exchange, pointer, { from? })` (RFC 6901 `/a/0/b` or dotted `a.0.b`, both root-relative) returns a
 *     target-generated scalar from a recorded authenticated, tenant-attributed response and records its provenance,
 *     so settlement binds it as a `victim_baseline_id` anchored on that exact exchange instead of guessing which
 *     response produced it. `from: 'body'` (the default on a 2xx) reads the parsed JSON body, never shadowed by the
 *     `Location` header; `from: 'location'` reads the created-object `Location` of a `201` / `302` / `303`
 *     (`/location/path/<i>`, `/location/query/<name>`); a PRG `302` / `303` defaults to its `Location`.
 *
 * The untouched confirmation kernel still judges every binding (tenancy, ordering, publicness, readbacks).
 */
import type { ProofScriptGuardAnchor } from '../../core/ports/kovo-scan-runtime.ts'
import { ADOPT_RESPONSE_SNIPPET_MAX_CHARS } from '../../core/budgets/run-safety-budgets-nonauthz.ts'
import { isNamedTenant } from '../inline/live-tenancy-baseline-helpers.ts'
import type { ProveSandboxMisuseCode } from '../leads/reject-lattice.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { createdLocationDocument, type CreatedLocationDocument } from './prove-redirect-create.ts'
import { retagRecordedExchange } from './prove-wire-body.ts'

/** Single-exchange settlement slots a script may bind (each holds at most one exchange per round). */
export const SINGLE_SLOTS: ReadonlySet<string> = new Set([
  'probe',
  'variant',
  'baseline',
  'benignControl',
  'unauthControl',
  'privilegedControl',
  'attackerBaseline',
  'victimSetup',
  'beforeRead',
  'afterRead',
  'readback',
  'twinRead',
  'wrongFactor',
  'capabilityDenied',
  'capabilityGranted',
  'freshState',
])
const CONTROL_SLOT = 'control'
/** Multi-exchange slots: `kovo.bind` array key -> the role tag every listed exchange receives. */
export const ARRAY_SLOTS: ReadonlyMap<string, string> = new Map([
  ['controls', CONTROL_SLOT],
  ['parallel', 'parallel'],
  ['serial', 'serial'],
])
/** Script slot tags an exchange cannot silently trade for another slot (the `control` list stays rebindable). */
const EXCLUSIVE_TAGS: ReadonlySet<string> = new Set([...SINGLE_SLOTS, 'parallel', 'serial'])
/** Host-assigned control tags a script binding may restate as `controls` (never a script slot conflict). */
const HOST_CONTROL_TAGS: ReadonlySet<string> = new Set([CONTROL_SLOT, 'anon', 'unauth_control'])

/**
 * Settlement parameters `kovo.bind({ params })` (and the top-level `kovo.bind` spelling of
 * each) set; they overlay `kovo.args` for settlement. `path` values accept an RFC 6901 pointer, a dotted path or a
 * segment array and are stored as segment arrays; any other `params` key is stored as a JSON copy.
 */
export const CONFIGURE_PARAM_KINDS: ReadonlyMap<string, 'path' | 'string' | 'object'> = new Map([
  ['mode', 'string'],
  ['statePath', 'path'],
  ['tamperKind', 'string'],
  ['effect', 'string'],
  ['vulnClass', 'string'],
  ['restrictedWritePath', 'path'],
  ['restrictedReadPath', 'path'],
  ['benignFieldPath', 'path'],
  ['benignReadPath', 'path'],
  ['handler', 'object'],
  ['mintedUrl', 'string'],
])
const PARAMS_KEY = 'params'

/** Non-slot `kovo.bind` keys (control alias, the secondary-FK leaf, the RBAC guard anchor, settlement params). */
const EXTRA_BIND_KEYS: ReadonlySet<string> = new Set([
  CONTROL_SLOT,
  'fkLeafPath',
  'guardAnchor',
  'guardScope',
  PARAMS_KEY,
  ...CONFIGURE_PARAM_KINDS.keys(),
])
const GUARD_SCOPES: ReadonlySet<string> = new Set(['target', 'sibling'])

const KOVO_BIND_USAGE =
  `kovo.bind({ ${[...SINGLE_SLOTS].map(k => `${k}?`).join(', ')}, control?, ` +
  `${[...ARRAY_SLOTS.keys()].map(k => `${k}?: [..]`).join(', ')}, fkLeafPath?: '/a/b' | 'a.b' | ['a', 'b'], ` +
  "guardAnchor?: 'relPath:line', guardScope?: 'target' | 'sibling', params?: { .. } }) — each slot an " +
  'exchangeId or a kovo.http response of this round; params (or the same keys top-level: ' +
  `${[...CONFIGURE_PARAM_KINDS.keys()].join(', ')}) overlay kovo.args and must agree with --args`
const KOVO_ADOPT_USAGE =
  "kovo.adopt(exchangeIdOrResponse, '/id' | '/data/0/id' | 'data.0.id', { from?: 'body' | 'location' }) -> string " +
  '(RFC 6901 pointer or dotted path, relative to the parsed JSON response root of a recorded authenticated tenant ' +
  "2xx response; from: 'location' reads the created-object Location of a 201 / 302 / 303 (a PRG 302 / 303 " +
  "defaults to it): '/location/path/<i>' | '/location/query/<name>'); an HTML / text 2xx body: " +
  "kovo.adopt(res, '<literal text right before the value>', { from: 'text', until: '<literal text right after>' })"
/** Where `kovo.adopt` reads: the parsed JSON body, or the created-object `Location` header. */
type ProveAdoptSource = 'body' | 'location'
/** `kovo.adopt`'s parsed options: a structured source, or a literal text span of a 2xx (HTML / text) body. */
type ProveAdoptOptions =
  | { readonly kind: 'structured'; readonly from: ProveAdoptSource | undefined }
  | { readonly kind: 'text'; readonly until: string }
/** Seam Edge E4: a `kovo.adopt(..., { from: 'location' })` value read from a `201 Created` `Location`. */
const ADOPT_LOCATION_201_COUNTER = 'prove.adopt.location_201'
/** A `kovo.adopt(..., { from: 'text', until })` value read from a literal span of a 2xx (HTML / text) body. */
const ADOPT_TEXT_SPAN_COUNTER = 'prove.adopt.text_span'

/** A script-adopted target-generated value and the recorded exchange it came from. */
export interface ProveAdoptedValue {
  readonly value: string
  readonly exchangeId: string
  readonly pointer: string
}

/** Per-round explicit-binding state (`kovo.bind` / `kovo.adopt`), discarded with the round. */
export interface ProveRoundBindings {
  /** True once `kovo.bind` assigned at least one slot or control (settlement counter). */
  explicit: boolean
  fkLeafPath?: readonly string[]
  /** `kovo.bind({ guardAnchor, guardScope })`: the round's script-named RBAC source guard (host-verified per round). */
  guardAnchor?: ProofScriptGuardAnchor
  readonly adopted: ProveAdoptedValue[]
  /** The CLI `--args` of the run (frozen): script params that disagree with them fail closed. */
  readonly cliArgs: Readonly<Record<string, unknown>>
  /** The ONE settlement-param store `kovo.bind({ params })` writes (normalized values). */
  readonly params: Map<string, unknown>
}

/** Fresh round bindings; `cliArgs` is the run's `--args` (`{}` = the run passed none). */
export const newProveRoundBindings = (
  cliArgs: Readonly<Record<string, unknown>> = {},
): ProveRoundBindings => ({
  explicit: false,
  adopted: [],
  cliArgs: Object.freeze({ ...cliArgs }),
  params: new Map(),
})

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

function exchangeIdOf(raw: unknown, where: string, usage: string): string {
  const id = isPlainObject(raw) ? raw['exchangeId'] : raw
  if (typeof id === 'string' && id.length > 0) return id
  throw new ProveSandboxApiMisuseError(
    `${where}: expected an exchangeId or a kovo.http response`,
    usage,
  )
}

function indexOfRecorded(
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
 * Apply one `kovo.bind(...)` call: rewrites the round's slot tags in place (a bound single slot leaves every other
 * exchange of the round; array slots tag every listed exchange), records `fkLeafPath`, the guard anchor and the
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
    k => !SINGLE_SLOTS.has(k) && !ARRAY_SLOTS.has(k) && !EXTRA_BIND_KEYS.has(k),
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
    if (held !== undefined && held !== slot && !hostControl && EXCLUSIVE_TAGS.has(held)) {
      throw new ProveSandboxApiMisuseError(
        `${where}: ${ex.exchangeId} already holds slot "${held}"`,
        KOVO_BIND_USAGE,
      )
    }
    if (SINGLE_SLOTS.has(slot)) {
      exchanges.forEach((other, j) => {
        if (j !== i && other.roleTag === slot) exchanges[j] = retagRecordedExchange(other)
      })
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
  if (raw['fkLeafPath'] !== undefined) {
    bindings.fkLeafPath = pathSegmentsOf(raw['fkLeafPath'], 'kovo.bind fkLeafPath', KOVO_BIND_USAGE)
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
  if (rawScope !== undefined && (typeof rawScope !== 'string' || !GUARD_SCOPES.has(rawScope))) {
    throw new ProveSandboxApiMisuseError(
      "kovo.bind guardScope: expected 'target' or 'sibling'",
      KOVO_BIND_USAGE,
    )
  }
  return { anchor: rawAnchor.trim(), scope: rawScope === 'sibling' ? 'sibling' : 'target' }
}

/** RFC 6901 lookup over parsed JSON (`""` is the document; array segments are decimal indices). */
function valueAtPointer(root: unknown, segs: readonly string[]): unknown {
  let cur = root
  for (const seg of segs) {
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

/** Pointer-miss facts: the response root's actual keys and, for a `/json/...` pointer, the root-relative spelling. */
function pointerMissFacts(json: unknown, rawPointer: string): string {
  const { where, keys } = jsonRootKeys(json)
  const prefix = rawPointer.startsWith('/json/')
    ? `; omit "/json" prefix (e.g. "/${rawPointer.slice(6)}") — pointers are relative to the JSON response root`
    : ''
  return `; ${where} keys: [${keys.join(', ')}]${prefix}`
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

/** Reason code of a `kovo.adopt` refusal whose source response is non-2xx or not JSON (status + preview facts). */
const ADOPT_UNUSABLE_RESPONSE: ProveSandboxMisuseCode = 'adopt_unusable_response'

/**
 * Structured facts of a response `kovo.adopt` cannot read: status, Content-Type, body length and a clipped preview
 * (`ADOPT_RESPONSE_SNIPPET_MAX_CHARS`, the clip stated). A preview carrying a host-minted value is withheld.
 */
function unusableResponseFacts(
  ex: RecordedProveExchange,
  carriesMintedSecret: (text: string) => boolean,
): string {
  const body = ex.responseBody
  const head = `status=${ex.status} content-type=${responseContentType(ex)} body=${body.length} chars`
  if (body.length === 0) return head
  if (carriesMintedSecret(body)) return `${head} preview=(withheld: carries a host-minted value)`
  const clipped = body.length > ADOPT_RESPONSE_SNIPPET_MAX_CHARS
  const preview = JSON.stringify(body.slice(0, ADOPT_RESPONSE_SNIPPET_MAX_CHARS))
  return `${head} preview=${preview}${clipped ? ` (first ${ADOPT_RESPONSE_SNIPPET_MAX_CHARS} of ${body.length} chars)` : ''}`
}

/** Host ports of one `kovo.adopt` call: the minted-secret detector and the run counter sink. */
export interface ProveAdoptPorts {
  readonly carriesMintedSecret: (text: string) => boolean
  readonly onCounter: (name: string, delta: number) => void
}

/**
 * `kovo.adopt`'s optional third argument: `{ from?: 'body' | 'location' }`, or `{ from: 'text', until }` (a non-empty
 * literal end delimiter); anything else fails closed.
 */
function adoptOptionsOf(raw: unknown): ProveAdoptOptions {
  if (raw === undefined) return { kind: 'structured', from: undefined }
  const from = isPlainObject(raw) ? raw['from'] : null
  const until = isPlainObject(raw) ? raw['until'] : undefined
  const allowed = from === 'text' ? ['from', 'until'] : ['from']
  const extra = isPlainObject(raw) ? Object.keys(raw).filter(k => !allowed.includes(k)) : []
  if (extra.length === 0 && from === 'text' && typeof until === 'string' && until.length > 0)
    return { kind: 'text', until }
  if (extra.length === 0 && (from === undefined || from === 'body' || from === 'location'))
    return { kind: 'structured', from: from as ProveAdoptSource | undefined }
  const got = isPlainObject(raw)
    ? `keys [${Object.keys(raw).join(', ')}], from ${typeof from === 'string' ? `'${from}'` : typeof from}`
    : raw === null
      ? 'null'
      : typeof raw
  throw new ProveSandboxApiMisuseError(
    `kovo.adopt: options must be { from?: 'body' | 'location' } or { from: 'text', until: '<non-empty text>' } ` +
      `(got ${got})`,
    KOVO_ADOPT_USAGE,
  )
}

/**
 * The document `kovo.adopt` reads: `from: 'location'` -> the created-object `Location` (`201` / `302` / `303`) or a
 * refusal; `from: 'body'` -> the JSON body of a 2xx; omitted -> the JSON body of a 2xx (a `201` JSON `location` key is
 * never shadowed), else a PRG `302` / `303` `Location`. A non-2xx without an adoptable `Location` fails closed.
 */
function adoptDocumentOf(
  ex: RecordedProveExchange,
  from: ProveAdoptSource | undefined,
  carriesMintedSecret: (text: string) => boolean,
): CreatedLocationDocument | null {
  const ok = ex.status >= 200 && ex.status < 300
  const located = from === 'body' || (from === undefined && ok) ? null : createdLocationDocument(ex)
  if (from === 'location' && located === null) {
    throw new ProveSandboxApiMisuseError(
      `kovo.adopt: ${ex.exchangeId} names no adoptable created Location (${unusableResponseFacts(ex, carriesMintedSecret)}); ` +
        "from: 'location' needs a 201 Created / 302 / 303 with exactly one same-origin, non-login Location header " +
        '(never duplicated, clipped or cross-origin)',
      KOVO_ADOPT_USAGE,
      ADOPT_UNUSABLE_RESPONSE,
    )
  }
  if (!ok && located === null) {
    throw new ProveSandboxApiMisuseError(
      `kovo.adopt: ${ex.exchangeId} answered HTTP ${ex.status}, not 2xx (${unusableResponseFacts(ex, carriesMintedSecret)}); ` +
        'check res.status before adopting — a failed source never names a target-generated object',
      KOVO_ADOPT_USAGE,
      ADOPT_UNUSABLE_RESPONSE,
    )
  }
  return located
}

/**
 * `kovo.adopt` refusal guidance for a server-derived value carrying a minted handle (a slug the server built from a
 * minted title): passing the handle cannot name that object, so the next step is a mint-free slug source or the id.
 */
const MINTED_DERIVED_VALUE_HINT =
  'server-derived value embeds a minted handle; keep mints out of slug-source fields (title/name) or adopt /id'

/**
 * `kovo.adopt(exchange, pointer, options)`: the scalar at `pointer` of a recorded authenticated, tenant-attributed
 * response of this round (its JSON body, or its created-object `Location` per {@link adoptDocumentOf}). A value
 * carrying a host-minted plaintext is refused (`carriesMintedSecret`), so adoption never leaks a minted secret into
 * the script realm. Both refusals say what to do next: a response the host could not parse as structured JSON
 * reports its actual `Content-Type` (and a `201` `Location` it could adopt instead), and a minted value says to omit
 * `kovo.adopt` for the bare handle, or, for a server-derived value such as a `<id>-<slugified-title>` slug built from a
 * minted title, to keep mints out of slug-source fields or adopt the id ({@link MINTED_DERIVED_VALUE_HINT}).
 */
export function adoptRecordedValue(
  bindings: ProveRoundBindings,
  exchanges: readonly RecordedProveExchange[],
  rawExchange: unknown,
  rawPointer: unknown,
  rawOptions: unknown,
  ports: ProveAdoptPorts,
): string {
  const { carriesMintedSecret } = ports
  const id = exchangeIdOf(rawExchange, 'kovo.adopt', KOVO_ADOPT_USAGE)
  const ex = exchanges[indexOfRecorded(exchanges, id, 'kovo.adopt', KOVO_ADOPT_USAGE)]!
  const options = adoptOptionsOf(rawOptions)
  const from = options.kind === 'structured' ? options.from : 'body'
  // Prove mode never follows redirects: a PRG 302 / 303 or a header-only 201 names its object in its `Location`.
  const located = adoptDocumentOf(ex, from, carriesMintedSecret)
  if (ex.credentialFingerprint === null || !isNamedTenant(ex.actorTenant)) {
    throw new ProveSandboxApiMisuseError(
      `kovo.adopt: ${id} was not sent by an authenticated persona with a configured tenant`,
      KOVO_ADOPT_USAGE,
    )
  }
  if (options.kind === 'text') {
    const value = textSpanValue(ex, rawPointer, options.until, carriesMintedSecret)
    refuseMintedAdopt(value, rawPointer, id, carriesMintedSecret)
    ports.onCounter(ADOPT_TEXT_SPAN_COUNTER, 1)
    bindings.adopted.push({ value, exchangeId: id, pointer: rawPointer as string })
    return value
  }
  if (typeof rawPointer !== 'string') {
    throw new ProveSandboxApiMisuseError(
      'kovo.adopt: pointer must be an RFC 6901 JSON pointer or a dotted path string',
      KOVO_ADOPT_USAGE,
    )
  }
  const segs = rawPointer === '' ? [] : pathSegmentsOf(rawPointer, 'kovo.adopt', KOVO_ADOPT_USAGE)
  const v = valueAtPointer(located ?? ex.responseJson, segs)
  const value =
    typeof v === 'string' ? v : typeof v === 'number' && Number.isFinite(v) ? String(v) : null
  if (located === null && ex.responseJson === undefined) {
    const hint =
      from === undefined && createdLocationDocument(ex) !== null
        ? `; its ${ex.status} names a created Location: kovo.adopt(res, '/location/path/<i>', { from: 'location' })`
        : ''
    throw new ProveSandboxApiMisuseError(
      `kovo.adopt: ${id} response is not JSON (Content-Type: ${responseContentType(ex)}); a server-rendered ` +
        "app names its object in HTML or a redirect, so read it there: kovo.adopt(res, '<text right before " +
        "the id>', { from: 'text', until: '<text right after>' }) over this 2xx body or the owner's 2xx " +
        "readback page, or { from: 'location' } on a 201 / PRG 302 / 303 create; or omit kovo.adopt " +
        `(a minted handle or an id you already hold can name the object directly)${hint} ` +
        `[${unusableResponseFacts(ex, carriesMintedSecret)}]`,
      KOVO_ADOPT_USAGE,
      ADOPT_UNUSABLE_RESPONSE,
    )
  }
  if (value === null || value.length === 0) {
    throw new ProveSandboxApiMisuseError(
      `kovo.adopt: ${rawPointer || '""'} of ${id} is not a non-empty string or number ` +
        (located
          ? `(Location of HTTP ${ex.status}: ${locationPointerFacts(located)})`
          : `(Content-Type: ${responseContentType(ex)})${pointerMissFacts(ex.responseJson, rawPointer)}`),
      KOVO_ADOPT_USAGE,
    )
  }
  refuseMintedAdopt(value, rawPointer, id, carriesMintedSecret)
  if (located !== null && ex.status === 201) ports.onCounter(ADOPT_LOCATION_201_COUNTER, 1)
  bindings.adopted.push({ value, exchangeId: id, pointer: rawPointer })
  return value
}

/** Custody refusal shared by every `kovo.adopt` source: an adopted value never carries a host-minted plaintext. */
function refuseMintedAdopt(
  value: string,
  rawPointer: unknown,
  id: string,
  carriesMintedSecret: (text: string) => boolean,
): void {
  if (!carriesMintedSecret(value)) return
  throw new ProveSandboxApiMisuseError(
    `kovo.adopt: ${String(rawPointer)} of ${id} reflects a host-minted value; omit kovo.adopt when it is the bare ` +
      'minted handle (the minted handle already names this object and carries host custody). Otherwise it is a ' +
      `${MINTED_DERIVED_VALUE_HINT}`,
    KOVO_ADOPT_USAGE,
  )
}

/** Characters a single adopted HTML text / attribute value never spans (a wider span crossed markup or lines). */
const TEXT_SPAN_BREAKS = ['<', '>', '\n', '\r'] as const

/**
 * `{ from: 'text', until }`: the trimmed value between the ONE occurrence of the literal `before` text (the pointer
 * argument) and the next literal `until` in the recorded 2xx body — an HTML text node (`<td class="id">`, `</td>`)
 * or attribute (`data-id="`, `"`), with no parser or selector heuristics. A prefix occurring more than once, a missing
 * delimiter, or a span crossing markup / lines fails closed with what to tighten.
 */
function textSpanValue(
  ex: RecordedProveExchange,
  before: unknown,
  until: string,
  carriesMintedSecret: (text: string) => boolean,
): string {
  const usage = (msg: string): ProveSandboxApiMisuseError =>
    new ProveSandboxApiMisuseError(`kovo.adopt: ${msg}`, KOVO_ADOPT_USAGE)
  if (typeof before !== 'string' || before.length === 0)
    throw usage(
      "{ from: 'text' } needs the pointer argument to be the non-empty literal text right before the value",
    )
  const body = ex.responseBody
  const at = body.indexOf(before)
  if (at < 0) {
    throw new ProveSandboxApiMisuseError(
      `kovo.adopt: the text before the value does not occur in ${ex.exchangeId} ` +
        `[${unusableResponseFacts(ex, carriesMintedSecret)}]`,
      KOVO_ADOPT_USAGE,
      ADOPT_UNUSABLE_RESPONSE,
    )
  }
  if (body.indexOf(before, at + 1) >= 0)
    throw usage(
      `the text before the value occurs more than once in ${ex.exchangeId}; lengthen it to name one value`,
    )
  const start = at + before.length
  const end = body.indexOf(until, start)
  if (end < 0)
    throw usage(`until does not occur after the text before the value in ${ex.exchangeId}`)
  const value = body.slice(start, end).trim()
  if (value.length === 0 || TEXT_SPAN_BREAKS.some(c => value.includes(c)))
    throw usage(
      `the span in ${ex.exchangeId} is empty or crosses markup / lines; tighten before / until`,
    )
  return value
}
