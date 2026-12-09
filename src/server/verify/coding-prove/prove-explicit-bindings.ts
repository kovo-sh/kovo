/**
 * Explicit settlement bindings for `CodingProveHost` proof scripts (`layer: verify`, selection only).
 *
 *   - `kovo.bind({ probe, victimSetup, beforeRead, afterRead, attackerBaseline, privilegedControl, controls, fkLeafPath })`
 *     names WHICH recorded exchange of the round fills each kernel slot (an `exchangeId` string or the `kovo.http`
 *     response itself); `control: res` is the one-exchange spelling of `controls: [res]`. `role:` tags on `kovo.http` are the send-time spelling of the same slots: binding rewrites the
 *     round's slot tags, so tenancy, RBAC and secondary-FK settlement (and every rejection diagnostic) read ONE
 *     authoritative slot assignment. An id that is not a recorded exchange of the round, or an exchange already
 *     holding a different slot, fails closed at bind time (`ProveSandboxApiMisuseError`).
 *   - `fkLeafPath` (JSON pointer `/a/b` or dotted `a.b`) names the probe body leaf carrying the other tenant's
 *     foreign key; it becomes the kernel's `secondaryFkField` verbatim (no host name canonicalization).
 *   - `kovo.bind({ guardAnchor: 'relPath:line', guardScope?: 'target' | 'sibling' })` is the in-script spelling of
 *     `--guard-anchor` / `--guard-scope`: the RBAC settlement host-verifies it per round exactly like the flag.
 *   - `kovo.adopt(exchange, pointer)` (RFC 6901 `/a/0/b` or dotted `a.0.b`, both root-relative) returns a target-generated scalar from a recorded authenticated, tenant-attributed
 *     2xx response and records its provenance, so settlement binds it as a `victim_baseline_id` anchored on that
 *     exact exchange instead of guessing which response produced it.
 *
 * The untouched confirmation kernel still judges every binding (tenancy, ordering, publicness, readbacks).
 */
import type { ProofScriptGuardAnchor } from '../../core/ports/kovo-scan-runtime.ts'
import { isNamedTenant } from '../inline/live-tenancy-baseline-helpers.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { retagRecordedExchange } from './prove-wire-body.ts'

/** Single-exchange kernel slots a script may bind (each holds at most one exchange per round). */
const SINGLE_SLOTS: ReadonlySet<string> = new Set([
  'probe',
  'victimSetup',
  'beforeRead',
  'afterRead',
  'attackerBaseline',
  'privilegedControl',
])
const CONTROL_SLOT = 'control'
/** Host-assigned control tags a script binding may restate as `controls` (never a script slot conflict). */
const HOST_CONTROL_TAGS: ReadonlySet<string> = new Set([CONTROL_SLOT, 'anon', 'unauth_control'])

/** Non-slot `kovo.bind` keys (control lists, the secondary-FK leaf, the RBAC guard anchor). */
const EXTRA_BIND_KEYS: ReadonlySet<string> = new Set([
  'controls',
  CONTROL_SLOT,
  'fkLeafPath',
  'guardAnchor',
  'guardScope',
])
const GUARD_SCOPES: ReadonlySet<string> = new Set(['target', 'sibling'])

const KOVO_BIND_USAGE =
  'kovo.bind({ probe?, victimSetup?, beforeRead?, afterRead?, attackerBaseline?, privilegedControl?, ' +
  "control? | controls?: [..], fkLeafPath?: '/field', guardAnchor?: 'relPath:line', guardScope?: " +
  "'target' | 'sibling' }) — each slot an exchangeId or a kovo.http response of this round"
const KOVO_ADOPT_USAGE =
  "kovo.adopt(exchangeIdOrResponse, '/id' | '/data/0/id' | 'data.0.id') -> string (RFC 6901 pointer or dotted " +
  'path, relative to the parsed JSON response root; a scalar from a recorded authenticated tenant 2xx response)'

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
}

export const newProveRoundBindings = (): ProveRoundBindings => ({ explicit: false, adopted: [] })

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

/** Unescaped segments of a JSON pointer (`/a/b~1c`) or a dotted path (`a.b`); empty segments fail closed. */
function pathSegmentsOfPointer(raw: unknown, where: string, usage: string): string[] {
  if (typeof raw !== 'string' || raw.trim() !== raw || raw.length === 0) {
    throw new ProveSandboxApiMisuseError(
      `${where}: expected a non-empty JSON pointer or dotted path`,
      usage,
    )
  }
  const segs = raw.startsWith('/')
    ? raw
        .slice(1)
        .split('/')
        .map(s => s.replace(/~1/g, '/').replace(/~0/g, '~'))
    : raw.split('.')
  if (segs.some(s => s.length === 0 || /\s/.test(s))) {
    throw new ProveSandboxApiMisuseError(
      `${where}: empty or whitespace path segment in "${raw}"`,
      usage,
    )
  }
  return segs
}

/**
 * Apply one `kovo.bind(...)` call: rewrites the round's slot tags in place (a bound slot leaves every other exchange
 * of the round) and records `fkLeafPath`. Unknown keys, unrecorded ids, and slot conflicts fail closed.
 */
export function applyProveBindCall(
  bindings: ProveRoundBindings,
  exchanges: RecordedProveExchange[],
  raw: unknown,
): void {
  if (!isPlainObject(raw)) {
    throw new ProveSandboxApiMisuseError('kovo.bind: expected one plain object', KOVO_BIND_USAGE)
  }
  const unknown = Object.keys(raw).filter(k => !SINGLE_SLOTS.has(k) && !EXTRA_BIND_KEYS.has(k))
  if (unknown.length > 0) {
    throw new ProveSandboxApiMisuseError(
      `kovo.bind: unknown key(s): ${unknown.join(', ')}`,
      KOVO_BIND_USAGE,
    )
  }
  const assign = (slot: string, value: unknown): void => {
    const where = `kovo.bind ${slot === CONTROL_SLOT ? 'controls' : slot}`
    const i = indexOfRecorded(
      exchanges,
      exchangeIdOf(value, where, KOVO_BIND_USAGE),
      where,
      KOVO_BIND_USAGE,
    )
    const ex = exchanges[i]!
    const held = ex.roleTag
    const hostControl = slot === CONTROL_SLOT && held !== undefined && HOST_CONTROL_TAGS.has(held)
    if (held !== undefined && held !== slot && !hostControl && SINGLE_SLOTS.has(held)) {
      throw new ProveSandboxApiMisuseError(
        `${where}: ${ex.exchangeId} already holds slot "${held}"`,
        KOVO_BIND_USAGE,
      )
    }
    if (slot !== CONTROL_SLOT) {
      exchanges.forEach((other, j) => {
        if (j !== i && other.roleTag === slot) exchanges[j] = retagRecordedExchange(other)
      })
    }
    if (!hostControl) exchanges[i] = retagRecordedExchange(ex, slot)
    bindings.explicit = true
  }
  for (const slot of SINGLE_SLOTS) if (raw[slot] !== undefined) assign(slot, raw[slot])
  if (raw['controls'] !== undefined) {
    if (!Array.isArray(raw['controls'])) {
      throw new ProveSandboxApiMisuseError('kovo.bind controls: expected an array', KOVO_BIND_USAGE)
    }
    for (const c of raw['controls']) assign(CONTROL_SLOT, c)
  }
  // `control: res` is the single-exchange alias of `controls: [res]`.
  if (raw[CONTROL_SLOT] !== undefined) assign(CONTROL_SLOT, raw[CONTROL_SLOT])
  if (raw['guardAnchor'] !== undefined || raw['guardScope'] !== undefined) {
    bindings.guardAnchor = guardAnchorOf(raw['guardAnchor'], raw['guardScope'])
    bindings.explicit = true
  }
  if (raw['fkLeafPath'] !== undefined) {
    bindings.fkLeafPath = pathSegmentsOfPointer(
      raw['fkLeafPath'],
      'kovo.bind fkLeafPath',
      KOVO_BIND_USAGE,
    )
    bindings.explicit = true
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

/** The recorded response `Content-Type` (header names compared case-insensitively), else `(none)`. */
function responseContentType(ex: RecordedProveExchange): string {
  const hit = Object.entries(ex.responseHeaders).find(([k]) => k.toLowerCase() === 'content-type')
  return hit?.[1].trim() || '(none)'
}

/**
 * `kovo.adopt(exchange, pointer)`: the scalar at `pointer` of a recorded authenticated, tenant-attributed 2xx
 * response of this round. A value carrying a host-minted plaintext is refused (`carriesMintedSecret`), so adoption
 * never leaks a minted secret into the script realm. Both refusals say what to do next: a response the host could
 * not parse as structured JSON reports its actual `Content-Type`, and a minted value says to omit `kovo.adopt`
 * because the minted handle already names the object under host custody.
 */
export function adoptRecordedValue(
  bindings: ProveRoundBindings,
  exchanges: readonly RecordedProveExchange[],
  rawExchange: unknown,
  rawPointer: unknown,
  carriesMintedSecret: (text: string) => boolean,
): string {
  const id = exchangeIdOf(rawExchange, 'kovo.adopt', KOVO_ADOPT_USAGE)
  const ex = exchanges[indexOfRecorded(exchanges, id, 'kovo.adopt', KOVO_ADOPT_USAGE)]!
  if (ex.status < 200 || ex.status >= 300) {
    throw new ProveSandboxApiMisuseError(
      `kovo.adopt: ${id} answered HTTP ${ex.status}, not 2xx`,
      KOVO_ADOPT_USAGE,
    )
  }
  if (ex.credentialFingerprint === null || !isNamedTenant(ex.actorTenant)) {
    throw new ProveSandboxApiMisuseError(
      `kovo.adopt: ${id} was not sent by an authenticated persona with a configured tenant`,
      KOVO_ADOPT_USAGE,
    )
  }
  if (typeof rawPointer !== 'string') {
    throw new ProveSandboxApiMisuseError(
      'kovo.adopt: pointer must be an RFC 6901 JSON pointer or a dotted path string',
      KOVO_ADOPT_USAGE,
    )
  }
  const segs =
    rawPointer === '' ? [] : pathSegmentsOfPointer(rawPointer, 'kovo.adopt', KOVO_ADOPT_USAGE)
  const v = valueAtPointer(ex.responseJson, segs)
  const value =
    typeof v === 'string' ? v : typeof v === 'number' && Number.isFinite(v) ? String(v) : null
  if (ex.responseJson === undefined) {
    throw new ProveSandboxApiMisuseError(
      `kovo.adopt: ${id} response is not JSON (Content-Type: ${responseContentType(ex)}); kovo.adopt reads ` +
        'JSON responses only: resend the request with an Accept: application/json header, or omit kovo.adopt ' +
        '(a minted handle or an id you already hold can name the object directly)',
      KOVO_ADOPT_USAGE,
    )
  }
  if (value === null || value.length === 0) {
    throw new ProveSandboxApiMisuseError(
      `kovo.adopt: ${rawPointer || '""'} of ${id} is not a non-empty string or number ` +
        `(Content-Type: ${responseContentType(ex)})${pointerMissFacts(ex.responseJson, rawPointer)}`,
      KOVO_ADOPT_USAGE,
    )
  }
  if (carriesMintedSecret(value)) {
    throw new ProveSandboxApiMisuseError(
      `kovo.adopt: ${rawPointer} of ${id} reflects a host-minted value; omit kovo.adopt here — the minted ` +
        'handle already names this object and carries host custody, so pass the handle itself',
      KOVO_ADOPT_USAGE,
    )
  }
  bindings.adopted.push({ value, exchangeId: id, pointer: rawPointer })
  return value
}
