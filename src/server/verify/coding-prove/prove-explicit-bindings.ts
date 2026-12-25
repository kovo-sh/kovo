/**
 * Explicit settlement bindings for `CodingProveHost` proof scripts (`layer: verify`, selection only).
 *
 *   - `kovo.bind({ probe, variant, baseline, ..., controls, parallel, serial, fkLeafPath, params })` names WHICH
 *     recorded exchange of the round fills each kernel slot (an `exchangeId` string or the `kovo.http` response
 *     itself; `controls` / `parallel` / `serial` take arrays); `control: res` is the one-exchange spelling of
 *     `controls: [res]`. Binding (and a `kovo.diff` arm, which binds through this path) rewrites the round's slot
 *     tags, so tenancy, RBAC and secondary-FK settlement (and every rejection diagnostic) read ONE authoritative slot
 *     assignment. An id that is not a recorded exchange of the round, or an exchange already
 *     holding a different slot, fails closed at bind time (`ProveSandboxApiMisuseError`).
 *   - `fkLeafPath` (JSON pointer `/a/b`, dotted `a.b` or `['a', 'b']`) names the probe body leaf carrying the other
 *     tenant's foreign key; it becomes the kernel's `secondaryFkField` verbatim (no host name canonicalization).
 *   - `params` (and the same keys top-level: `fkLeafPath`, `statePath`, ...) is the settlement-param store
 *     `normalizeConfigureInput` builds: it overlays `--args`; a value disagreeing with it or an earlier bind fails closed.
 *   - `kovo.bind({ guardAnchor: 'relPath:line', guardScope?: 'target' | 'sibling' })` is the in-script spelling of
 *     `--guard-anchor` / `--guard-scope`: the RBAC settlement host-verifies it per round exactly like the flag.
 *
 * The untouched confirmation kernel still judges every binding (tenancy, ordering, publicness, readbacks).
 */
import type { ProofScriptGuardAnchor } from '../../core/ports/kovo-scan-runtime.ts'
import { parseProveJsonPath } from './oracle-spec-registry.ts'
import {
  ARRAY_SLOTS,
  CONTROL_SLOT,
  CROSS_SITE_CDP_TAG,
  HOST_CONTROL_TAGS,
  isExclusiveTag,
  isOwnKey,
  SINGLE_SLOT_KEYS,
  SINGLE_SLOTS,
} from './prove-explicit-binding-keys.ts'
import { CONFIGURE_PARAM_KINDS } from './prove-bind-param-kinds.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { retagRecordedExchange } from './prove-recorded-wire-body.ts'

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
export const KOVO_BIND_USAGE =
  'kovo.bind({ <slot>? (any KovoBindSlot of kovo.d.ts: a settlement role tag such as probe, privilegedControl), control?, ' +
  'setup? (an owner canary-planting write binds victimSetup; other preparation stays unbound), ' +
  `${[...ARRAY_SLOTS.keys()].map(k => `${k}?: [..]`).join(', ')}, fkLeafPath?: '/a/b' | 'a.b' | ['a', 'b'], ` +
  'params?: { .. } }) — each slot an ' +
  'exchangeId or a kovo.http response of this round (binding a slot again in a later kovo.bind call adds that ' +
  'exchange, e.g. one freshState / beforeRead / afterRead per twin); params (or the same keys top-level: ' +
  `${[...CONFIGURE_PARAM_KINDS.keys()].join(', ')}) overlay kovo.args and must agree with --args`
/** A target-generated value and the recorded exchange it came from. */
export interface ProveAdoptedValue {
  readonly value: string
  readonly exchangeId: string
  readonly pointer: string
}

/** Per-round explicit-binding state (`kovo.bind`), discarded with the round. */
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
 * that exchange: binding `freshState` once per twin tags both twins; array slots tag every listed exchange), records
 * `fkLeafPath`, the guard anchor and the settlement params (`params` plus their top-level spelling). Unknown keys,
 * unrecorded ids, slot conflicts and params that disagree with `--args` or an earlier binding fail closed.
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
    if (held === CROSS_SITE_CDP_TAG)
      throw new ProveSandboxApiMisuseError(
        `${where}: ${ex.exchangeId} is a kovo.crossSite page request Chromium sent (no broker-attested principal): ` +
          'it never binds a slot; bind a user.fetch / page exchange the host brokered',
        KOVO_BIND_USAGE,
      )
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
