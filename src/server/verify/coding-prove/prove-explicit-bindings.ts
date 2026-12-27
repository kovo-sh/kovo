/**
 * Explicit settlement bindings for `CodingProveHost` proof scripts (`layer: verify`, selection only).
 *
 *   - `kovo.bind({ probe, variant, baseline, ..., controls, parallel, serial, fkLeafPath, params })` names WHICH
 *     recorded exchange of the round fills each kernel slot (an `exchangeId` string or the `kovo.http` response
 *     itself; `controls` / `parallel` / `serial` take arrays); `control: res` is the one-exchange spelling of
 *     `controls: [res]`. Binding (and a `kovo.diff` arm, which binds through this path) rewrites the round's slot
 *     tags, so tenancy, RBAC and secondary-FK settlement (and every rejection diagnostic) read ONE authoritative slot
 *     assignment. An id that is not a recorded exchange of the round, or an exchange already
 *     holding a different slot, fails closed at bind time (`ProveSandboxApiMisuseError`); only `plant` and the generic
 *     `victimSetup` name the same owner write, so one exchange takes both and keeps `plant` (`restatedSlotOf`).
 *   - `fkLeafPath` (JSON pointer `/a/b`, dotted `a.b` or `['a', 'b']`) names the probe body leaf carrying the other
 *     tenant's foreign key; it becomes the kernel's `secondaryFkField` verbatim (no host name canonicalization).
 *   - `params` (and the same keys top-level: `fkLeafPath`, `statePath`, ...) is the settlement-param store
 *     `normalizeConfigureInput` builds: it overlays `--args`; a value disagreeing with it or an earlier bind fails closed.
 *
 * The untouched confirmation kernel still judges every binding (tenancy, ordering, publicness, readbacks).
 */
import { defineContract, pre } from '../../core/contracts/index.ts'
import {
  ARRAY_SLOTS,
  CONTROL_SLOT,
  CROSS_SITE_CDP_TAG,
  HOST_CONTROL_TAGS,
  isExclusiveTag,
  isOwnKey,
  restatedSlotOf,
  SINGLE_SLOT_KEYS,
  SINGLE_SLOTS,
  slotOrderHint,
} from './prove-explicit-binding-keys.ts'
import { CONFIGURE_PARAM_KINDS } from './prove-bind-param-kinds.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  isPlainObject,
  newRoundParamStore,
  normalizeRoundParams,
  paramPathSegmentsOf,
  roundParamOf,
  sameParamJson,
  writeRoundParams,
  type RoundParamStore,
} from './prove-round-params.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { retagRecordedExchange } from './prove-recorded-wire-body.ts'

export { ARRAY_SLOTS, SINGLE_SLOTS } from './prove-explicit-binding-keys.ts'
export { effectiveProveArgs } from './prove-round-params.ts'

/** A bind the host refuses because its exchange fills another slot; the ledger's trip count shows a script looping on it. */
const DUPLICATE_SLOT = defineContract('verify.prove.duplicate_slot_binding_loop', 'diagnostic')

const PARAMS_KEY = 'params'
/** Non-slot `kovo.bind` keys (control alias, the secondary-FK leaf, settlement params). */
const EXTRA_BIND_KEYS: ReadonlySet<string> = new Set([
  CONTROL_SLOT,
  PARAMS_KEY,
  ...CONFIGURE_PARAM_KINDS.keys(),
])
export const KOVO_BIND_USAGE =
  'kovo.bind({ <slot>? (any KovoBindSlot of kovo.d.ts: a settlement role tag such as probe, privilegedControl), control?, ' +
  'setup? (an owner canary-planting write binds victimSetup; other preparation stays unbound), ' +
  'one exchange fills one slot (only plant may restate victimSetup): send a separate request per slot, ' +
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
export interface ProveRoundBindings extends RoundParamStore {
  /** True once `kovo.bind` assigned at least one slot or control (settlement counter). */
  explicit: boolean
  readonly adopted: ProveAdoptedValue[]
  /** Single slot -> the exchangeIds earlier `kovo.bind` calls of this round put in it (a repeat adds, never moves). */
  readonly boundSlots: Map<string, Set<string>>
}

/** Fresh round bindings; `cliArgs` is the run's `--args` (`{}` = the run passed none). */
export const newProveRoundBindings = (
  cliArgs: Readonly<Record<string, unknown>> = {},
): ProveRoundBindings => ({
  explicit: false,
  adopted: [],
  ...newRoundParamStore(cliArgs),
  boundSlots: new Map(),
})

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
    writeRoundParams(bindings, params, 'kovo.bind', KOVO_BIND_USAGE)
    bindings.explicit = true
  }
  const assign = (named: string, key: string, value: unknown): void => {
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
    const restated = held === undefined ? null : restatedSlotOf(held, named)
    const slot = restated ?? named
    const hostControl = slot === CONTROL_SLOT && held !== undefined && HOST_CONTROL_TAGS.has(held)
    if (
      held !== undefined &&
      held !== slot &&
      restated === null &&
      !hostControl &&
      isExclusiveTag(held)
    ) {
      pre(DUPLICATE_SLOT, false, { recorded: exchanges.length })
      throw new ProveSandboxApiMisuseError(
        `${where}: ${ex.exchangeId} already holds slot "${held}": send a separate request for "${slot}"` +
          `${slotOrderHint(held, slot)}; no retry or fork lets one exchange fill both`,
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
}

/** The settlement params of one `kovo.bind` call: `params` plus the top-level keys; a key given twice must agree. */
function bindParamsOf(raw: Readonly<Record<string, unknown>>): ReadonlyMap<string, unknown> {
  const nested =
    raw[PARAMS_KEY] === undefined
      ? new Map<string, unknown>()
      : normalizeConfigureInput(raw[PARAMS_KEY], 'kovo.bind params')
  const topLevel = Object.fromEntries(
    Array.from(CONFIGURE_PARAM_KINDS.keys(), key => [key, raw[key]]),
  )
  const merged = new Map(nested)
  for (const [key, value] of normalizeConfigureInput(topLevel, 'kovo.bind')) {
    if (merged.has(key) && !sameParamJson(merged.get(key), value)) {
      throw new ProveSandboxApiMisuseError(
        `kovo.bind ${key}: the top-level value disagrees with params.${key}`,
        KOVO_BIND_USAGE,
      )
    }
    merged.set(key, value)
  }
  return merged
}

/** One `kovo.bind({ params: opts })` (or top-level param) object as settlement params ({@link normalizeRoundParams}). */
export const normalizeConfigureInput = (
  raw: unknown,
  where = 'kovo.bind params',
): ReadonlyMap<string, unknown> => normalizeRoundParams(raw, where, KOVO_BIND_USAGE)

type SecondaryFkBindings =
  | { kind: 'resolved'; fkLeafPath: readonly string[] | undefined; adopted: ProveAdoptedValue[] }
  | { kind: 'rejected'; reasonCode: 'missing_fk_leaf_path'; hint: string }
/** `secondary_fk_write` bindings: `fkLeafPath` is the bound param (reconciled with `--args`), else `--args`. */
export function secondaryFkBindingsOf(bindings: ProveRoundBindings): SecondaryFkBindings {
  const raw = roundParamOf(bindings, 'fkLeafPath')
  try {
    const fkLeafPath =
      raw === undefined ? undefined : paramPathSegmentsOf(raw, 'fkLeafPath', KOVO_BIND_USAGE)
    return { kind: 'resolved', adopted: bindings.adopted, fkLeafPath }
  } catch (err) {
    if (!(err instanceof ProveSandboxApiMisuseError)) throw err
    return { kind: 'rejected', reasonCode: 'missing_fk_leaf_path', hint: `--args ${err.message}` }
  }
}
