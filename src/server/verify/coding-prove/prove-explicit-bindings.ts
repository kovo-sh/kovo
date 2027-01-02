/**
 * Settlement slot and param custody of one proof round (`layer: verify`, selection only).
 *
 *   - {@link bindSlotArms} names WHICH recorded exchange fills each kernel slot. The phase blocks (`prove-fork-blocks.ts`),
 *     the differential engine (`prove-diff.ts`) and the race twins (`prove-twin-race.ts`) all bind through it. It rewrites
 *     the round's slot tags, so tenancy, RBAC and secondary-FK settlement (and every rejection diagnostic) read ONE
 *     authoritative slot assignment. An id that is not a recorded exchange of the round, or an exchange already holding a
 *     different slot, fails closed at bind time (`ProveSandboxApiMisuseError`); only `plant` and the generic
 *     `victimSetup` name the same owner write, so one exchange takes both and keeps `plant` (`restatedSlotOf`).
 *   - {@link bindRoundParams} writes `kovo.probe(fn, { params })` into the round's one param store: it overlays `--args`;
 *     a value disagreeing with it or an earlier write fails closed. `fkLeafPath` (JSON pointer `/a/b`, dotted `a.b` or
 *     `['a', 'b']`) names the probe body leaf carrying the other tenant's foreign key; it becomes the kernel's
 *     `secondaryFkField` verbatim (no host name canonicalization).
 *
 * The untouched confirmation kernel still judges every binding (tenancy, ordering, publicness, readbacks).
 */
import { defineContract, pre } from '../../core/contracts/index.ts'
import { isErr } from '../../core/fx/result.ts'
import {
  ARRAY_SLOTS,
  CONTROL_SLOT,
  CROSS_SITE_CDP_TAG,
  HOST_CONTROL_TAGS,
  isExclusiveTag,
  isOwnKey,
  restatedSlotOf,
  SINGLE_SLOT_KEYS,
  slotOrderHint,
} from './prove-explicit-binding-keys.ts'
import { CONFIGURE_PARAM_KINDS } from './prove-bind-param-kinds.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  isPlainObject,
  newRoundParamStore,
  normalizeRoundParams,
  paramPathError,
  paramPathSegmentsOf,
  roundParamOf,
  writeRoundParams,
  type RoundParamStore,
} from './prove-round-params.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { retagRecordedExchange } from './prove-recorded-wire-body.ts'

export { ARRAY_SLOTS, SINGLE_SLOTS } from './prove-explicit-binding-keys.ts'
export { effectiveProveArgs } from './prove-round-params.ts'

/** A bind the host refuses because its exchange fills another slot; the ledger's trip count shows a script looping on it. */
const DUPLICATE_SLOT = defineContract('verify.prove.duplicate_slot_binding_loop', 'diagnostic')

const SLOT_USAGE =
  "await kovo.control('<slot>', () => user.fetch(url, init)) fills one settlement slot (any KovoControlRole of " +
  'kovo.d.ts, e.g. privilegedControl); one exchange fills one slot: send a separate request per slot'
const PARAMS_USAGE =
  'await kovo.probe(fn, { params: { <name>: value } | setupValue => ({ .. }) }); params overlay kovo.args and must ' +
  "agree with --args; path params take '/a/b' | 'a.b' | ['a', 'b']; known names: " +
  [...CONFIGURE_PARAM_KINDS.keys()].join(', ')
const PARAMS_WHERE = 'kovo.probe params'

/** A target-generated value and the recorded exchange it came from. */
export interface ProveAdoptedValue {
  readonly value: string
  readonly exchangeId: string
  readonly pointer: string
}

/** Per-round binding state, discarded with the round. */
export interface ProveRoundBindings extends RoundParamStore {
  /** True once the script bound at least one slot, control or param (settlement counter). */
  explicit: boolean
  readonly adopted: ProveAdoptedValue[]
  /** Single slot -> the exchangeIds earlier binds of this round put in it (a repeat adds, never moves). */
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
    `${where}: expected an exchangeId or a user.fetch response`,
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

/** One slot assignment: a single slot, `control`, or a race twin's `parallel` / `serial` arm. */
export type SlotArm = readonly [slot: string, exchangeId: string]
const REPEATED_SLOTS: ReadonlySet<string> = new Set(ARRAY_SLOTS.values())

/**
 * Bind each arm in order, rewriting the round's slot tags in place: a bound single slot leaves every exchange a send-time
 * or host tag put there, while a slot an earlier bind of the round filled keeps that exchange (binding `freshState` once
 * per twin tags both twins). An unrecorded id or a slot conflict fails closed.
 */
export function bindSlotArms(
  bindings: ProveRoundBindings,
  exchanges: RecordedProveExchange[],
  arms: readonly SlotArm[],
): void {
  for (const [named, exchangeId] of arms) {
    if (!isOwnKey(SINGLE_SLOT_KEYS, named) && !REPEATED_SLOTS.has(named))
      throw new Error(`no settlement slot is named ${named}`)
    const where = `slot ${named}`
    const i = indexOfRecorded(exchanges, exchangeId, where, SLOT_USAGE)
    const ex = exchanges[i]!
    const held = ex.roleTag
    if (held === CROSS_SITE_CDP_TAG)
      throw new ProveSandboxApiMisuseError(
        `${where}: ${ex.exchangeId} is a kovo.crossSite page request Chromium sent (no broker-attested principal): ` +
          'it never fills a slot; send a user.fetch / page request the host brokered',
        SLOT_USAGE,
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
        SLOT_USAGE,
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
}

/** One `params` object as settlement params ({@link normalizeRoundParams}). */
export const normalizeConfigureInput = (
  raw: unknown,
  where = PARAMS_WHERE,
): ReadonlyMap<string, unknown> => normalizeRoundParams(raw, where, PARAMS_USAGE)

/** Write the `params` of one `kovo.probe` call; one that disagrees with `--args` or an earlier write fails closed. */
export function bindRoundParams(bindings: ProveRoundBindings, raw: unknown): void {
  const params = normalizeConfigureInput(raw)
  if (params.size === 0) return
  writeRoundParams(bindings, params, PARAMS_WHERE, PARAMS_USAGE)
  bindings.explicit = true
}

type SecondaryFkBindings =
  | { kind: 'resolved'; fkLeafPath: readonly string[] | undefined; adopted: ProveAdoptedValue[] }
  | { kind: 'rejected'; reasonCode: 'missing_fk_leaf_path'; hint: string }
/** `secondary_fk_write` bindings: `fkLeafPath` is the bound param (reconciled with `--args`), else `--args`. */
export function secondaryFkBindingsOf(bindings: ProveRoundBindings): SecondaryFkBindings {
  const raw = roundParamOf(bindings, 'fkLeafPath')
  const { adopted } = bindings
  if (raw === undefined) return { kind: 'resolved', adopted, fkLeafPath: undefined }
  const path = paramPathSegmentsOf(raw)
  if (!isErr(path)) return { kind: 'resolved', adopted, fkLeafPath: path.value }
  const { message } = paramPathError('fkLeafPath', PARAMS_USAGE)(path.error)
  return { kind: 'rejected', reasonCode: 'missing_fk_leaf_path', hint: `--args ${message}` }
}
