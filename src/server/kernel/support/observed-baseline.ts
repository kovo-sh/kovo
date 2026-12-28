/**
 * QA-6BADE8AAD (absent baseline read as delta): an impact delta counts only against a baseline the record observed. A
 * value the baseline never read is unknown, never `0` / "absent before".
 *
 * - `baselineSettlement`: the settlement the underpaid_fulfillment baseline readback shows for the order. Only the one
 *   order record (root or single-key wrappers) carrying at least one explicit non-empty string state counts; a complete
 *   bounded walk collects every state key, truthy finalization-key flag, and charge key anywhere in the baseline:
 *   - `settled`: readable finite non-negative charge(s) and settled total(s), resolved fail-closed for a baseline
 *     (`min(paid)`, `max(total)` — maximizing pre-existing shortfall), with every observed state string.
 *   - `uncharged`: no charge key anywhere in the baseline, with every observed state string (still unobserved if any
 *     observed state or truthy flag is finalized).
 *   - `unsettled`: explicitly proven non-finalized, uncharged baseline.
 *   - `undefined` (unobserved, fail closed): non-object/array root, empty/stateless record, missing/unreadable own
 *     state, undecodable/negative charge or total, hidden charge key outside the order record, or walk past ceiling.
 * - `observedShortfall`: the shortfall the baseline already carried. Only an explicitly non-finalized baseline starts
 *   from `0`; a finalized `settled` baseline brings in `max(0, total - paid)`; an `uncharged` baseline with any
 *   finalized state (or empty states) is unobserved (`undefined`, fail closed).
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { repeatsJsonKey } from './json-leaves.ts'

interface SettlementKeys {
  readonly charged: readonly string[]
  readonly fulfilled: readonly string[]
  readonly state: readonly string[]
}
interface ObservedBaselineOperands {
  readonly paid: number
  readonly total: number
  readonly states: readonly string[]
}
export type BaselineSettlement =
  | { readonly kind: 'unsettled' }
  | { readonly kind: 'uncharged'; readonly states: readonly string[] }
  | { readonly kind: 'settled'; readonly operands: ObservedBaselineOperands }

const isObj = (v: unknown): v is Record<string, unknown> =>
  Boolean(v && typeof v === 'object' && !Array.isArray(v))

/** A finite, non-negative amount (number or plain decimal string); anything else is unobserved. */
const amountOf = (v: unknown): number | undefined => {
  const n =
    typeof v === 'number'
      ? v
      : typeof v === 'string' && /^-?\d+(?:\.\d+)?$/.test(v.trim())
        ? Number(v.trim())
        : NaN
  return Number.isFinite(n) && n >= 0 ? n : undefined
}

const ownEntries = (node: Record<string, unknown>, keys: readonly string[]): unknown[] =>
  Object.entries(node)
    .filter(([ek]) => keys.includes(ek.toLowerCase()))
    .map(([, v]) => v)

function baselineOrderRecord(
  root: unknown,
  chargeKeys: readonly string[],
  stateKeys: readonly string[],
): Record<string, unknown> | undefined {
  for (let n: unknown = root; isObj(n);) {
    if (ownEntries(n, chargeKeys).length > 0 || ownEntries(n, stateKeys).length > 0) return n
    const vs = Object.values(n)
    if (vs.length !== 1) return undefined
    n = vs[0]
  }
  return undefined
}

/**
 * The baseline readback's own settlement of the order; `undefined` when the baseline did not observe it.
 */
export function baselineSettlement(
  root: unknown,
  keys: SettlementKeys,
  rawBody: string | undefined,
): BaselineSettlement | undefined {
  if (!isObj(root) || repeatsJsonKey(rawBody)) return undefined
  const { charged: chargeKeys, fulfilled: totalKeys, state: stateKeys } = keys
  const rec = baselineOrderRecord(root, chargeKeys, stateKeys)
  if (!rec) return undefined
  const ownStatesRaw = ownEntries(rec, stateKeys)
  const validOwnState = (v: unknown): boolean =>
    v === null || (typeof v === 'string' && v.trim().length > 0)
  if (
    !ownStatesRaw.some(v => typeof v === 'string' && v.trim().length > 0) ||
    !ownStatesRaw.every(validOwnState)
  ) {
    return undefined
  }
  const states: string[] = []
  let anyChargeKey = false
  const walk = walkJsonBounded(
    root,
    leafVisitor(() => undefined, {
      onEntry: (key, value) => {
        const lk = key.toLowerCase()
        if (chargeKeys.includes(lk)) anyChargeKey = true
        if (stateKeys.includes(lk) && typeof value === 'string' && value.trim().length > 0) {
          states.push(value.trim())
        } else {
          const dec = amountOf(value)
          if (value === true || (dec !== undefined && dec > 0)) states.push(lk)
        }
        return 'descend'
      },
    }),
  )
  if (walk.kind !== 'complete') return undefined
  const paidRaw = ownEntries(rec, chargeKeys)
  if (paidRaw.length === 0) return anyChargeKey ? undefined : { kind: 'uncharged', states }
  const paid = paidRaw.flatMap(v => amountOf(v) ?? []),
    totalsRaw = ownEntries(rec, totalKeys),
    totals = totalsRaw.flatMap(v => amountOf(v) ?? [])
  if (paid.length !== paidRaw.length || totals.length === 0 || totals.length !== totalsRaw.length) {
    return undefined
  }
  return {
    kind: 'settled',
    operands: { paid: Math.min(...paid), total: Math.max(...totals), states },
  }
}

/** The shortfall the observed baseline already carried (`undefined`: unobserved, fail closed). */
export function observedShortfall(
  settlement: BaselineSettlement | undefined,
  isFinalized: (state: string | undefined) => boolean,
): number | undefined {
  if (settlement === undefined) return undefined
  if (settlement.kind === 'unsettled') return 0
  if (settlement.kind === 'uncharged') {
    return settlement.states.length > 0 && !settlement.states.some(isFinalized) ? 0 : undefined
  }
  const { paid, total, states } = settlement.operands
  if (states.length === 0 || !Number.isFinite(paid) || !Number.isFinite(total)) return undefined
  return states.some(isFinalized) ? Math.max(0, total - paid) : 0
}

/**
 * c60-3f2f61a5d5: the baseline read's own discount, the observed `before` of `ineligible_discount`: the largest
 * discount-keyed number on a complete walk (an over-read only shrinks the delta), `0` when the walk proves none.
 * A non-object read, a non-numeric / negative discount value or a walk past its ceiling is unobserved (fail closed).
 * A baseline number that persists unchanged in the final read still counts: persistence cannot tell an offer that was
 * only advertised from a discount that was already applied (r305 cdff187ad312: a final-read summary mirror ahead of it).
 */
export function baselineDiscountOf(root: unknown, keys: readonly string[]): number | undefined {
  if (root === null || typeof root !== 'object') return undefined
  let max = 0,
    ok = true
  const onEntry = (k: string, v: unknown): 'descend' => {
    if (!keys.includes(k.toLowerCase()) || v === null) return 'descend'
    if (typeof v === 'number' && Number.isFinite(v) && v >= 0) max = Math.max(max, v)
    else ok = false
    return 'descend'
  }
  const walk = walkJsonBounded(
    root,
    leafVisitor(() => undefined, { onEntry }),
  )
  return ok && walk.kind === 'complete' ? max : undefined
}
