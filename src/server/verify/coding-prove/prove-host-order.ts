/**
 * BH83 host event order of a prove round's exchanges (`layer: verify`).
 *
 * Kernel `seq` is completion-ordered and wall-clock stamps are whole milliseconds, so neither proves "a completed
 * before b was sent". The host stamps one monotonic per-round counter when it hands a request to the transport and
 * again when the response lands; the kernel's custody windows and chronology compare these stamps (never wall time).
 */
import type { RoundState } from './prove-round-state.ts'

/** Host order stamps as kernel exchange fields (`null` = not dispatched by this round's host: unstamped). */
export interface HostOrderFields {
  readonly sentOrder: number | null
  readonly doneOrder: number | null
}

interface RoundOrder {
  tick: number
  readonly byId: Map<string, HostOrderFields>
}

const UNSTAMPED: HostOrderFields = Object.freeze({ sentOrder: null, doneOrder: null })
/** Round-scoped: entries die with their `RoundState`. */
const ORDER_OF_ROUND = new WeakMap<RoundState, RoundOrder>()

function roundOrder(state: RoundState): RoundOrder {
  const known = ORDER_OF_ROUND.get(state)
  if (known) return known
  const fresh: RoundOrder = { tick: 0, byId: new Map() }
  ORDER_OF_ROUND.set(state, fresh)
  return fresh
}

/** Bind `child` (a sub-round of `parent`) to the parent's one host order ledger: one monotonic causal axis. */
export function shareRoundHostOrder(child: RoundState, parent: RoundState): void {
  ORDER_OF_ROUND.set(child, roundOrder(parent))
}

/** Next host event stamp of the round (synchronous, so concurrent hops interleave in true host order). */
export function nextHostTick(state: RoundState): number {
  const o = roundOrder(state)
  o.tick += 1
  return o.tick
}

/** Bind a recorded exchange id to its send / completion stamps. */
export function recordHostOrder(
  state: RoundState,
  exchangeId: string,
  sentOrder: number,
  doneOrder: number,
): void {
  roundOrder(state).byId.set(exchangeId, Object.freeze({ sentOrder, doneOrder }))
}

/** The round's stamps for `exchangeId` (unstamped when this round's host never dispatched it). */
export const roundHostOrder = (state: RoundState, exchangeId: string): HostOrderFields =>
  ORDER_OF_ROUND.get(state)?.byId.get(exchangeId) ?? UNSTAMPED

/** The run ledger's n14 order of one recorded witness: completion `seq` and ledger completions seen at dispatch. */
export interface WitnessDispatchOrder {
  readonly seq: number
  readonly sentAfter: number
}

/**
 * Pre-round ledger witness stamps (host-recorded before this round; foreign hops during it are the origin quiesce
 * gate's), each its own span on one axis below every {@link afterPreRound}-shifted round stamp: `sent = 2*sentAfter+1`,
 * `done = 2*seq`, so `a.done < b.sent` iff `a.seq <= b.sentAfter` (b was dispatched after a completed: the ledger's own
 * post-denial rule, never completion order). An unknown or out-of-range order stays unstamped (fail closed).
 */
export function preRoundHostOrder(o: WitnessDispatchOrder | null): HostOrderFields {
  if (!o || !Number.isSafeInteger(o.seq) || !Number.isSafeInteger(o.sentAfter)) return UNSTAMPED
  if (o.sentAfter < 0 || o.sentAfter >= o.seq) return UNSTAMPED
  return Object.freeze({ sentOrder: 2 * o.sentAfter + 1, doneOrder: 2 * o.seq })
}

/** The round-stamp shift past every pre-round witness stamp (`1` when none: round ticks start at 1). */
export function preRoundShift(preRound: readonly { readonly doneOrder?: number | null }[]): number {
  let top = 0
  for (const o of preRound) top = Math.max(top, o.doneOrder ?? 0)
  return top + 1
}

/** A round stamp shifted past the pre-round witness stamps ({@link preRoundShift}; unstamped stays unstamped). */
export const afterPreRound = (o: HostOrderFields, shift: number): HostOrderFields =>
  o.sentOrder === null || o.doneOrder === null
    ? UNSTAMPED
    : Object.freeze({ sentOrder: o.sentOrder + shift, doneOrder: o.doneOrder + shift })
