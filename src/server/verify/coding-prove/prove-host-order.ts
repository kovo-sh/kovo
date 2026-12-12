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

/**
 * Pre-round ledger witnesses (host-recorded before this round; foreign hops during it are the origin quiesce gate's):
 * one shared span, so they never order among themselves, that precedes every {@link afterPreRound}-shifted stamp.
 */
export const PRE_ROUND_HOST_ORDER: HostOrderFields = Object.freeze({ sentOrder: 0, doneOrder: 1 })

/** A round stamp shifted past {@link PRE_ROUND_HOST_ORDER} (round ticks start at 1; unstamped stays unstamped). */
export const afterPreRound = (o: HostOrderFields): HostOrderFields =>
  o.sentOrder === null || o.doneOrder === null
    ? UNSTAMPED
    : Object.freeze({ sentOrder: o.sentOrder + 1, doneOrder: o.doneOrder + 1 })
