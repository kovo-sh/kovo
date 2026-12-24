/**
 * BH83 host event order of a prove round's exchanges (`layer: verify`).
 *
 * Kernel `seq` is completion-ordered and wall-clock stamps are whole milliseconds, so neither proves "a completed
 * before b was sent". The host stamps one monotonic per-round counter when it hands a request to the transport and
 * again when the response lands; the kernel's custody windows and chronology compare these stamps (never wall time).
 *
 * Council 2 (Seam Edge `E6`): every tick is ALSO stamped on the process's ONE shared host order clock
 * (`processHostOrderClock()`: `orderEpochId` + `monotonicNs`), the clock every lab physical sensor record and every
 * fact-log exchange completion rides, so a hop's send / completion and a sensor event order on one causal axis
 * ({@link roundHostNsSpan}); a stamp of another epoch never orders against it.
 */
import { crossSiteHostNow } from '../../boundary/browser/cross-site-wire-recorder.ts'
import type { HostOrderStamp } from '../../core/ports/kernel-host-ports.ts'
import { processHostOrderClock } from '../../runtime/lab/physical-sensor-envelope.ts'
import type { RoundState } from './prove-round-state.ts'

/** Host order stamps as kernel exchange fields (`null` = not dispatched by this round's host: unstamped). */
export interface HostOrderFields {
  readonly sentOrder: number | null
  readonly doneOrder: number | null
}

interface RoundOrder {
  tick: number
  readonly byId: Map<string, HostOrderFields>
  /** The host clock (`crossSiteHostNow()`, the browser recorders' axis) at each tick: `clockAt[tick - 1]`. */
  readonly clockAt: number[]
  /** The process host order clock's stamp at each tick: `nsAt[tick - 1]`. */
  readonly nsAt: HostOrderStamp[]
}

const UNSTAMPED: HostOrderFields = Object.freeze({ sentOrder: null, doneOrder: null })
/** Round-scoped: entries die with their `RoundState`. */
const ORDER_OF_ROUND = new WeakMap<RoundState, RoundOrder>()

function roundOrder(state: RoundState): RoundOrder {
  const known = ORDER_OF_ROUND.get(state)
  if (known) return known
  const fresh: RoundOrder = { tick: 0, byId: new Map(), clockAt: [], nsAt: [] }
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
  o.clockAt.push(crossSiteHostNow())
  o.nsAt.push(processHostOrderClock().stamp())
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

/** The host-clock span of a stamped exchange (its send / completion ticks' clock), `null` when unstamped. */
export function roundHostClockSpan(
  state: RoundState,
  exchangeId: string,
): { readonly sent: number; readonly done: number } | null {
  const o = ORDER_OF_ROUND.get(state)
  const stamps = o?.byId.get(exchangeId)
  if (o === undefined || stamps === undefined) return null
  const at = (tick: number | null) => (tick === null ? undefined : o.clockAt[tick - 1])
  const [sent, done] = [at(stamps.sentOrder), at(stamps.doneOrder)]
  return sent === undefined || done === undefined ? null : { sent, done }
}

/** One stamped exchange's send / completion instants on the process host order clock (one epoch). */
export interface RoundHostNsSpan {
  readonly exchangeId: string
  readonly orderEpochId: HostOrderStamp['orderEpochId']
  readonly sentNs: string
  readonly doneNs: string
}

/** The process-clock span of a stamped exchange (`null`: unstamped, or its two stamps straddle epochs). */
export function roundHostNsSpan(state: RoundState, exchangeId: string): RoundHostNsSpan | null {
  const o = ORDER_OF_ROUND.get(state)
  const stamps = o?.byId.get(exchangeId)
  if (o === undefined || stamps === undefined) return null
  const at = (tick: number | null) => (tick === null ? undefined : o.nsAt[tick - 1])
  const [sent, done] = [at(stamps.sentOrder), at(stamps.doneOrder)]
  if (sent === undefined || done === undefined || sent.orderEpochId !== done.orderEpochId)
    return null
  const { orderEpochId } = sent
  return { exchangeId, orderEpochId, sentNs: sent.monotonicNs, doneNs: done.monotonicNs }
}

/** The run ledger's n14 order of one recorded witness: completion `seq` and ledger completions seen at dispatch. */
export interface WitnessDispatchOrder {
  readonly seq: number
  readonly sentAfter: number
}

/** One validated dispatch order spaced `slots` integers per fact-log completion (`done = slots*seq`, sent just below). */
function spacedDispatchOrder(o: WitnessDispatchOrder | null, slots: 2 | 4): HostOrderFields {
  if (!o || !Number.isSafeInteger(o.seq) || !Number.isSafeInteger(o.sentAfter)) return UNSTAMPED
  if (o.sentAfter < 0 || o.sentAfter >= o.seq) return UNSTAMPED
  return Object.freeze({ sentOrder: slots * o.sentAfter + slots - 1, doneOrder: slots * o.seq })
}

/**
 * Pre-round ledger witness stamps (host-recorded before this round; foreign hops during it are the origin quiesce
 * gate's), each its own span on one axis below every {@link afterPreRound}-shifted round stamp: `sent = 2*sentAfter+1`,
 * `done = 2*seq`, so `a.done < b.sent` iff `a.seq <= b.sentAfter` (b was dispatched after a completed: the ledger's own
 * post-denial rule, never completion order). An unknown or out-of-range order stays unstamped (fail closed).
 */
export const preRoundHostOrder = (o: WitnessDispatchOrder | null): HostOrderFields =>
  spacedDispatchOrder(o, 2)

/**
 * DB-BINDING S2: the tenancy view's run-wide exchange stamps (`prove-prior-run-grants.ts`), the same dispatch rule as
 * {@link preRoundHostOrder} spaced 4 integers per fact-log completion: `4s` the completion of fact `s`, `4s+1` / `4s+2`
 * a host DB read begun / ended with `s` the high-water ({@link runAxisDbReadSpan}), `4s+3` the dispatch of an exchange
 * sent with `s` the high-water. The 2-slot axis leaves no integer between one completion and the next dispatch, so a DB
 * read there could never order strictly; `a.done < b.sent` iff `a.seq <= b.sentAfter` on both.
 */
export const runAxisHostOrder = (o: WitnessDispatchOrder | null): HostOrderFields =>
  spacedDispatchOrder(o, 4)

/**
 * DB-BINDING S2: a host DB read on the same run-wide axis as {@link runAxisHostOrder}'s exchange stamps, from the fact
 * log's high-water when the read began (`startHighWater`) and ended (`endHighWater`): `[4*start+1, 4*end+2]`. A fact
 * completed before the read began (`seq <= startHighWater`) orders before it; an exchange dispatched with
 * `sentAfter >= endHighWater` orders after it. One dispatched DURING the read with no completion in between reads as
 * after it, so the caller voids any read a round hop was dispatched inside (its round ticks), and a foreign hop's write
 * is the origin quiesce gate's. `null`: a negative, unsafe or reversed high-water (fail closed).
 */
export function runAxisDbReadSpan(
  startHighWater: number,
  endHighWater: number,
): { readonly startOrder: number; readonly endOrder: number } | null {
  const ok = (n: number) => Number.isSafeInteger(n) && n >= 0
  if (!ok(startHighWater) || !ok(endHighWater) || endHighWater < startHighWater) return null
  return Object.freeze({
    startOrder: 4 * startHighWater + 1,
    endOrder: 4 * endHighWater + 2,
  })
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
