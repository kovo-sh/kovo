/**
 * BH83 host-ordered custody windows. Pure, sync, zero-I/O leaf: no imports, clock, randomness or mutable state.
 *
 * Kernel `seq` is completion-ordered (the prove host stamps it when a response lands and round hops run
 * concurrently), so `open.seq < x.seq < close.seq` misses a write that commits inside a window but responds after it,
 * and seq-ordered custody steps may still overlap. The prove host stamps one monotonic per-round counter when it hands
 * a request to the transport (`sent`) and when the response lands (`done`); windows and chronology compare those
 * stamps (exact host event order, never wall-clock milliseconds). Fail closed: once a compared arm is stamped, an
 * unstamped exchange or a partially stamped window counts as overlapping; only wholly unstamped inputs (untimed
 * simulation transcripts) stay seq-only.
 */

/** Host event-order stamps of one exchange (`sent < done`). */
export interface HostOrder {
  readonly sent: number
  readonly done: number
}

/** A placed exchange: completion-ordered `seq` plus its host order stamps (`null` = unstamped). */
export interface WindowArm {
  readonly seq: number
  readonly hostOrder: HostOrder | null
}

const stamp = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0

/** Validated stamps: non-negative safe integers with `sent < done`, else `null` (unstamped). */
export function hostOrderOf(sent: unknown, done: unknown): HostOrder | null {
  return stamp(sent) && stamp(done) && sent < done ? Object.freeze({ sent, done }) : null
}

/**
 * `a` surely completed before `b` was sent: seq-ordered and, once either is stamped, both stamped with
 * `a.done < b.sent` (a one-sided stamp fails closed). Wholly unstamped pairs stay seq-only.
 */
export function precedes(a: WindowArm, b: WindowArm): boolean {
  if (!(a.seq < b.seq)) return false
  if (a.hostOrder === null && b.hostOrder === null) return true
  return a.hostOrder !== null && b.hostOrder !== null && a.hostOrder.done < b.hostOrder.sent
}

/**
 * `x` may have taken effect between window arms `open` and `close` (`null` = unbounded on that side): seq strictly
 * inside, or its host order overlaps `[min sent, max done]` over `open`, `close` and the window's other cited `arms`.
 * Callers never pass a cited arm as `x`.
 */
export function mayLieInWindow(
  x: WindowArm,
  open: WindowArm | null,
  close: WindowArm | null,
  arms: readonly WindowArm[] = [],
): boolean {
  if ((open === null || x.seq > open.seq) && (close === null || x.seq < close.seq)) return true
  const cited = [open, close, ...arms].filter((a): a is WindowArm => a !== null)
  const orders = cited.flatMap(a => (a.hostOrder ? [a.hostOrder] : []))
  if (orders.length === 0) return false
  if (orders.length < cited.length || x.hostOrder === null) return true
  const lo = open === null ? -Infinity : Math.min(...orders.map(o => o.sent))
  const hi = close === null ? Infinity : Math.max(...orders.map(o => o.done))
  return x.hostOrder.done > lo && x.hostOrder.sent < hi
}
