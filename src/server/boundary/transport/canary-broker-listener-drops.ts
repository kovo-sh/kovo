/**
 * Dropped listener receipts of the canary broker (`layer: boundary`). A callback the broker's listeners never record
 * (an IP-rate-limited ingress answered `429` / an unrecorded DNS or TCP-sentinel hit, or a hit past a token's
 * per-token hit ceiling) leaves its watch unobserved: a silence check over that window can no longer tell "nothing
 * arrived" from "something arrived and was dropped". The broker stamps every drop here and the host relays the drops
 * inside a watch window verbatim, so a kernel silence check fails closed on them instead of reading them as silence.
 *
 * Drops are coalesced into `Retry-After` resolution buckets (HTTP `delay-seconds`, RFC 9110 §10.2.3): a window query
 * returns every bucket it overlaps, so coalescing only over-reports a drop (fails closed), never hides one.
 */

/** Why a listener receipt was dropped: the IP rate limit refused its ingress, or its token's hit list was full. */
export type ListenerDropCause = 'rate_limited' | 'token_hit_ceiling'

/** One coalesced drop bucket overlapping a queried window (`atMs` is clamped into the window). */
export interface ListenerDrop {
  readonly cause: ListenerDropCause
  readonly atMs: number
  readonly count: number
}

/** `Retry-After` carries whole `delay-seconds`, so a throttled sender retries no finer than this resolution. */
const RETRY_AFTER_RESOLUTION_MS = 1000

/** Broker-lifetime ledger of dropped listener receipts, keyed by cause and `Retry-After` bucket. */
export class ListenerDropLedger {
  private readonly buckets = new Map<
    string,
    { cause: ListenerDropCause; bucket: number; count: number }
  >()

  /** Pass an IP rate-limit decision through, stamping a `rate_limited` drop when it refused the ingress. */
  admit<T extends { readonly allowed: boolean }>(rate: T, atMs: number): T {
    if (!rate.allowed) this.record('rate_limited', atMs)
    return rate
  }

  record(cause: ListenerDropCause, atMs: number): void {
    // An unreadable clock stamp cannot be placed in any window: bucket it at 0 so every window query reports it.
    const bucket = Number.isSafeInteger(atMs) ? Math.floor(atMs / RETRY_AFTER_RESOLUTION_MS) : 0
    const key = `${cause}\0${bucket}`
    const prior = this.buckets.get(key)
    if (prior) prior.count += 1
    else this.buckets.set(key, { cause, bucket, count: 1 })
  }

  /** Every drop bucket overlapping the closed window `[openMs, closeMs]` (an unreadable window reports them all). */
  between(openMs: number, closeMs: number): readonly ListenerDrop[] {
    const readable = Number.isSafeInteger(openMs) && Number.isSafeInteger(closeMs)
    const out: ListenerDrop[] = []
    for (const { cause, bucket, count } of this.buckets.values()) {
      const start = bucket * RETRY_AFTER_RESOLUTION_MS
      const end = start + RETRY_AFTER_RESOLUTION_MS - 1
      if (readable && (end < openMs || start > closeMs) && bucket !== 0) continue
      const atMs = readable ? Math.min(Math.max(start, openMs), closeMs) : start
      out.push({ cause, atMs, count })
    }
    return out
  }
}
