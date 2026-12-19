/**
 * KILL-RETRIES-AND-TRAIN-CHURN b: auto-expire a `stale_tip` after-branch park in the dispatch queue
 * (kovo-dispatch-lease-queue.mts). `stale_tip` (landed-on-main.mts) is an after-branch that already landed with a
 * tip committed BEFORE the wait registered: the freshness rule parks it because stream names are reused and a
 * newer dispatch of the same stream may still be coming. Nothing ever releases that park when no such dispatch
 * exists, so a job sat in QUEUE_WAIT for the full 2h budget with 0 worker runs.
 *
 * The verdict, judged only after the queue found NO live work on the stream (no busy node in a live `--dag` run,
 * no live process holding the stream's dispatch claim):
 *   - the stream's last recorded claim holder (`<claim>.holder`) is alive -> hold (a live owner between passes is
 *     respected: it may still re-cut the stream);
 *   - the recorded holder process is dead -> reap now (the last dispatch of that stream ended; the landed tip is
 *     the newest work under that name);
 *   - no holder record -> reap once the stream stayed quiet (no in-flight / claim-held sighting) for
 *     STALE_TIP_REAP_AFTER_SEC.
 * Every reap logs `QUEUE_LOCK_REAPED reason=stale_tip ...` once and admits the branch as landed.
 */

/** Quiet window before a stale_tip park with no holder record is expired (no heartbeat, no live owner). */
export const STALE_TIP_REAP_AFTER_SEC = 900

/** The stream's last recorded dispatch-claim holder. */
export type StaleTipHolder =
  | { readonly kind: 'alive'; readonly pid: number }
  | { readonly kind: 'dead'; readonly pid: number }
  | { readonly kind: 'unrecorded' }

export type StaleTipReapVerdict =
  | { readonly kind: 'reap'; readonly basis: 'dead-holder' | 'expired' }
  | { readonly kind: 'hold' }

/** Pure verdict for one quiet `stale_tip` branch (see the header). */
export function staleTipReapVerdict(
  holder: StaleTipHolder,
  quietSec: number,
  reapAfterSec: number = STALE_TIP_REAP_AFTER_SEC,
): StaleTipReapVerdict {
  switch (holder.kind) {
    case 'alive':
      return { kind: 'hold' }
    case 'dead':
      return { kind: 'reap', basis: 'dead-holder' }
    case 'unrecorded':
      return quietSec >= reapAfterSec ? { kind: 'reap', basis: 'expired' } : { kind: 'hold' }
    default: {
      const never: never = holder
      throw new Error(`staleTipReapVerdict: unknown holder ${JSON.stringify(never)}`)
    }
  }
}

/** The `QUEUE_LOCK_REAPED` line for a reaped branch. */
export function staleTipReapLine(o: {
  readonly label: string
  readonly branch: string
  readonly tip: string
  readonly holder: StaleTipHolder
  readonly basis: 'dead-holder' | 'expired'
  readonly quietSec: number
}): string {
  const holder = o.holder.kind === 'unrecorded' ? 'none' : `${o.holder.kind}:${o.holder.pid}`
  return (
    `[kovo-dispatch] QUEUE_LOCK_REAPED${o.label} reason=stale_tip branch=${o.branch} ` +
    `tip=${o.tip.slice(0, 12)} basis=${o.basis} holder=${holder} quiet_s=${o.quietSec}`
  )
}
