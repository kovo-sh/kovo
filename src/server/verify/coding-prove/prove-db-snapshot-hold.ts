/**
 * Host instrumentation time of a proof round (`layer: verify`): the DB-snapshot bracket reads and target-log reads the
 * host makes around a script's own requests run with the round clock paused, so they never spend the script's budget.
 */
import type { ProveHostCore } from './prove-host-core.ts'
import type { ProveRoundClock } from './prove-realm-microtasks.ts'

/** Run one host instrumentation `read` with the round clock paused (`ProveRoundClock.holdForDbSnapshot`). */
export async function heldForDbSnapshot<T>(
  core: Pick<ProveHostCore, 'onCounter'>,
  clock: Pick<ProveRoundClock, 'holdForDbSnapshot'>,
  read: () => Promise<T>,
): Promise<T> {
  const release = clock.holdForDbSnapshot()
  try {
    return await read()
  } finally {
    const credit = release()
    if (credit.creditedMs > 0)
      core.onCounter?.('coding_prove.db_snapshot_wait_credited_ms', credit.creditedMs)
    if (credit.uncreditedMs > 0)
      core.onCounter?.('coding_prove.db_snapshot_wait_credit_exhausted_ms', credit.uncreditedMs)
  }
}
