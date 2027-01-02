/**
 * Host instrumentation time of a proof round (`layer: verify`): the DB-snapshot bracket reads and target-log reads the
 * host makes around a script's own requests run with the round clock paused, so they never spend the script's budget.
 */
import type { ProveHostCore } from './prove-host-core.ts'
import type { ProveDbSnapshotPort } from './prove-host-ports.ts'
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

export type BoundDbSnapshotPort = Extract<ProveDbSnapshotPort, { readonly kind: 'bound' }>

/**
 * `port` with every read under {@link heldForDbSnapshot}, so a bracket cannot read a database on the script's budget: a
 * discovery read (locate, grant scan, custody capture) pauses the clock exactly as a signed phase read does. A signed
 * read holds the clock around its port read too; the overlapping holds credit and count that time once.
 */
export function heldSnapshotPort(
  core: Pick<ProveHostCore, 'onCounter'>,
  clock: Pick<ProveRoundClock, 'holdForDbSnapshot'>,
  port: BoundDbSnapshotPort,
): BoundDbSnapshotPort {
  const held =
    <A extends readonly unknown[], R>(read: (...asked: A) => Promise<R>) =>
    (...asked: A): Promise<R> =>
      heldForDbSnapshot(core, clock, () => read(...asked))
  return {
    kind: 'bound',
    capture: held(port.capture),
    capturePlant: held(port.capturePlant),
    captureScope: held(port.captureScope),
    streamScope: held(port.streamScope),
    digestScope: held(port.digestScope),
    locate: held(port.locate),
    locateAddressedRows: held(port.locateAddressedRows),
    locateOwnedRows: held(port.locateOwnedRows),
    scanGrantRows: held(port.scanGrantRows),
    drainSessions: port.drainSessions,
  }
}
