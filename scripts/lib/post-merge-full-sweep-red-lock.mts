/**
 * The post-merge full sweep's `main-red.lock` stamp, bound to the head the sweep actually tested.
 *
 * The local sweep (never GitHub Verify, whose red locks nothing) tests base head S for minutes; meanwhile
 * the train may land on top of S. `main-red.lock` freezes
 * the train until the lock's head recovers, so a lock naming S after the base moved past it waits on an untested head
 * (recovery only re-checks on the next enqueue). Right before stamping, the base heads are re-read: the lock is written
 * only while S is still a base head (local `<base>` or `origin/<base>`). A moved base records the confirmed red result
 * on S WITHOUT a lock (`not_locked`): the newer head is still owed its own sweep, which locks it if it is red too. A
 * base-head read fault is no fact that main moved: it fails closed and locks S (tested, confirmed red), logging the
 * fault; a read error never decides "not red".
 */
import { writeMainRedLock } from './merge-batch-main-red.mts'
import type { SweepRedLock } from './post-merge-full-sweep-ledger.mts'

export function stampSweptRedLock(o: {
  readonly lockFile: string
  readonly base: string
  readonly sha: string
  readonly tests: readonly string[]
  /** Red gate checks (merge-batch-main-red.mts `writeMainRedLock`); the sweep stamps tests only. */
  readonly checks: readonly string[]
  /** The base's current heads (post-merge-full-sweep.mts `baseHeads`); a throw is a read fault. */
  readonly heads: () => readonly string[]
  readonly say: (line: string) => void
}): SweepRedLock {
  const lock = (): SweepRedLock => {
    writeMainRedLock(o.lockFile, {
      base: o.base,
      baseSha: o.sha,
      tests: o.tests,
      checks: o.checks,
      at: new Date().toISOString(),
    })
    return { kind: 'locked', file: o.lockFile }
  }
  let heads: readonly string[]
  try {
    heads = o.heads()
  } catch (err) {
    const reason = `base_heads_unreadable: ${(err as Error).message}`
    o.say(
      `POST_MERGE_FULL_SWEEP_RED_LOCK_ON_READ_FAULT sha=${o.sha} reason=${JSON.stringify(reason)} ` +
        '(fail closed: the swept head is tested and confirmed red)',
    )
    return lock()
  }
  if (!heads.includes(o.sha)) {
    o.say(
      `POST_MERGE_FULL_SWEEP_RED_NOT_LOCKED sha=${o.sha} reason=base_moved heads=${heads.join(',')} ` +
        '(the current head owes its own sweep; never a lock on an untested head)',
    )
    return { kind: 'not_locked', reason: 'base_moved', heads }
  }
  return lock()
}
