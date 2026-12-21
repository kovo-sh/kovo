/**
 * ci-auto-heal's red-lock gate, evaluated before the heal loop AND at the start of every attempt (and before the owned
 * fix): a lock written mid-run is seen before the next dispatch, so no attempt or owned fix is spent during an
 * operator freeze. A merge-stream `BLOCKED_RED_MAIN` landing (the lock appeared while its gate ran) is the same stop,
 * never a `merge_rejected` heal failure. Every stop is ONE `heal_stopped_red_lock` ledger row
 * (`merge-queue-daemon.mjs --status`, lib/ci-red-status.mts).
 */
import { ciHealMayWaiveRedLock, readRedLock } from './main-red-lock-ownership.mts'
import { MERGE_STATUS } from './merge-status.mts'

/** `open`: dispatch may run and lands with `--clear-red-lock-if <waiveLock>` ('none': no lock on disk). */
export type HealLockGate =
  | { readonly kind: 'open'; readonly waiveLock: string }
  | { readonly kind: 'blocked'; readonly lockSource: string; readonly lockToken: string }

/** Only a heal-waivable lock (CI / merge-train signal) is waived; a manual / operator / unknown lock blocks. */
export function healLockGate(lockFile: string): HealLockGate {
  const lock = readRedLock(lockFile)
  if (!lock) return { kind: 'open', waiveLock: 'none' }
  if (ciHealMayWaiveRedLock(lock)) return { kind: 'open', waiveLock: lock.token }
  return { kind: 'blocked', lockSource: lock.source || 'manual', lockToken: lock.token }
}

/** merge-stream refused the landing because main is (or became) locked red. */
export function mergeBlockedRedMain(status: unknown): boolean {
  return status === MERGE_STATUS.BLOCKED_RED_MAIN
}
