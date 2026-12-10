import { AsyncLocalStorage } from 'node:async_hooks'

/**
 * Per-run local-lab exclusivity lease. A Gate-6 patch trial temporarily serves UNCOMMITTED patched code from the
 * run's lab container (apply → retest → inverse-diff rollback); any Verify-Fix retest that replays against the lab
 * in that window would observe the trial patch and could record `fixed` for code the operator never merged. Every
 * lab mutation (`rebuildWithPatch`) and every Verify-Fix retest therefore runs under this one FIFO lease keyed by
 * run id. The registry is process-wide because the container supervisor is process-shared: two `LabRunner`
 * instances for the same run must still exclude each other.
 *
 * Reentrant within one async context: a patch trial that holds the lease may call `rebuildWithPatch` (which
 * self-leases) for the patch, the inverse diff, and the identity-rebuild recovery without deadlocking.
 */
export type LabLeaseHolder = 'patch_trial' | 'verify_fix_retest'

interface LeaseTail {
  readonly tail: Promise<void>
}

const leaseTails = new Map<string, LeaseTail>()
const activeHolders = new Map<string, LabLeaseHolder>()
const heldInContext = new AsyncLocalStorage<ReadonlySet<string>>()

function abortReason(signal: AbortSignal): Error {
  return signal.reason instanceof Error
    ? signal.reason
    : new Error('Lab exclusivity lease wait aborted.')
}

function waitForPredecessor(prev: Promise<void>, signal: AbortSignal | undefined): Promise<void> {
  if (!signal) return prev
  if (signal.aborted) return Promise.reject(abortReason(signal))
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => reject(abortReason(signal))
    signal.addEventListener('abort', onAbort, { once: true })
    prev.then(
      () => {
        signal.removeEventListener('abort', onAbort)
        resolve()
      },
      err => {
        signal.removeEventListener('abort', onAbort)
        reject(err)
      },
    )
  })
}

/**
 * Run `fn` holding the run's exclusive lab lease. Waiters queue FIFO; an aborted waiter leaves the queue without
 * ever running `fn` (successors still wait for the holder ahead of it). The lease is released — and the run's
 * registry entries disposed — when `fn` settles, so a patch trial must wrap apply AND rollback in one call.
 */
export async function withLabExclusiveLease<T>(
  runId: string,
  holder: LabLeaseHolder,
  fn: () => Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  const held = heldInContext.getStore()
  if (held?.has(runId)) return fn()

  const prev = leaseTails.get(runId)?.tail ?? Promise.resolve()
  let release!: () => void
  const gate = new Promise<void>(resolve => {
    release = resolve
  })
  const entry: LeaseTail = {
    tail: prev.then(async () => {
      await gate
      // An aborted waiter still represents its predecessor until both have released.
      if (leaseTails.get(runId) === entry) leaseTails.delete(runId)
    }),
  }
  leaseTails.set(runId, entry)
  let acquired = false
  try {
    await waitForPredecessor(prev, signal)
    acquired = true
    activeHolders.set(runId, holder)
    return await heldInContext.run(new Set([...(held ?? []), runId]), fn)
  } finally {
    if (acquired) activeHolders.delete(runId)
    release()
  }
}

/** True while a Gate-6 patch trial holds the run's lab lease (the lab may be serving uncommitted patched code). */
export function isPatchTrialActive(runId: string): boolean {
  return activeHolders.get(runId) === 'patch_trial'
}
