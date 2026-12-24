/**
 * What a run does with its warm standby slots (`layer: runtime`): arm and release them on the prewarm signal, take a
 * ready one, claim a warming one, re-admit a launched fork, and settle a failed or unwanted launch. Every operation
 * touches only the run's own `LiveRun` record; `lab-fork-run-state.ts` owns the lifetime, launches and refill.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { ForkReadmission } from './lab-fork-pg-route.ts'
import type { LabForkOutcome, LabForkUniverse } from './lab-fork-router.ts'
import type { LiveRun } from './lab-fork-run-entry.ts'
import type { LabForkStandbyKey, LabForkStarted } from './lab-fork-run-state.ts'
import type {
  LaunchedFork,
  ReadySlot,
  StandbyClaimant,
  StandbyRefill,
  StandbySettled,
  StandbySlot,
  WarmingSlot,
} from './lab-fork-standby-slot.ts'

/** A live run, whatever universe its router started: no standby operation reads it. */
type StandbyRun<K extends LabForkStandbyKey> = LiveRun<LabForkStarted, K>

export const REFILL_ENABLED: StandbyRefill = { kind: 'enabled' }

export function standbyLive<K extends LabForkStandbyKey>(run: StandbyRun<K>): boolean {
  return run.arm.kind === 'armed' && !run.arm.signal.aborted
}

export function armStandby<K extends LabForkStandbyKey>(
  run: StandbyRun<K>,
  signal: AbortSignal,
): void {
  disarmStandby(run)
  const onAbort = (): void => releaseStandbys(run)
  signal.addEventListener('abort', onAbort, { once: true })
  resumeRefill(run)
  run.arm = {
    kind: 'armed',
    signal,
    disarm: () => signal.removeEventListener('abort', onAbort),
  }
}

export function disarmStandby<K extends LabForkStandbyKey>(run: StandbyRun<K>): void {
  if (run.arm.kind === 'armed') run.arm.disarm()
  run.arm = { kind: 'unarmed' }
}

/**
 * The prewarm signal aborted, or the run has another target: stop refilling, cancel unclaimed warming launches,
 * dispose idle ready forks.
 */
export function releaseStandbys<K extends LabForkStandbyKey>(run: StandbyRun<K>): void {
  disarmStandby(run)
  for (const slot of [...run.standbys]) releaseStandby(run, slot, 'lab fork standby released')
}

/** Drop one standby nobody claimed: cancel its warming launch or dispose its ready fork. */
export function releaseStandby<K extends LabForkStandbyKey>(
  run: StandbyRun<K>,
  slot: StandbySlot<K>,
  reason: string,
): void {
  switch (slot.state) {
    case 'warming':
      if (slot.claimant !== null) return // the claimed launch finishes for its caller
      run.standbys.delete(slot)
      slot.cancel.abort(new Error(reason))
      return
    case 'ready':
      run.standbys.delete(slot)
      trackTeardown(run, slot.fork.dispose())
      return
    default:
      return assertNever(slot)
  }
}

/** Take the oldest ready standby launched for `key` out of the run (synchronous: no two callers get one fork). */
export function takeReady<K extends LabForkStandbyKey>(
  run: StandbyRun<K>,
  key: K,
): ReadySlot<K> | undefined {
  for (const slot of run.standbys) {
    if (slot.state !== 'ready' || slot.key.id !== key.id) continue
    run.standbys.delete(slot)
    return slot
  }
  return undefined
}

/** The oldest warming standby launched for `key` that no caller holds. */
export function unclaimedWarming<K extends LabForkStandbyKey>(
  run: StandbyRun<K>,
  key: K,
): WarmingSlot<K> | undefined {
  for (const slot of run.standbys)
    if (slot.state === 'warming' && slot.claimant === null && slot.key.id === key.id) return slot
  return undefined
}

/** Track a background teardown: `disposeRun` awaits it and rethrows its failure. */
export function trackTeardown<K extends LabForkStandbyKey>(
  run: StandbyRun<K>,
  teardown: Promise<void>,
): void {
  const tracked = teardown.catch((error: unknown) => void run.failures.push(error))
  run.inflight.add(tracked)
  void tracked.finally(() => run.inflight.delete(tracked))
}

/**
 * Re-admit a just-launched warming standby for its claimant while the run still holds it, so the claimant's abort
 * keeps handing the launch back; a new claimant that took over meanwhile gets its own check.
 */
export async function readmitForClaimant<K extends LabForkStandbyKey>(
  run: StandbyRun<K>,
  slot: WarmingSlot<K>,
  launched: LaunchedFork,
): Promise<ForkReadmission> {
  for (;;) {
    const { claimant } = slot
    if (claimant === null || run.lifetime.signal.aborted) return { kind: 'admitted' }
    const bound = AbortSignal.any([claimant.signal, run.lifetime.signal])
    try {
      const verdict = await launched.readmit(bound)
      if (verdict.kind === 'unavailable' || slot.claimant === claimant) return verdict
    } catch (error) {
      if (!bound.aborted) throw error
    }
  }
}

/** Re-admit a launched fork before it is handed over; a failed check (or an aborted caller) disposes it and rejects. */
export async function readmitLaunched<K extends LabForkStandbyKey>(
  run: StandbyRun<K>,
  launched: LaunchedFork,
  signal: AbortSignal,
): Promise<ForkReadmission> {
  try {
    return await launched.readmit(AbortSignal.any([signal, run.lifetime.signal]))
  } catch (error) {
    trackTeardown(run, launched.fork.dispose())
    throw error
  }
}

/** Hand the warming standby to this caller; its abort hands the launch back to the run. */
export function claimWarming<K extends LabForkStandbyKey>(
  run: StandbyRun<K>,
  slot: WarmingSlot<K>,
  signal: AbortSignal,
): Promise<LabForkOutcome> {
  return new Promise<LabForkOutcome>((resolve, reject) => {
    if (signal.aborted) return reject(signal.reason as unknown)
    const onAbort = (): void => {
      if (slot.claimant !== claimant) return
      slot.claimant = null
      // Unclaimed again with no live prewarm signal: nothing wants the launch any more.
      if (run.standbys.has(slot) && !standbyLive(run))
        releaseStandby(run, slot, 'lab fork standby released')
      reject(signal.reason as unknown)
    }
    const claimant: StandbyClaimant = {
      signal,
      resolve: outcome => {
        signal.removeEventListener('abort', onAbort)
        resolve(outcome)
      },
      reject: err => {
        signal.removeEventListener('abort', onAbort)
        reject(err)
      },
    }
    slot.claimant = claimant
    signal.addEventListener('abort', onAbort, { once: true })
  })
}

/** The drained DB pool had time to mint: refill may launch again (a disabled refill stays disabled). */
export function resumeRefill<K extends LabForkStandbyKey>(run: StandbyRun<K>): void {
  if (run.refill.kind === 'pool_drained') run.refill = REFILL_ENABLED
}

export function failStandby<K extends LabForkStandbyKey>(
  run: StandbyRun<K>,
  slot: WarmingSlot<K>,
  error: unknown,
): StandbySettled {
  run.standbys.delete(slot)
  const { claimant } = slot
  slot.claimant = null
  if (claimant !== null) claimant.reject(error)
  // A cancelled (released / stale / disposed) launch tore itself down: that abort is not an engine failure.
  if (slot.cancel.signal.aborted || run.lifetime.signal.aborted) return 'dropped'
  run.refill = { kind: 'disabled', cause: { kind: 'failed', error } }
  return 'dropped'
}

/** A standby fork nobody claimed and the run no longer wants: tear it down, recording any failure. */
export async function disposeOrphan<K extends LabForkStandbyKey>(
  run: StandbyRun<K>,
  fork: LabForkUniverse,
): Promise<void> {
  await fork.dispose().catch((error: unknown) => void run.failures.push(error))
}
