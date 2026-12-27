/**
 * Fork fakes' DB snapshot ports (Council 2 M6): every checked-out `ProveForkUniverse` carries the snapshot port over
 * its OWN databases. A fake fork with no database of its own carries {@link NO_FORK_DB}; a lab `LabForkPort` reaches
 * the prove host through the production run binding ({@link boundForkUniverse}), exactly as a live run session's does.
 */
import { independentBootOf } from '../../src/server/core/ports/fork-entropy.ts'
import { resolveLabForkStandbyDepth } from '../../src/server/run-safety-budgets.ts'
import type { LabForkStandbySizing } from '../../src/server/run-safety-budgets.ts'
import { runForkUniverseBinding } from '../../src/server/orchestration/run-fork-prewarm.ts'
import type { ForkDbSnapshotBinder } from '../../src/server/orchestration/run-fork-prewarm.ts'
import type {
  LabForkPort,
  LabForkUniverse,
  LaunchedForkUniverse,
} from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import { openForkLifetime } from '../../src/server/runtime/lab/lab-fork-lifetime.ts'
import type {
  ForkLease,
  ForkSupplyDemand,
  ForkVitality,
  PoolLaunchOutcome,
} from '../../src/server/runtime/lab/lab-fork-pool-types.ts'
import { CLEAN_S0_HEAP } from '../../src/server/runtime/lab/lab-fork-warm-pod.ts'
import type { WarmPodResetPort } from '../../src/server/runtime/lab/lab-fork-warm-pod.ts'
import type { ProveDbSnapshotPort } from '../../src/server/verify/coding-prove/prove-host-ports.ts'

/** A fake fork's snapshot port: it holds no database the host can read (its DB brackets fail closed). */
export const NO_FORK_DB: ProveDbSnapshotPort = Object.freeze({
  kind: 'unavailable',
  reason: 'test_fork_db_unbound',
})

/** A fake fork's reset port: nothing puts its state back, so a round that drifts it goes cold. */
export const NO_WARM_RESET: WarmPodResetPort = Object.freeze({
  kind: 'unbound',
  reason: 'test_fork_reset_unbound',
})

/** A fake fork's entropy: an independent boot, as every container the host engine starts. */
export const OWN_BOOT = independentBootOf({
  engine: { kind: 'host' },
  containerId: 'c-test-fork',
  startedAt: '2026-01-01T00:00:00Z',
})

/** A fake fork's pod facts: nobody dialed it, its app can persist nothing, and nothing puts its DB back. */
export const FRESH_FORK_POD = Object.freeze({
  warmReset: NO_WARM_RESET,
  writeSurface: { rootfs: 'read_only', writableMounts: [], clonedMounts: [] },
  heap: CLEAN_S0_HEAP,
  entropy: OWN_BOOT,
} satisfies Pick<LaunchedForkUniverse, 'warmReset' | 'writeSurface' | 'heap' | 'entropy'>)

const GIB = 1024 ** 3

/** A scripted pool engine's sizing: 1-CPU forks of `forkBytes` on a `hostCpus` host with `available()` memory left. */
export const testForkSizing =
  (forkBytes = GIB, available: () => number = () => 64 * GIB, hostCpus = 64) =>
  (
    _runId: string,
    _started: unknown,
    _key: unknown,
    demand: ForkSupplyDemand,
  ): LabForkStandbySizing =>
    resolveLabForkStandbyDepth({
      ...demand,
      forkMemoryBytes: forkBytes,
      hostAvailableBytes: available(),
      ...{ hostCpus, forkCpus: 1 },
    })

/** A fake fork's vitality: its containers never die on their own. */
export const FORK_ALIVE = async (): Promise<ForkVitality> => ({ kind: 'alive' })

/** A fake fork as a cold checkout delivers it: always alive, and nobody ever needs its memory. */
export const FORK_IDLE = Object.freeze({
  servedFrom: 'cold_launch',
  isAlive: FORK_ALIVE,
  markReclaimable: () => () => {},
} satisfies Pick<LabForkUniverse, 'servedFrom' | 'isAlive' | 'markReclaimable'>)

/**
 * A fake fork as its caller holds it: `launched` on the real fork lifetime, whose teardown is `dispose` (a throw
 * rejects the caller's `dispose`). Its containers never die on their own.
 */
export function pooledFork(
  launched: Omit<LaunchedForkUniverse, keyof typeof FRESH_FORK_POD>,
  dispose: () => Promise<void>,
): LabForkUniverse {
  const lifetime = openForkLifetime(launched.forkId, async () => {
    await dispose()
    return { kind: 'gone', faults: [] }
  })
  return {
    ...launched,
    ...FRESH_FORK_POD,
    lifetime,
    ...FORK_IDLE,
    dispose: async () => {
      const outcome = await lifetime.close()
      const [error] = outcome.kind === 'gone' ? outcome.faults : outcome.errors
      if (error !== undefined) throw error
    },
  }
}

/** A scripted launch as the pool receives it: `launched` on its real lifetime, always alive, torn down by `dispose`. */
export function pooledLaunch(
  launched: Omit<LaunchedForkUniverse, keyof typeof FRESH_FORK_POD>,
  dispose: () => Promise<void>,
  readmit: ForkLease<LaunchedForkUniverse>['readmit'] = async () => ({ kind: 'admitted' }),
): PoolLaunchOutcome<LaunchedForkUniverse> {
  const lifetime = openForkLifetime(launched.forkId, async () => {
    await dispose()
    return { kind: 'gone', faults: [] }
  })
  const universe = { ...launched, ...FRESH_FORK_POD }
  return { kind: 'launched', lease: { universe, readmit, vitality: FORK_ALIVE, lifetime } }
}

const noForkDb: ForkDbSnapshotBinder = () => NO_FORK_DB

/** `port` bound the way a live run session binds it: each checked-out fork gains its `forkDb` snapshot port. */
export function boundForkUniverse(port: LabForkPort, forkDb: ForkDbSnapshotBinder = noForkDb) {
  const bound = runForkUniverseBinding(
    { forkPortFor: () => port },
    'test-run',
    { kind: 'lab' },
    forkDb,
  )
  if (bound.kind !== 'bound') throw new Error(`fork universe not bound: ${bound.kind}`)
  return bound
}
