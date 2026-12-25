/**
 * The run's fork source over a loopback sim target (`RunForkSource` `port`): `S_0` is frozen from the live twin on the
 * first prewarm or fork, every fork is its own copy of it on its own loopback port, and one standby is kept while the
 * prewarm signal lives. The container engine is the only thing replaced; boots take virtual time.
 */
import type { HostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import type { RunForkSource } from '../../src/server/engine/live-bootstrap.ts'
import type { ForkUnavailable } from '../../src/server/runtime/lab/lab-fork-pool-types.ts'
import type { LabRunAttachScope } from '../../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import type {
  LabForkPort,
  LabForkUniverse,
} from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import { checkoutFaultOf } from '../../src/server/runtime/lab/lab-s0-forkability.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import { forkableAtS0 } from '../helpers/forkable-at-s0.ts'
import type { LoopbackSimTarget } from './sim-transport.ts'
import type { RecordsApp } from './synth-records-twin.ts'
import { pooledFork } from '../helpers/fork-db-ports.ts'

/** What the simulated engine does with a fork. */
export type SimForkBehavior =
  | { readonly kind: 'forkable' }
  /** Every prewarm and checkout is refused. */
  | {
      readonly kind: 'unavailable'
      readonly reason: Extract<ForkUnavailable['reason'], 'fork_peers_unreachable'>
    }
  /** Every boot takes `bootMs` of the run's clock. */
  | { readonly kind: 'slow_boot'; readonly bootMs: number }
  /** A fork's own teardown rejects and leaves it serving; the run's teardown still reaps it. */
  | { readonly kind: 'dispose_fails' }

export interface SimForkPortOptions {
  readonly runtime: HostRuntime
  readonly target: LoopbackSimTarget
  readonly behavior: SimForkBehavior
}

/** `claimed` -> `checked_out` is one checkout's wait; `reaped`: still open when the run's teardown closed it. */
export interface SimForkEvent {
  readonly kind: 'claimed' | 'booted' | 'checked_out' | 'disposed' | 'dispose_failed' | 'reaped'
  readonly forkId: string
  readonly atMs: number
}

export interface SimForkPortHandle {
  readonly forkSource: Extract<RunForkSource, { readonly kind: 'port' }>
  /** Every fork's lifecycle, in order. */
  readonly events: readonly SimForkEvent[]
}

interface Launch {
  readonly forkId: string
  readonly ready: Promise<LabForkUniverse>
}

interface RunForks {
  s0: RecordsApp | null
  /** The one standby: booting or ready, not yet checked out. */
  standby: Launch | null
  /** Keeps a standby armed while it is live. */
  prewarm: AbortSignal | null
  /** Every launch not yet settled, so a run teardown outlives none of them. */
  readonly launches: Set<Promise<LabForkUniverse>>
  readonly open: Set<string>
}

const bootMsOf = (behavior: SimForkBehavior): number => {
  switch (behavior.kind) {
    case 'slow_boot':
      return behavior.bootMs
    case 'forkable':
    case 'unavailable':
    case 'dispose_fails':
      return 0
    default:
      return assertNever(behavior)
  }
}

export function createSimForkPort(opts: SimForkPortOptions): SimForkPortHandle {
  const { runtime, target, behavior } = opts
  const events: SimForkEvent[] = []
  const log = (kind: SimForkEvent['kind'], forkId: string): void =>
    void events.push({ kind, forkId, atMs: runtime.monotonicNow() })
  /** Attached and booted labs tear down separately, as the LabRunner's two fork coordinators do. */
  const runs: Readonly<Record<LabRunAttachScope['kind'], Map<string, RunForks>>> = {
    attach_origin: new Map(),
    lab: new Map(),
    no_lab: new Map(),
  }
  let minted = 0

  const close = (run: RunForks, forkId: string, kind: 'disposed' | 'reaped'): void => {
    if (!run.open.delete(forkId)) return
    target.closeFork(forkId)
    log(kind, forkId)
  }
  const boot = async (
    run: RunForks,
    forkId: string,
    signal: AbortSignal,
  ): Promise<LabForkUniverse> => {
    const s0 = (run.s0 ??= target.freeze())
    const bootMs = bootMsOf(behavior)
    if (bootMs > 0) await runtime.sleep(bootMs, signal)
    signal.throwIfAborted()
    const origin = target.openFork(forkId, s0)
    run.open.add(forkId)
    log('booted', forkId)
    const containerName = `kovo-lab-fork-${forkId}`
    return pooledFork(
      {
        forkId,
        backend: 'sqlite_tmpfs',
        origin,
        containerName,
        connections: [{ engine: 'sqlite', container: 'sim-target', file: ':memory:' }],
        fsSentinel: { kind: 'not_mounted' },
      },
      async () => {
        if (behavior.kind !== 'dispose_fails') return close(run, forkId, 'disposed')
        log('dispose_failed', forkId)
        throw new AggregateError(
          [new Error(`container ${containerName} was not removed`)],
          `lab fork ${forkId} teardown failed`,
        )
      },
    )
  }
  const launch = (run: RunForks, signal: AbortSignal): Launch => {
    const forkId = `kovo_fork_${String((minted += 1)).padStart(16, '0')}`
    const ready = boot(run, forkId, signal)
    run.launches.add(ready)
    // Also marks a failed launch handled: its failure belongs to whoever awaits it.
    const settled = (): void => void run.launches.delete(ready)
    ready.then(settled, settled)
    return { forkId, ready }
  }
  /** Arm the standby (once) while the prewarm signal lives. */
  const armStandby = (run: RunForks): Launch | null => {
    if (run.prewarm === null || run.prewarm.aborted) return null
    return (run.standby ??= launch(run, run.prewarm))
  }
  const releaseStandby = (run: RunForks): void => {
    const { standby } = run
    run.standby = null
    standby?.ready.then(
      fork => close(run, fork.forkId, 'disposed'),
      () => {},
    )
  }

  const portOf = (run: RunForks): LabForkPort => ({
    forkability: async signal =>
      behavior.kind === 'unavailable'
        ? { kind: 'unsettled', fault: checkoutFaultOf(behavior.reason), detail: 'sim refusal' }
        : forkableAtS0(signal),
    prewarm: async signal => {
      if (behavior.kind === 'unavailable') return behavior
      if (signal.aborted) return { kind: 'aborted' }
      run.prewarm = signal
      signal.addEventListener('abort', () => releaseStandby(run), { once: true })
      try {
        await armStandby(run)?.ready
        return signal.aborted ? { kind: 'aborted' } : { kind: 'ready' }
      } catch (err) {
        if (signal.aborted) return { kind: 'aborted' }
        throw err
      }
    },
    fork: async signal => {
      if (behavior.kind === 'unavailable') return behavior
      const claimed = run.standby ?? launch(run, signal)
      run.standby = null
      log('claimed', claimed.forkId)
      const fork = await claimed.ready
      if (signal.aborted) {
        close(run, fork.forkId, 'disposed')
        throw signal.reason
      }
      log('checked_out', fork.forkId)
      armStandby(run)
      return { kind: 'forked', fork }
    },
  })
  const disposeRun = async (kind: LabRunAttachScope['kind'], runId: string): Promise<void> => {
    const run = runs[kind].get(runId)
    if (run === undefined) return
    runs[kind].delete(runId)
    run.prewarm = null
    releaseStandby(run)
    await Promise.allSettled([...run.launches])
    for (const forkId of [...run.open]) close(run, forkId, 'reaped')
  }
  return {
    events,
    forkSource: {
      kind: 'port',
      source: {
        forkPortFor: (runId, scope) => {
          const known = runs[scope.kind].get(runId)
          if (known !== undefined) return portOf(known)
          const run: RunForks = {
            s0: null,
            standby: null,
            prewarm: null,
            launches: new Set(),
            open: new Set(),
          }
          runs[scope.kind].set(runId, run)
          return portOf(run)
        },
        disposeAttachForks: runId => disposeRun('attach_origin', runId),
        disposeBootedForks: runId => disposeRun('lab', runId),
      },
    },
  }
}
