/**
 * The container engine of a simulated lab, the only part of forking that is scripted: the real `LabForkPool` decides what
 * boots, who gets it and when it is reaped; this edge freezes `S_0` from the live twin, serves every fork as its own copy
 * of it on its own loopback port, and takes virtual time to boot one.
 */
import { labForkIds, textOf } from '../../src/server/core/ids/lab-ids.ts'
import type { HostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import type { RunForkSource } from '../../src/server/engine/live-bootstrap.ts'
import type {
  LabForkPort,
  LaunchedForkUniverse,
} from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import { openForkLifetime } from '../../src/server/runtime/lab/lab-fork-lifetime.ts'
import { LabForkPool } from '../../src/server/runtime/lab/lab-fork-pool.ts'
import type {
  ForkPoolEngine,
  ForkReapOutcome,
  ForkTemplateKey,
} from '../../src/server/runtime/lab/lab-fork-pool-types.ts'
import { noLabForkPort } from '../../src/server/runtime/lab/lab-no-lab-fork-port.ts'
import {
  type LabForkFault,
  S0Ledger,
  unsettled,
} from '../../src/server/runtime/lab/lab-s0-forkability.ts'
import type { WorkerBackend } from '../../src/server/runtime/sandbox/worker-backend.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import {
  attestCleanS0Heap,
  attestCloneGates,
} from '../../src/server/runtime/lab/vm/vm-clone-gates.ts'
import {
  FORK_ALIVE,
  FRESH_FORK_POD,
  NO_FORK_SENSORS,
  testForkSizing,
  testForkSql,
} from '../helpers/fork-db-ports.ts'
import { stubWorkerBackend, stubWorkerSession } from '../helpers/worker-backend-stub.ts'
import type { LoopbackSimTarget } from './sim-transport.ts'
import type { RecordsApp } from './synth-records-twin.ts'
import { noSqliteSearch } from '../helpers/hermetic-db-reads.ts'

/** A sandbox container that starts and stops; no command of a simulated worker ever reaches it. */
export const simWorkerBackend = (): WorkerBackend =>
  stubWorkerBackend({ openSession: async () => stubWorkerSession() })

/** What the simulated engine does with a fork. */
export type SimForkBehavior =
  | { readonly kind: 'forkable' }
  /** The survey never settles whether the target can fork, so every prewarm and checkout is refused. */
  | {
      readonly kind: 'unavailable'
      readonly reason: Extract<LabForkFault, 'fork_peers_unattested'>
    }
  /** Every boot takes `bootMs` of the run's clock. */
  | { readonly kind: 'slow_boot'; readonly bootMs: number }
  /** The target has no database, and whatever needs fresh state alone wakes from its VM template. */
  | { readonly kind: 'database_free_clones' }
  /** The first removal of a fork fails and leaves it serving; the next one works. */
  | { readonly kind: 'dispose_fails' }

/** `reaped`: gone on a later attempt than the one that failed. */
export type SimForkEvent = { readonly forkId: string; readonly atMs: number } & (
  | { readonly kind: 'booted' | 'disposed' | 'dispose_failed' | 'reaped' }
  | { readonly kind: 'checked_out'; readonly askedAtMs: number }
)

export interface SimEngineOptions {
  readonly runtime: HostRuntime
  readonly target: LoopbackSimTarget
  readonly behavior: SimForkBehavior
}

export interface SimEngine {
  readonly forkSource: Extract<RunForkSource, { readonly kind: 'port' }>
  /** Every fork's lifecycle, in order. */
  readonly events: readonly SimForkEvent[]
}

interface FrozenS0 {
  readonly kind: 'ready'
  readonly s0: RecordsApp
}

const TEMPLATE: ForkTemplateKey = { id: 'sim-template' }

const VMSTATE_SHA256 = 'a'.repeat(64)
const uuidOf = (at: number) => `00000000-0000-4000-8000-${String(at).padStart(12, '0')}` as const

/** What the `at`-th fork wakes with when it is a clone of the run's template: the real gates over its scripted wake. */
function clonedPod(at: number, forkId: string): ClonedPod {
  const gates = attestCloneGates({
    template: { templateGenId: uuidOf(0), vmstateSha256: VMSTATE_SHA256 },
    ...{ restoredVmstateSha256: VMSTATE_SHA256, cloneGenId: uuidOf(at), guestGenId: uuidOf(at) },
    clock: { hostBeforeNs: 1n, guestRealtimeNs: 2n, hostAfterNs: 3n },
  })
  return {
    entropy: {
      ...{ kind: 'template_clone', templateId: TEMPLATE.id },
      ...{ cloneId: forkId, vmgenidUuid: gates.cloneGenId },
    },
    heap: attestCleanS0Heap({ kind: 'snapshot_clone', gates }),
    coldRestart: async () => ({ kind: 'unsupported', reason: 'template_clone' }),
  }
}
type ClonedPod = Pick<LaunchedForkUniverse, 'entropy' | 'heap' | 'coldRestart'>

const bootMsOf = (behavior: SimForkBehavior): number => {
  switch (behavior.kind) {
    case 'slow_boot':
      return behavior.bootMs
    case 'forkable':
    case 'unavailable':
    case 'dispose_fails':
    case 'database_free_clones':
      return 0
    default:
      return assertNever(behavior)
  }
}

export function createSimEngine({ runtime, target, behavior }: SimEngineOptions): SimEngine {
  const events: SimForkEvent[] = []
  const now = (): number => runtime.monotonicNow()
  let minted = 0

  const reaperOf = (forkId: string, container: string) => {
    let attempts = 0
    return async (): Promise<ForkReapOutcome> => {
      attempts += 1
      if (behavior.kind === 'dispose_fails' && attempts === 1) {
        events.push({ kind: 'dispose_failed', forkId, atMs: now() })
        const error = new Error(`container ${container} was not removed`)
        return { kind: 'retained', remaining: [container], errors: [error] }
      }
      target.closeFork(forkId)
      events.push({ kind: attempts === 1 ? 'disposed' : 'reaped', forkId, atMs: now() })
      return { kind: 'gone', faults: [] }
    }
  }
  const launch: ForkPoolEngine<FrozenS0, ForkTemplateKey, LaunchedForkUniverse>['launch'] = async (
    _runId,
    { s0 },
    _key,
    grade,
    signal,
  ) => {
    const forkId = `kovo_fork_${String((minted += 1)).padStart(16, '0')}`
    const bootMs = bootMsOf(behavior)
    if (bootMs > 0) await runtime.sleep(bootMs, signal)
    signal.throwIfAborted()
    const origin = target.openFork(forkId, s0)
    events.push({ kind: 'booted', forkId, atMs: now() })
    const containerName = `kovo-lab-fork-${forkId}`
    return {
      kind: 'launched',
      lease: {
        universe: {
          ...{ forkId: labForkIds.of(forkId), origin, containerName },
          ...(behavior.kind === 'database_free_clones'
            ? { backend: 'opaque_s0', sql: { kind: 'none' } }
            : {
                backend: 'sqlite_s0',
                sql: testForkSql({ engine: 'sqlite', container: 'sim-target', file: ':memory:' }),
              }),
          fsSentinel: { kind: 'not_armed' },
          ...NO_FORK_SENSORS,
          ...(grade === 'template_clone' ? clonedPod(minted, forkId) : FRESH_FORK_POD),
        },
        readmit: async () => ({ kind: 'admitted' }),
        vitality: FORK_ALIVE,
        lifetime: openForkLifetime(labForkIds.of(forkId), reaperOf(forkId, containerName)),
      },
    }
  }
  const pool = new LabForkPool<FrozenS0, ForkTemplateKey, LaunchedForkUniverse>({
    label: 'sim lab fork',
    now,
    s0: new S0Ledger(),
    originOf: () => target.origin,
    keyOf: () => TEMPLATE,
    exec: {
      listSqliteFiles: noSqliteSearch,
      run: argv => Promise.reject(new Error(`sim engine: unscripted ${argv.join(' ')}`)),
    },
    start: async () => ({ kind: 'ready', s0: target.freeze() }),
    survey: async () =>
      behavior.kind === 'unavailable'
        ? unsettled(behavior.reason, 'the simulated engine never attests its peers')
        : { kind: 'forkable', volatileSiblings: [] },
    gradeOf: (_runId, _started, _key, need) =>
      behavior.kind === 'database_free_clones' && need.kind === 'fresh_state'
        ? 'template_clone'
        : 'independent_boot',
    sizing: testForkSizing(),
    launch,
    dropStarted: async () => {},
  })
  const portOf = (runId: string): LabForkPort => ({
    forkability: signal => pool.forkability(runId, signal),
    prewarm: signal => pool.prewarm(runId, signal),
    fork: async (signal, need) => {
      const askedAtMs = now()
      const outcome = await pool.fork(runId, signal, need)
      if (outcome.kind === 'forked')
        events.push({
          ...{ kind: 'checked_out', forkId: textOf(outcome.fork.forkId), askedAtMs, atMs: now() },
        })
      return outcome
    },
  })
  return {
    events,
    forkSource: {
      kind: 'port',
      source: {
        // The simulated stack is attached by its origin; Kovo booted none.
        forkPortFor: (runId, scope) =>
          scope.kind === 'attach_origin' ? portOf(runId) : noLabForkPort(),
        disposeAttachForks: runId => pool.disposeRun(runId),
        disposeBootedForks: async () => {},
      },
    },
  }
}
