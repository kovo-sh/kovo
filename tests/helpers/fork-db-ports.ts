/**
 * Fork fakes' DB snapshot ports (Council 2 M6): every checked-out `ProveForkUniverse` carries the snapshot port over
 * its OWN databases. A fake fork with no database of its own carries {@link NO_FORK_DB}; a lab `LabForkPort` reaches
 * the prove host through the production run binding ({@link boundForkUniverse}), exactly as a live run session's does.
 */
import { ok } from '../../src/server/core/fx/result.ts'
import { entropyServes, independentBootOf } from '../../src/server/core/ports/fork-entropy.ts'
import type { ForkNeed } from '../../src/server/core/ports/fork-entropy.ts'
import { resolveLabForkStandbyDepth } from '../../src/server/run-safety-budgets.ts'
import type { LabForkStandbySizing } from '../../src/server/run-safety-budgets.ts'
import { runForkUniverseBinding } from '../../src/server/orchestration/run-fork-prewarm.ts'
import type { ForkDbSnapshotBinder } from '../../src/server/orchestration/run-fork-prewarm.ts'
import type {
  BoundForkSql,
  LabForkOutcome,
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
import { LOCAL_CONTAINER_HOST } from '../../src/server/runtime/lab/lab-container-processes.ts'
import type { ContainerHost } from '../../src/server/runtime/lab/lab-container-processes.ts'
import { AttachLabForks } from '../../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import type { AttachLabForkDeps } from '../../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { bootedLabForks } from '../../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import type { BootedLabForkDeps } from '../../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import { hostForkIo } from '../../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { sha256OfParts } from '../../src/server/runtime/lab/lab-s0-universe.ts'
import type {
  FrozenStateDigest,
  NonEmptySqlMembers,
} from '../../src/server/runtime/lab/lab-s0-universe.ts'
import type { ForkSnapshots } from '../../src/server/runtime/lab/lab-fork-snapshot.ts'
import { attestCleanS0Heap } from '../../src/server/runtime/lab/vm/vm-clone-gates.ts'
import type { ProveDbSnapshotPort } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { noSqliteSearch } from './hermetic-db-reads.ts'

/** A fake fork's snapshot port: it holds no database the host can read (its DB brackets fail closed). */
export const NO_FORK_DB: ProveDbSnapshotPort = Object.freeze({
  kind: 'unavailable',
  reason: 'test_fork_db_unbound',
})

/** A fake fork's entropy: an independent boot, as every container the host engine starts. */
export const OWN_BOOT = independentBootOf(
  {
    engine: { kind: 'host' },
    containerId: 'c-test-fork',
    startedAt: '2026-01-01T00:00:00Z',
  },
  'boot_only',
)

/** What a fake fork's own sensors attest: it holds no database server, no sensor watches it, and no host sink names its senders. */
export const NO_FORK_SENSORS = Object.freeze({
  oobPeers: { kind: 'unattributed', reason: 'no_egress_sink' },
  statementJournal: { kind: 'unavailable', reason: 'test_fork_db_unbound' },
  sensorWatch: () => 'refused',
} satisfies Pick<LaunchedForkUniverse, 'oobPeers' | 'statementJournal' | 'sensorWatch'>)

/** A fake fork's pod facts: it booted on the host's engine and nobody dialed it. */
export const FRESH_FORK_POD = Object.freeze({
  heap: attestCleanS0Heap({ kind: 'independent_boot', boot: OWN_BOOT }),
  entropy: OWN_BOOT,
  coldRestart: async () =>
    ({ kind: 'failed', stage: 'before', detail: 'Test fork has no engine.' }) as const,
  ...NO_FORK_SENSORS,
} satisfies Pick<
  LaunchedForkUniverse,
  'heap' | 'entropy' | 'coldRestart' | keyof typeof NO_FORK_SENSORS
>)

/** What `startForkIsolation` needs of an app on `appNetworks` whose every other container is a database or a peer. */
export const noSiblings = (...appNetworks: readonly string[]) =>
  ({
    ...{ siblings: [], helperImage: 'kovo-relay:local', env: {}, appNetworks },
    sources: Promise.resolve(ok(new Map())),
  }) as const

/** A fake fork's own databases, on an engine that runs nothing. */
export const testForkSql = (...connections: NonEmptySqlMembers): BoundForkSql => ({
  ...{ kind: 'bound', connections, gaps: [] },
  dbExecutor: {
    endpoint: { kind: 'host' },
    run: argv => Promise.reject(new Error(`test fork: no engine to run ${argv.join(' ')}`)),
    listSqliteFiles: noSqliteSearch,
    readSession: { kind: 'startup_one_shot' },
  },
})

/** What a freeze says its databases held when `content` was all of it. */
export const testS0State = (content: string): FrozenStateDigest => ({
  kind: 'sql_only',
  sqlDigest: sha256OfParts([content]),
})

/** The databases of a fork the test knows to have some. */
export function databasesOf({ sql }: Pick<LabForkUniverse, 'sql'>) {
  if (sql.kind !== 'bound') throw new Error('test fork: it has no database of its own to dial')
  return sql
}

/** What a checkout that needs no boot of its own asks for. */
export const FRESH_STATE = { kind: 'fresh_state' } as const

/** A host without VM snapshots: every fork boots its own containers. */
export const COLD_DOCKER_ONLY: ForkSnapshots = Object.freeze({
  engine: {
    capture: () => Promise.reject(new Error('a cold-Docker host started a VM capture')),
    restore: () => Promise.reject(new Error('a cold-Docker host started a VM clone')),
  },
  eligibilityOf: async () => ({ kind: 'cold_docker_only', detail: 'test host without KVM' }),
} satisfies ForkSnapshots)

/** A router's deps as a test spells them: one host engine, and no VM snapshots unless the test names some. */
type HostDeps<D extends BootedLabForkDeps | AttachLabForkDeps> = Omit<
  D,
  'live' | 'pod' | 'snapshots' | 'containerHost'
> &
  Parameters<typeof hostForkIo>[0] & {
    readonly snapshots?: ForkSnapshots
    /** Default: this host, which has no process of a scripted container. */
    readonly containerHost?: ContainerHost
  }

const onThisHost = <D extends BootedLabForkDeps | AttachLabForkDeps>(deps: HostDeps<D>) => ({
  ...{ snapshots: COLD_DOCKER_ONLY, containerHost: LOCAL_CONTAINER_HOST, ...deps },
  ...hostForkIo(deps),
})

export const hostBootedForks = (deps: HostDeps<BootedLabForkDeps>) =>
  bootedLabForks(onThisHost(deps))

export const hostAttachForks = (deps: HostDeps<AttachLabForkDeps>) =>
  new AttachLabForks(onThisHost(deps))

const GIB = 1024 ** 3

/** A scripted pool engine's sizing: 1-CPU forks of `forkBytes` on a `hostCpus` host with `available()` memory left. */
export const testForkSizing =
  (forkBytes = GIB, available: () => number = () => 64 * GIB, hostCpus = 64) =>
  (
    _runId: string,
    _started: unknown,
    _key: unknown,
    _grade: unknown,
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

/** A fake fork as a cold checkout delivers it. */
export const FORK_IDLE = Object.freeze({
  ...{ servedFrom: 'cold_launch', vitalityMs: 0, readmitMs: 0 },
} satisfies Pick<LabForkUniverse, 'servedFrom' | 'vitalityMs' | 'readmitMs'>)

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

/** A fake port's `fork`: check the requested entropy before answering. */
export const independentForks =
  (open: (signal: AbortSignal) => Promise<LabForkOutcome>): LabForkPort['fork'] =>
  async <N extends ForkNeed>(signal: AbortSignal, need: N): Promise<LabForkOutcome<N>> => {
    const out = await open(signal)
    if (
      out.kind === 'forked' &&
      (out.fork.entropy.kind !== 'independent_boot' || !entropyServes(out.fork.entropy, need))
    )
      throw new Error(`test fork port: fork cannot serve ${need.kind}`)
    return out as LabForkOutcome<N>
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
