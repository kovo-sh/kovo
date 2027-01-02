/**
 * The scan of a run as the product opens it: the run session (`openRunSession`) over the run's real graph and store
 * (`real-grant.ts`) and the live engine seam on top of it (`buildV9LiveSeam`). What the engine reads of a run (its money,
 * accounts, origins, deadline, transcript, captured traffic) is what the store and the session say, and what it reports is
 * read back with `stored.events()`.
 *
 * Only the outside is absent or scripted: no model is bound, `containers` stands for the container program, and for an app on
 * this computer the session finds no Docker to look for a database in.
 */
import assert from 'node:assert/strict'
import type { TestContext } from 'node:test'
import { brandPhase1AbortSignal } from '../../src/server/core/lifecycle/phase-signals.ts'
import { OriginLivenessMonitor } from '../../src/server/engine/coding-swarm/origin-liveness.ts'
import { RefusedWriteFrontier } from '../../src/server/engine/coding-swarm/refused-write-lead.ts'
import {
  RunRoundLedger,
  type RunRoundLedgerDeps,
} from '../../src/server/engine/coding-swarm/run-round-ledger.ts'
import { createSeamKernelPort } from '../../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  createSeamSend,
  resolvePersonas,
} from '../../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { RunSurfaceAdapter } from '../../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SharedReceiptCapsules } from '../../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import type { MinimalSwarmRuntime } from '../../src/server/engine/coding-swarm/worker-loop.ts'
import type { V9Option7ExecutionSeam } from '../../src/server/engine/index.ts'
import { buildV9LiveSeam } from '../../src/server/engine/live-adapters.ts'
import {
  createWorkerShellPool,
  type WorkerShellBackendPort,
} from '../../src/server/engine/worker-shell-pool.ts'
import { openRunSession, type RunSession } from '../../src/server/orchestration/run-session.ts'
import { sessionSeamRunFields } from '../../src/server/orchestration/run-session-turn-sources.ts'
import type { ProveForkUniversePort } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { holdEnv } from './env-hold.ts'
import { realGrant, type RealGrantSetup } from './real-grant.ts'
import { createTestSeamBridgeState } from './seam-test-factory.ts'
import { mountSourceRepo, sourceDirOf } from './source-repo.ts'

export interface RealScanSetup extends RealGrantSetup {
  /** The run's money in dollars; the store's default when absent. */
  readonly budgetUsd?: number
  /** The container program its workers' shells run in; absent: the run has none. */
  readonly containers?: WorkerShellBackendPort
  /** The disposable copies of the app its lab hands out; absent: what the session itself finds. */
  readonly forkUniverse?: ProveForkUniversePort
  /** Aborts when the operator stops the run; absent: it runs until the test ends. */
  readonly stop?: AbortSignal
}

export function realScanSeam(t: Pick<TestContext, 'after'>, setup: RealScanSetup) {
  const { budgetUsd, containers, forkUniverse, stop, ...operator } = setup
  const env = holdEnv({
    DOCKER_HOST: 'unix:///nonexistent/kovo-test-docker.sock',
    ...(setup.environment === 'public' ? {} : { KOVO_ALLOW_LOCAL_LAB: '1' }),
  })
  let session: RunSession | null = null
  const endings: (() => Promise<unknown>)[] = []
  // The run closes its store in the first hook it registers: its session ends just before.
  const after: TestContext['after'] = (close, options) =>
    t.after(async context => {
      try {
        for (const end of endings) await end()
        await session?.dispose()
      } finally {
        await close?.(context, () => {})
        env[Symbol.dispose]()
      }
    }, options)
  const granted = realGrant({ after }, operator)
  const { stored } = granted
  mountSourceRepo(stored.store.directory, stored.projectId) // no session opens without readable source
  const graph: typeof granted.graph = stop
    ? {
        ...granted.graph,
        signal: brandPhase1AbortSignal(AbortSignal.any([granted.graph.signal, stop])),
      }
    : granted.graph
  const { id } = granted.run
  if (budgetUsd !== undefined) stored.store.updateRun(id, { budgetUsd })
  const run = stored.store.run(id)
  session = openRunSession(
    graph,
    run,
    {
      kind: 'null',
      worker: { title: 'Scan', objective: 'Scan the target' },
    },
    sourceDirOf(graph.storage, run.id),
  )
  const live = {
    ...buildV9LiveSeam(session, { kind: 'disabled_no_llm' }),
    ...sessionSeamRunFields(session, {
      ...{ approvedHosts: () => setup.origins.length, mountedRepos: () => 0 },
    }),
    ...(forkUniverse ? { v9ForkUniverse: forkUniverse } : {}),
  }
  const pool =
    containers &&
    createWorkerShellPool({
      ...{ backend: containers, assignmentId: session.assignment.id, runId: id },
      ...{ reposDir: session.repoDir, capacity: 1, onSlowStart: () => {} },
      onCloseFailed: error => {
        throw new Error('a shell did not close', { cause: error })
      },
    })
  const seam: V9Option7ExecutionSeam =
    pool && live.swarmRuntime
      ? { ...live, swarmRuntime: { ...live.swarmRuntime, workerShellPool: pool } }
      : live
  /** `end` runs when the test is over, before the session closes. */
  const atEnd = (end: () => Promise<unknown>): void => void endings.push(end)
  return { ...granted, graph, run, session, seam, pool, atEnd }
}

/**
 * The kernel port of a scan (what its agents' proof and explore rounds run on), over the send lanes of its seam: every
 * request goes through the run's broker.
 */
export function realScanKernel({
  seam,
  run,
}: Pick<ReturnType<typeof realScanSeam>, 'seam' | 'run'>) {
  const transport = seam.v9Transport
  assert.ok(transport && seam.allowedOrigins)
  const state = createTestSeamBridgeState(run.id, seam)
  const { prove } = resolvePersonas(seam)
  const sends = createSeamSend(state, new Set(prove.map(({ id }) => id)), () => {}, transport)
  return { kernel: createSeamKernelPort(state, sends.proveSend, seam.allowedOrigins, prove) }
}

/** The runtime an engine gets for a scan (`buildCodingSwarmRuntimeFromSeam`). `stop` is aborted as the test ends, or before. */
export function realScanRuntime(t: Pick<TestContext, 'after'>, setup: Omit<RealScanSetup, 'stop'>) {
  const stop = new AbortController()
  const scan = realScanSeam(t, { ...setup, stop: stop.signal })
  const bridge = buildCodingSwarmRuntimeFromSeam(scan.seam, scan.run)
  scan.atEnd(() => {
    stop.abort(new Error('the test is over'))
    return bridge.close()
  })
  const counters = () => bridge.snapshot().counters
  return { ...scan, bridge, runtime: bridge.runtime, counters, stop }
}

/**
 * The run's round ledger (`RunRoundLedger`) over `srt`, with the ledgers the engine gives it, in a run whose checkout holds no file and that wrote no
 * wire index: nothing is spilled to its shared folder.
 */
export function realRoundLedger(
  srt: MinimalSwarmRuntime,
  target: string,
  counter: RunRoundLedgerDeps['counter'],
  routeLedger = new RunSurfaceAdapter({
    ...{ target, ledger: srt.surfaceLedger, counter },
    ...{ personas: srt.personas ?? [], onAnomaly: () => {} },
  }),
  liveness = new OriginLivenessMonitor({
    ...{ target, counter },
    onLost: ({ origin }) => assert.fail(`${origin} is lost`),
    awaitRecovery: origin => assert.fail(`${origin} does not answer`),
  }),
) {
  const provesRun: RunRoundLedgerDeps['provesRun'] = { authz: 0, nonAuthz: 0, refusedUnsent: 0 }
  const rounds = new RunRoundLedger({
    ...{ srt, liveness, routeLedger, provesRun, counter },
    receiptCapsules: new SharedReceiptCapsules({
      ...{ runId: srt.runId, secrets: srt.vaultSecrets, count: counter },
    }),
    refusedWrites: new RefusedWriteFrontier(),
    ...{ anchoredDirs: () => [], liveSourceDirs: () => ({ kind: 'untracked' }) },
    ...{ wireIndexFile: () => null, spillRouteCoverage: async () => {} },
  })
  return { rounds, provesRun }
}
