/**
 * One fork launch, from its admission to a healthy fork (`layer: runtime`, the launch half of
 * `lab-fork-coordinator.ts`), and the teardown of whatever it built.
 *
 *   - Stages ({@link runLaunchPipeline}): once the fork is admitted, everything that needs nothing of the others runs side
 *     by side: the run's ingress, the fork's bridges with its database servers and siblings, and its own one copy of
 *     everything the app and its siblings mount, SQLite files included. A failed one is thrown only once all of them
 *     settled, so no teardown races a copy. Then the live stack is admitted again, right before `docker run`.
 *   - Databases ({@link forkSqlOf}): the app keeps its env, and finds each database where its live container did. The host
 *     reads each in the clone of the container that held it.
 *   - Timing: each stage publishes one `lab.fork.phase_ms` record; stages that ran side by side overlap. The launch's end
 *     publishes them all again as one `lab.fork.launch_settled` record, whether it worked or not.
 *   - Teardown ({@link reapForkBuild}) works from the {@link ForkBuild} alone: the app container goes first, and only once
 *     it is gone what it depends on.
 */
import type { LabForkId } from '../../../shared/brands.ts'
import { channel } from 'node:diagnostics_channel'
import { assertNever } from '../../../shared/run-status.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { isErr, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import { independentBootOf } from '../../core/ports/fork-entropy.ts'
import type { ForkStatementJournalSpec } from '../../core/ports/guest-witness-ports.ts'
import { isFullContainerId } from '../sandbox/container-supervisor-contract.ts'
import { createLabDbExecutor } from './db-plant-read-session.ts'
import { waitForForkHealthOrExit, type AttachForkVolumeClone } from './lab-attach-fork-launch.ts'
import { quotasOnEngine } from './lab-engine-cpus.ts'
import { bindForkColdRestart } from './lab-fork-cold-restart.ts'
import { checkUniverseTupleAligned } from './lab-fork-contracts.ts'
import {
  forkVolumeIo,
  relayImageOf,
  startForkIsolation,
  stopForkIsolation,
} from './lab-fork-cloned-server.ts'
import type { ForkIo, ForkIsolation, ForkLedger } from './lab-fork-cloned-server.ts'
import type {
  BoundForkSql,
  ForkDbExecutor,
  ForkTarget,
  LabForkCoordinatorDeps,
  LaunchedForkUniverse,
} from './lab-fork-coordinator.ts'
import { rebindForkSql } from './lab-fork-db-rebind.ts'
import { exposeFork } from './lab-fork-ingress-proxy.ts'
import type { ForkIngressBinding } from './lab-fork-ingress-proxy.ts'
import { bindForkStatementJournals } from './lab-fork-journal-binding.ts'
import { readForkVitality } from './lab-fork-lifetime.ts'
import { attestForkOobPeers } from './lab-fork-oob-peers.ts'
import { cloneStackSources } from './lab-fork-opaque-clone.ts'
import { runOnBridges } from './lab-fork-pg-bridge.ts'
import { admitIsolatedFork, readmitIsolatedFork } from './lab-fork-pg-route.ts'
import type { IsolatedForkInput } from './lab-fork-pg-route.ts'
import type {
  ForkLifetimeScope,
  ForkReapOutcome,
  PoolLaunchOutcome,
} from './lab-fork-pool-types.ts'
import {
  appOwnMounts,
  forkFsSentinelOf,
  mintForkSentinelWriteDir,
  removeForkSentinelWriteDir,
} from './lab-fork-shared-mounts.ts'
import type { ForkSentinelWriteDir } from './lab-fork-shared-mounts.ts'
import { reapForkClones, settleCloneSteps } from './lab-fork-volume-clone.ts'
import type { VolumeCloneFault } from './lab-fork-volume-clone.ts'
import { backendOf } from './lab-fork-run-s0.ts'
import type { RunS0 } from './lab-fork-run-s0.ts'
import type { LiveContainerId } from './lab-fork-stack-closure.ts'
import type { ForkSqlState, LabForkBackend } from './lab-s0-universe.ts'
import { checkoutFaultOf, forkRefusal } from './lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { attestCleanS0Heap } from './vm/vm-clone-gates.ts'

/** Everything one launch created so far; its teardown works from this alone. */
export interface ForkBuild {
  readonly runId: string
  readonly s0: RunS0
  readonly containerName: string
  /** Whether the app container is claimed and may exist. */
  claimed: boolean
  /** The bridge, cloned servers, sinkhole and bridged endpoints. */
  readonly ledger: ForkLedger
  /** Every per-fork copy of what the stack mounts, named before it exists. */
  readonly clones: AttachForkVolumeClone[]
  sentinelDir: ForkSentinelWriteDir | null
}

/** One launch in progress: what it runs on, what it builds and the lifetime that ends it. */
export interface ForkLaunch {
  readonly mode: 'booted' | 'attach'
  readonly target: ForkTarget
  readonly forkId: LabForkId
  readonly build: ForkBuild
  readonly lifetime: ForkLifetimeScope
  readonly signal: AbortSignal
  /** What every admission of this fork reads. */
  readonly admission: IsolatedForkInput
  /** The proxy that serves the run's `fork.sock`. */
  openIngress(signal: AbortSignal): Promise<ForkIngressBinding>
  /** Measure the healthy fork's `containers` while it lives. */
  sampleRss(containers: readonly string[]): void
}

export type ForkPhase =
  | 'admit'
  | 'ingress'
  | 'isolation'
  | 'mounts'
  | 'readmit'
  | 'app_boot'
  | 'expose'
  | 'health'
  | 'attest'

/** One `lab.fork.phase_ms` record: when the stage began, in ms since its launch did, and how long it took. */
export interface ForkPhaseMs {
  readonly runId: string
  readonly forkId: LabForkId
  readonly phase: ForkPhase
  readonly startMs: number
  readonly ms: number
}

const phaseMs = channel('lab.fork.phase_ms')

/** One `lab.fork.launch_settled` record: how one launch ended and every stage it ran, in the order they ended. */
export interface ForkLaunchSettled {
  readonly runId: string
  readonly forkId: LabForkId
  readonly mode: ForkLaunch['mode']
  readonly backend: LabForkBackend
  readonly outcome: 'launched' | 'refused' | 'failed' | 'aborted'
  readonly launchMs: number
  readonly phases: readonly ForkPhaseMs[]
}

export const FORK_LAUNCH_SETTLED = 'lab.fork.launch_settled'
const launchSettled = channel(FORK_LAUNCH_SETTLED)
/** One message per fork whose databases are named: `{ by, runId, forkId, observers, gaps }`. */
const dbRebound = channel('lab.fork.db_rebound')

/** A teardown is never aborted: each engine call it makes is bounded by the engine runner. */
const TEARDOWN_SIGNAL = new AbortController().signal

type TimedStage = <T>(phase: ForkPhase, stage: () => Promise<T>) => Promise<T>

/** The clock of one launch: `timed` runs a stage and publishes how long it took, whether it worked or not. */
function phaseClock(runId: string, forkId: LabForkId) {
  const launchedAt = performance.now()
  const phases: ForkPhaseMs[] = []
  const timed: TimedStage = async <T>(phase: ForkPhase, stage: () => Promise<T>): Promise<T> => {
    const startedAt = performance.now()
    try {
      return await stage()
    } finally {
      const ms = performance.now() - startedAt
      const record: ForkPhaseMs = { runId, forkId, phase, startMs: startedAt - launchedAt, ms }
      phases.push(record)
      phaseMs.publish(record)
    }
  }
  return { timed, phases, elapsedMs: () => performance.now() - launchedAt }
}

export async function runLaunchPipeline(
  deps: LabForkCoordinatorDeps,
  launch: ForkLaunch,
): Promise<Result<PoolLaunchOutcome<LaunchedForkUniverse>, VolumeCloneFault>> {
  const { mode, forkId, build, signal } = launch
  const { runId } = build
  const { timed, phases, elapsedMs } = phaseClock(runId, forkId)
  const settled = (outcome: ForkLaunchSettled['outcome']): void => {
    const end = { outcome, launchMs: elapsedMs(), phases }
    const record: ForkLaunchSettled = { runId, forkId, mode, backend: backendOf(build.s0), ...end }
    launchSettled.publish(record)
  }
  const unfinished = () => (signal.aborted ? 'aborted' : 'failed')
  try {
    const out = await runLaunchStages(deps, launch, timed)
    if (isErr(out)) settled(unfinished())
    else settled(out.value.kind === 'launched' ? 'launched' : 'refused')
    return out
  } catch (error) {
    settled(unfinished())
    throw error
  }
}

async function runLaunchStages(
  deps: LabForkCoordinatorDeps,
  launch: ForkLaunch,
  timed: TimedStage,
): Promise<Result<PoolLaunchOutcome<LaunchedForkUniverse>, VolumeCloneFault>> {
  const { mode, target, forkId, build, lifetime, signal } = launch
  const { runId, s0, containerName, ledger, clones } = build
  const { supervisor, pod } = deps
  const { docker } = pod
  const { primary, originBase, internalPort: port, healthPath, healthTimeoutMs } = target

  const admission = await timed('admit', () => admitIsolatedFork(deps, launch.admission))
  if (admission.kind === 'unavailable')
    return ok(forkRefusal(checkoutFaultOf(admission.reason), admission.detail))
  const { peers } = admission
  const readmit = (s: AbortSignal) =>
    readmitIsolatedFork(deps, { ...launch.admission, signal: s }, peers)

  // A cold fork runs on the live target's own engine.
  const engineCpus = await launch.admission.mountCache.engineCpus(deps.live.exec, signal)
  const siblings = s0.siblings.map(s => ({
    ...s,
    launch: { ...s.launch, quotas: quotasOnEngine(s.launch.quotas, engineCpus) },
  }))

  const sentinel = mintForkSentinelWriteDir(deps.fsSentinelFor(runId), target.mounts)
  build.sentinelDir = sentinel.kind === 'private_write_dir' ? sentinel : null
  const helperImage = relayImageOf(deps.relayImage)
  const stack = { runId, sources: s0.sources, helperImage }
  const copied = timed('mounts', () => cloneStackSources(forkVolumeIo(deps), stack, clones, signal))
  const isolated = {
    ...{ runId, peers, resolver: target.resolver, signal, sources: copied },
    ...{ appNetworks: s0.appNetworks, siblings, helperImage, env: runtimeConfigEnv() },
    servers: s0.servers,
    readyTimeoutMs: healthTimeoutMs,
  }
  const started = await settleCloneSteps(
    [
      timed('ingress', async () => ok(await launch.openIngress(signal))),
      timed('isolation', () => startForkIsolation(deps, isolated, ledger)),
      copied,
    ],
    `lab fork ${forkId} launch`,
    signal,
  )
  if (isErr(started)) return started
  const [binding, isolation, sources] = started.value
  const ownMounts = appOwnMounts(launch.admission.primaryMounts, s0.app, sources)
  const { sentinelDir } = build
  const argv = target.runArgs({
    ...{ runId, containerName, isolation, forkUser: s0.app.user, rootfs: s0.app.rootfs },
    ownMounts: [...ownMounts, ...(sentinelDir?.own ?? [])],
    addedMounts: 'added' in sentinel ? sentinel.added : [],
    // Without a dir of its own the fork replaces none of the live sentinel's binds: it goes without them.
    droppedMounts: sentinelDir === null ? launch.admission.hostOwnedMounts : [],
    owner: supervisor.ownerExtraLabels(),
    engineCpus,
  })
  assertSandboxRuleArgv(argv, 'lab')
  const readmission = await timed('readmit', () => readmit(signal))
  if (readmission.kind === 'unavailable') return ok(readmission)
  supervisor.claimArtifact(runId, { kind: 'container', name: containerName, scope: 'fork' })
  build.claimed = true
  const whole = await timed('app_boot', async () => {
    await runOnBridges(docker, argv, { name: containerName, further: isolation.appBridges }, signal)
    return isolation.joinPrimary(containerName)
  })
  const exposed = {
    ...{ runId, forkId, container: containerName, forkNetwork: isolation.network },
    ...{ peers, bridges: isolation.bridges, binding, port, originBase, signal },
  }
  const { origin } = await timed('expose', () => exposeFork(deps, exposed, ledger, lifetime))
  const health = { origin, healthPath, timeoutMs: healthTimeoutMs, containerName }
  await timed('health', () => waitForForkHealthOrExit(docker, health, signal))
  const own = [containerName, ...clonesIn(whole)]
  const { entropy, oobPeers, coldRestart, sensorWatch } = await timed('attest', async () => {
    const { entropy, containerId } = await readLaunchedForkBoot(pod, containerName, signal)
    const senders = { mode, peers, containerName, siblings: whole.siblings }
    const oobPeers = await attestForkOobPeers(pod, senders, signal)
    launch.sampleRss(own)
    const siblingNames = whole.siblings.map(({ container }) => container)
    let watch = await deps.watchForkSensors(runId, [containerName, ...siblingNames], signal)
    const coldRestart = bindForkColdRestart(
      {
        ...{ docker, containerId, forkId, isolation, siblings: s0.siblings },
        ...{ proxyDir: binding.proxyDir, port, health },
      },
      lifetime,
      async signal => {
        watch = await deps.watchForkSensors(runId, [containerId, ...siblingNames], signal)
        return watch.release
      },
      watch.release,
    )
    return { entropy, oobPeers, coldRestart, sensorWatch: () => watch.kind }
  })
  const executor = createLabDbExecutor(runtimeConfigEnv(), lifetime.signal)
  const universe: LaunchedForkUniverse = {
    ...{ forkId, backend: backendOf(s0), origin, containerName, oobPeers, entropy },
    ...{ coldRestart, sensorWatch },
    fsSentinel: forkFsSentinelOf(sentinel),
    heap: attestCleanS0Heap({ kind: 'independent_boot', boot: entropy }),
    sql: boundSqlOf(forkSqlOf({ runId, forkId, s0, containerName }, whole), () => ({
      ...executor,
      endpoint: { kind: 'host' },
    })),
    statementJournal: bindForkStatementJournals(journalsOf(whole), executor, lifetime),
  }
  // Without its proxy a fork answers nobody, so its proxy counts as part of it.
  const vitality = (s: AbortSignal) => readForkVitality(docker, [...own, binding.proxyContainer], s)
  return ok({ kind: 'launched', lease: { universe, readmit, vitality, lifetime } })
}

/** The boot of a launched fork's app container, as the host's engine reports it. */
async function readLaunchedForkBoot(
  { endpoint, docker }: ForkIo['pod'],
  container: string,
  signal: AbortSignal,
) {
  if (endpoint.kind !== 'host')
    throw new Error(
      `lab fork: ${container} runs on a guest's engine, so its boot is no independent one`,
    )
  const argv = ['inspect', '--type', 'container', '--format', LAUNCHED_FORK_FORMAT, container]
  assertSandboxRuleArgv(argv, 'lab')
  const [containerId, startedAt] = JSON.parse(await docker(argv, signal)) as unknown[]
  if (!isFullContainerId(containerId))
    throw new Error(`lab fork: the engine named no full container ID for ${container}`)
  const entropy = independentBootOf(
    { engine: endpoint, containerId, startedAt },
    'restartable_container',
  )
  return { containerId, entropy }
}

export const LAUNCHED_FORK_FORMAT = '[{{json .ID}},{{json .State.StartedAt}}]'

/** The databases of a fork all of whose containers run, each in the one that stands in for its live container. */
export function forkSqlOf(
  fork: {
    readonly runId: string
    readonly forkId: LabForkId
    readonly s0: Pick<RunS0, 'app' | 'servers' | 'siblings' | 'observers'>
    readonly containerName: string
  },
  { clones, siblings }: Pick<ForkIsolation, 'clones' | 'siblings'>,
): ForkSqlState {
  const { runId, forkId, s0, containerName } = fork
  checkUniverseTupleAligned(s0.servers.length, clones.length)
  const standIns = new Map<LiveContainerId, string>([[s0.app.id, containerName]])
  for (const { spec } of s0.servers) {
    const clone = clones.find(({ live }) => live.container === spec.live.container)
    if (clone !== undefined) standIns.set(spec.liveId as LiveContainerId, clone.container)
  }
  for (const { live, container } of siblings) standIns.set(live.id as LiveContainerId, container)
  const sql = rebindForkSql(s0.observers, standIns)
  const gaps = sql.kind === 'sql' ? sql.gaps.length : 0
  dbRebound.publish({ by: 1, runId, forkId, observers: s0.observers.length, gaps })
  return sql
}

/** Every container of an isolation that stands in for a live one. */
export const clonesIn = ({ clones, siblings }: ForkIsolation): string[] =>
  [...clones, ...siblings].map(({ container }) => container)

/** The statement journal of every cloned server of an isolation. */
export const journalsOf = ({ clones }: Pick<ForkIsolation, 'clones'>): ForkStatementJournalSpec[] =>
  clones.map(({ journal }) => journal)

/** A fork's own databases with the executor that reaches them. */
export const boundSqlOf = (sql: ForkSqlState, executor: () => ForkDbExecutor): BoundForkSql =>
  sql.kind === 'none' ? sql : { ...sql, kind: 'bound', dbExecutor: executor() }

// ---- Teardown ----

/** What an isolation ledger still holds, by name. */
const heldNames = (ledger: ForkLedger): string[] =>
  ledger.created.map(resource => {
    switch (resource.kind) {
      case 'network':
      case 'container':
      case 'volume':
        return resource.name
      case 'attachment':
        return `${resource.container} on ${resource.network}`
      case 'sensor_dir':
        return resource.path
      case 'host_stream':
        return 'sinkhole host stream'
      default:
        return assertNever(resource)
    }
  })

/** One attempt to remove what `build` holds. While the app container is there, nothing it depends on goes. */
export async function reapForkBuild(
  deps: LabForkCoordinatorDeps,
  label: string,
  build: ForkBuild,
): Promise<ForkReapOutcome> {
  const { runId, containerName, ledger, clones } = build
  const { supervisor } = deps
  const held = () => [...heldNames(ledger), ...clones.map(c => c.volume.volumeName)]
  if (build.claimed) {
    const removed = await supervisor.removeContainerOutcome(undefined, runId, containerName)
    if (removed === 'retained')
      return {
        kind: 'retained',
        remaining: [containerName, ...held()],
        errors: [new Error(`${label}: container ${containerName} was not removed`)],
      }
    const artifact = { kind: 'container', name: containerName, scope: 'fork' } as const
    supervisor.releaseArtifact(runId, artifact, removed)
    build.claimed = false
  }
  const errors: unknown[] = []
  const step = async (run: () => Promise<void> | void): Promise<void> => {
    try {
      await run()
    } catch (error) {
      errors.push(error)
    }
  }
  await step(() => stopForkIsolation(deps, ledger))
  await reapForkClones(forkVolumeIo(deps), runId, clones, step, TEARDOWN_SIGNAL)
  const { sentinelDir } = build
  if (sentinelDir !== null)
    await step(() => {
      removeForkSentinelWriteDir(sentinelDir)
      build.sentinelDir = null
    })
  const remaining = held()
  if (build.sentinelDir !== null) remaining.push(build.sentinelDir.hostDir)
  return remaining.length > 0
    ? { kind: 'retained', remaining, errors }
    : { kind: 'gone', faults: errors }
}
