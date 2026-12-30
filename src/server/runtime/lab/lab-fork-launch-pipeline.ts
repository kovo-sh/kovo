/**
 * One fork launch, from its admission to a healthy fork (`layer: runtime`, the launch half of
 * `lab-fork-coordinator.ts`), and the teardown of whatever it built.
 *
 *   - Stages ({@link runLaunchPipeline}): once the fork is admitted, everything that needs nothing of the others runs side
 *     by side: the run's ingress, the fork's bridges with its database servers and siblings, its own copy of a SQLite `S_0`
 *     and its own one copy of everything the app and its siblings mount. A failed one is thrown only once all of them settled, so no teardown races a
 *     copy. Then the live stack is admitted again, right before `docker run`.
 *   - Timing: each stage publishes one `lab.fork.phase_ms` record; stages that ran side by side overlap. The launch's end
 *     publishes them all again as one `lab.fork.launch_settled` record, whether it worked or not.
 *   - Teardown ({@link reapForkBuild}) works from the {@link ForkBuild} alone: the app container goes first, and only once
 *     it is gone what it depends on.
 */
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { assertNever } from '../../../shared/run-status.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import { independentBootOf } from '../../core/ports/fork-entropy.ts'
import type { IndependentBoot } from '../../core/ports/fork-entropy.ts'
import { createLabDbExecutor } from './db-plant-read-session.ts'
import {
  cloneAttachForkVolume,
  waitForForkHealthOrExit,
  type AttachForkVolumeClone,
  type AttachForkVolumeMount,
  type StagedForkMount,
} from './lab-attach-fork-launch.ts'
import {
  forkVolumeIo,
  relayImageOf,
  startForkIsolation,
  stopForkIsolation,
} from './lab-fork-cloned-server.ts'
import type { ClonedServerS0, ForkIo, ForkIsolation, ForkLedger } from './lab-fork-cloned-server.ts'
import type {
  BoundForkSql,
  ForkDbExecutor,
  ForkDbStaging,
  ForkTarget,
  LabForkCoordinatorDeps,
  LaunchedForkUniverse,
} from './lab-fork-coordinator.ts'
import { pgClonedServerLaunch } from './lab-fork-db-env.ts'
import type { LabForkDbEnvLaunch } from './lab-fork-db-env.ts'
import { exposeFork } from './lab-fork-ingress-proxy.ts'
import type { ForkIngressBinding } from './lab-fork-ingress-proxy.ts'
import { forkBoundExecutor, readForkVitality } from './lab-fork-lifetime.ts'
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
import { launchedForkSql } from './lab-fork-sibling-sqlite.ts'
import type { LaunchingForkSql } from './lab-fork-sibling-sqlite.ts'
import type { FrozenSqliteS0 } from './lab-fork-sqlite-s0.ts'
import { reapForkClones, settleForkSteps } from './lab-fork-volume-clone.ts'
import type { LabDataCloneLayout } from './lab-fork-volume-clone.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import { backendOf } from './lab-fork-run-s0.ts'
import type { LiveSqlMembers, RunS0 } from './lab-fork-run-s0.ts'
import type { ForkSqlState, LabForkBackend } from './lab-s0-universe.ts'
import { checkoutFaultOf, forkRefusal } from './lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { attestCleanS0Heap } from './vm/vm-clone-gates.ts'

/** One fork's DB: its own copy of the frozen SQLite file, whole clones of every frozen live server, or none. */
export type ForkDb =
  | { readonly kind: 'none' }
  | { readonly kind: 'sqlite'; readonly s0: FrozenSqliteS0; readonly staging: ForkDbStaging }
  | (LiveSqlMembers & {
      readonly kind: 'cloned_server'
      readonly servers: readonly [ClonedServerS0, ...ClonedServerS0[]]
    })

/** Everything one launch created so far; its teardown works from this alone. */
export interface ForkBuild {
  readonly runId: string
  readonly db: ForkDb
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
  readonly forkId: string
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
  | 'db_copy'
  | 'mounts'
  | 'readmit'
  | 'app_boot'
  | 'expose'
  | 'health'
  | 'attest'

/** One `lab.fork.phase_ms` record: when the stage began, in ms since its launch did, and how long it took. */
export interface ForkPhaseMs {
  readonly runId: string
  readonly forkId: string
  readonly phase: ForkPhase
  readonly startMs: number
  readonly ms: number
}

const phaseMs = channel('lab.fork.phase_ms')

/** One `lab.fork.launch_settled` record: how one launch ended and every stage it ran, in the order they ended. */
export interface ForkLaunchSettled {
  readonly runId: string
  readonly forkId: string
  readonly mode: ForkLaunch['mode']
  readonly backend: LabForkBackend
  readonly outcome: 'launched' | 'refused' | 'failed' | 'aborted'
  readonly launchMs: number
  readonly phases: readonly ForkPhaseMs[]
}

export const FORK_LAUNCH_SETTLED = 'lab.fork.launch_settled'
const launchSettled = channel(FORK_LAUNCH_SETTLED)
/** One message per fork copy made of a run's SQLite `S_0`: `{ runId, forkId, from }`. */
const sqliteS0Cloned = channel('lab.fork.sqlite_s0_cloned')

/** A teardown is never aborted: each engine call it makes is bounded by the engine runner. */
const TEARDOWN_SIGNAL = new AbortController().signal

type TimedStage = <T>(phase: ForkPhase, stage: () => Promise<T>) => Promise<T>

/** The clock of one launch: `timed` runs a stage and publishes how long it took, whether it worked or not. */
function phaseClock(runId: string, forkId: string) {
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

/** The env a fork launches with, its own databases, and how they mount. */
export interface BoundForkDb {
  readonly rewrite: LabForkDbEnvLaunch
  readonly sql: LaunchingForkSql
  readonly volume: AttachForkVolumeMount
  readonly staged: StagedForkMount
}

export async function runLaunchPipeline(
  deps: LabForkCoordinatorDeps,
  launch: ForkLaunch,
): Promise<PoolLaunchOutcome<LaunchedForkUniverse>> {
  const { mode, forkId, build, signal } = launch
  const { runId } = build
  const { timed, phases, elapsedMs } = phaseClock(runId, forkId)
  const settled = (outcome: ForkLaunchSettled['outcome']): void => {
    const end = { outcome, launchMs: elapsedMs(), phases }
    const record: ForkLaunchSettled = { runId, forkId, mode, backend: backendOf(build.s0), ...end }
    launchSettled.publish(record)
  }
  try {
    const out = await runLaunchStages(deps, launch, timed)
    settled(out.kind === 'launched' ? 'launched' : 'refused')
    return out
  } catch (error) {
    settled(signal.aborted ? 'aborted' : 'failed')
    throw error
  }
}

async function runLaunchStages(
  deps: LabForkCoordinatorDeps,
  launch: ForkLaunch,
  timed: TimedStage,
): Promise<PoolLaunchOutcome<LaunchedForkUniverse>> {
  const { target, forkId, build, lifetime, signal } = launch
  const { runId, db, s0, containerName, ledger, clones } = build
  const { supervisor, pod } = deps
  const { docker } = pod
  const { primary, originBase, internalPort: port, healthPath, healthTimeoutMs } = target

  const admission = await timed('admit', () => admitIsolatedFork(deps, launch.admission))
  if (admission.kind === 'unavailable')
    return forkRefusal(checkoutFaultOf(admission.reason), admission.detail)
  const { peers } = admission
  const readmit = (s: AbortSignal) =>
    readmitIsolatedFork(deps, { ...launch.admission, signal: s }, peers)

  const sentinel = mintForkSentinelWriteDir(deps.fsSentinelFor(runId), target.mounts)
  build.sentinelDir = sentinel.kind === 'private_write_dir' ? sentinel : null
  const helperImage = relayImageOf(deps.relayImage)
  const dbBinding =
    db.kind === 'sqlite'
      ? timed('db_copy', () => copySqliteS0(deps, launch, db)).then(bound => () => bound)
      : Promise.resolve((own: ForkIsolation) => bindIsolatedDb(target, db, own))
  const stack = { runId, sources: s0.sources, helperImage }
  const copied = timed('mounts', () => cloneStackSources(forkVolumeIo(deps), stack, clones, signal))
  const isolated = {
    ...{ runId, peers, resolver: target.resolver, signal, sources: copied },
    ...{ appNetworks: s0.appNetworks, siblings: s0.siblings, helperImage, env: runtimeConfigEnv() },
    servers: db.kind === 'cloned_server' ? db.servers : [],
    readyTimeoutMs: healthTimeoutMs,
  }
  const [binding, isolation, bindDb, sources] = await settleForkSteps(
    [
      timed('ingress', () => launch.openIngress(signal)),
      timed('isolation', () => startForkIsolation(deps, isolated, ledger)),
      dbBinding,
      copied,
    ],
    `lab fork ${forkId} launch`,
    signal,
  )
  const ownMounts = appOwnMounts(launch.admission.primaryMounts, s0.app, sources)
  const { rewrite, sql, volume, staged } = bindDb(isolation)
  const { sentinelDir } = build
  const argv = target.runArgs({
    ...{ runId, containerName, rewrite, isolation, volume, staged, forkUser: s0.app.user },
    ownMounts: [...ownMounts, ...(sentinelDir?.own ?? [])],
    addedMounts: sentinelDir?.added ?? [],
    droppedMounts: [],
    owner: supervisor.ownerExtraLabels(),
  })
  assertSandboxRuleArgv(argv, 'lab')
  const readmission = await timed('readmit', () => readmit(signal))
  if (readmission.kind === 'unavailable') return readmission
  supervisor.claimArtifact(runId, { kind: 'container', name: containerName, scope: 'fork' })
  build.claimed = true
  const whole = await timed('app_boot', async () => {
    await runOnBridges(docker, argv, { name: containerName, further: isolation.appBridges }, signal)
    return isolation.joinPrimary(containerName)
  })
  const exposed = {
    ...{ runId, forkId, container: containerName, forkNetwork: isolation.network },
    ...{ peers, binding, port, originBase, signal },
  }
  const { origin } = await timed('expose', () => exposeFork(deps, exposed, ledger, lifetime))
  const health = { origin, healthPath, timeoutMs: healthTimeoutMs, containerName }
  await timed('health', () => waitForForkHealthOrExit(docker, health, signal))
  const own = [containerName, ...clonesIn(whole)]
  const entropy = await timed('attest', async () => {
    const boot = await readForkBoot(pod, containerName, signal)
    launch.sampleRss(own)
    lifetime.onBeforeTeardown(await deps.watchForkSensors(runId, containerName, signal))
    return boot
  })
  const universe: LaunchedForkUniverse = {
    ...{ forkId, backend: backendOf(s0), origin, containerName, entropy },
    fsSentinel: forkFsSentinelOf(sentinel),
    heap: attestCleanS0Heap({ kind: 'independent_boot', boot: entropy }),
    sql: boundSqlOf(launchedForkSql(sql, whole), () => ({
      ...createLabDbExecutor(runtimeConfigEnv(), lifetime.signal),
      endpoint: { kind: 'host' },
    })),
  }
  // Without its proxy a fork answers nobody, so its proxy counts as part of it.
  const vitality = (s: AbortSignal) => readForkVitality(docker, [...own, binding.proxyContainer], s)
  return { kind: 'launched', lease: { universe, readmit, vitality, lifetime } }
}

/** The boot of a launched fork's app container, as the host's engine reports it. */
async function readForkBoot(
  { endpoint, docker }: ForkIo['pod'],
  container: string,
  signal: AbortSignal,
): Promise<IndependentBoot> {
  if (endpoint.kind !== 'host')
    throw new Error(
      `lab fork: ${container} runs on a guest's engine, so its boot is no independent one`,
    )
  const argv = ['inspect', '--type', 'container', '--format', LAUNCHED_FORK_FORMAT, container]
  assertSandboxRuleArgv(argv, 'lab')
  const [containerId, startedAt] = JSON.parse(await docker(argv, signal)) as unknown[]
  return independentBootOf({ engine: endpoint, containerId, startedAt })
}

export const LAUNCHED_FORK_FORMAT = '[{{json .Id}},{{json .State.StartedAt}}]'

/** The SQLite fork `container` reads its own clone volume `cloneName` at the live path. */
export function bindVolumeClone(
  rewrite: Extract<ForkDbStaging, { readonly kind: 'in_place' }>['rewrite'],
  container: string,
  cloneName: string,
  layout: LabDataCloneLayout,
): BoundForkDb {
  return {
    rewrite,
    sql: {
      kind: 'sql',
      connections: [{ engine: 'sqlite', container, file: rewrite.liveFile }],
      gaps: [],
    },
    volume: { kind: 'clone', live: rewrite.volume, cloneName, layout },
    staged: { kind: 'none' },
  }
}

/** The fork's own copy of the run's SQLite `S_0`: a clone of its volume, a host file the fork mounts, or its sibling clone's. */
export async function copySqliteS0(
  deps: ForkIo,
  {
    target,
    forkId,
    build,
    signal,
  }: Pick<ForkLaunch, 'target' | 'forkId' | 'signal'> & {
    readonly build: Pick<ForkBuild, 'runId' | 'containerName' | 'clones'>
  },
  { s0, staging }: Extract<ForkDb, { readonly kind: 'sqlite' }>,
): Promise<BoundForkDb> {
  const { runId, containerName, clones } = build
  const cloned = () => sqliteS0Cloned.publish({ runId, forkId, from: s0.copy.kind })
  switch (staging.kind) {
    case 'in_place': {
      if (s0.copy.kind !== 'volume') throw new Error(`lab fork ${forkId}: S_0 is in no volume`)
      const { rewrite } = staging
      const { volume: live } = rewrite
      const nonce = randomBytes(4).toString('hex')
      const into = { ...live, volumeName: labDataVolumeName(runId, 'fork', nonce) }
      const content = { kind: 'whole' } as const
      const copy = { runId, imageName: target.image, fromVolume: s0.copy.volume, into, content }
      await cloneAttachForkVolume(forkVolumeIo(deps), copy, clones, signal)
      cloned()
      return bindVolumeClone(rewrite, containerName, into.volumeName, 'volume_root')
    }
    case 'in_sibling': {
      const { rewrite } = staging
      cloned()
      return {
        rewrite,
        sql: { kind: 'in_sibling', live: rewrite.sibling.container, file: rewrite.liveFile },
        volume: { kind: 'live_mounts' },
        staged: { kind: 'none' },
      }
    }
    case 'host_staged': {
      const { mount, connection } = await staging.stage(containerName)
      cloned()
      return {
        rewrite: staging.rewrite,
        sql: { kind: 'sql', connections: [connection], gaps: [] },
        volume: { kind: 'live_mounts' },
        staged: mount,
      }
    }
    default:
      return assertNever(staging)
  }
}

/** The fork's cloned servers, bound in place of the live ones once they answer; without a database, its env as it is. */
export function bindIsolatedDb(
  target: ForkTarget,
  db: Exclude<ForkDb, { readonly kind: 'sqlite' }>,
  isolation: ForkIsolation,
): BoundForkDb {
  const { env, extraEnv, primary: primaryContainer } = target
  const unmounted = { volume: { kind: 'live_mounts' }, staged: { kind: 'none' } } as const
  switch (db.kind) {
    case 'none':
      return {
        rewrite: { kind: 'no_database', env: { ...env }, extraEnv: { ...extraEnv } },
        ...{ sql: { kind: 'none' }, ...unmounted },
      }
    case 'cloned_server': {
      const { live, gaps } = db
      const launch = pgClonedServerLaunch({ env, extraEnv, primaryContainer, live, isolation })
      const { rewrite, connections } = launch
      return { rewrite, sql: { kind: 'sql', connections, gaps }, ...unmounted }
    }
    default:
      return assertNever(db)
  }
}

/** Every container of an isolation that stands in for a live one. */
export const clonesIn = ({ clones, siblings }: ForkIsolation): string[] =>
  [...clones, ...siblings].map(({ container }) => container)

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
  const { runId, containerName, ledger, clones, db } = build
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
  if (db.kind === 'sqlite' && db.staging.kind === 'host_staged') {
    const { staging } = db
    await step(() => staging.remove())
  }
  const remaining = held()
  if (build.sentinelDir !== null) remaining.push(build.sentinelDir.hostDir)
  return remaining.length > 0
    ? { kind: 'retained', remaining, errors }
    : { kind: 'gone', faults: errors }
}
