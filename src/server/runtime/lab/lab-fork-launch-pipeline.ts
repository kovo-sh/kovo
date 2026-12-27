/**
 * One fork launch, from its admission to a healthy fork (`layer: runtime`, the launch half of
 * `lab-fork-coordinator.ts`), and the teardown of whatever it built.
 *
 *   - Stages ({@link runLaunchPipeline}): once the fork is admitted, everything that needs nothing of the others runs side
 *     by side: the run's ingress, the fork's bridge with its database servers, its own copy of a SQLite `S_0` and its own
 *     copy of every app mount. A failed one is thrown only once all of them settled, so no teardown races a copy. Then the
 *     live stack is admitted again, right before `docker run`.
 *   - Timing: each stage publishes one `lab.fork.phase_ms` record; stages that ran side by side overlap. The launch's end
 *     publishes them all again as one `lab.fork.launch_settled` record, whether it worked or not.
 *   - Teardown ({@link reapForkBuild}) works from the {@link ForkBuild} alone: the app container goes first, and only once
 *     it is gone what it depends on.
 */
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { assertNever } from '../../../shared/run-status.ts'
import {
  cloneAttachForkVolume,
  waitForForkHealthOrExit,
  type AttachForkVolumeClone,
  type AttachForkVolumeMount,
  type StagedForkMount,
} from './lab-attach-fork-launch.ts'
import { ATTACH_SQLITE_FORK_MOUNT } from './lab-attach-sqlite-stage.ts'
import { cloneForkAppMounts, reapForkClones } from './lab-fork-app-mounts.ts'
import { relayImageOf, startForkIsolation, stopForkIsolation } from './lab-fork-cloned-server.ts'
import type { ClonedServerS0, ForkIsolation, ForkLedger } from './lab-fork-cloned-server.ts'
import type {
  ForkDbStaging,
  ForkTarget,
  LabForkBackend,
  LabForkCoordinatorDeps,
  LaunchedForkUniverse,
} from './lab-fork-coordinator.ts'
import { pgClonedServerLaunch } from './lab-fork-db-env.ts'
import type { LabForkDbEnvLaunch } from './lab-fork-db-env.ts'
import { exposeFork } from './lab-fork-ingress-proxy.ts'
import type { ForkIngressBinding } from './lab-fork-ingress-proxy.ts'
import { forkBoundExecutor, readForkVitality } from './lab-fork-lifetime.ts'
import type { LabForkMountCache } from './lab-fork-mount-cache.ts'
import { openForkMountSnapshot, withClonedMounts } from './lab-fork-mount-snapshot.ts'
import type { ClonedForkMount } from './lab-fork-mount-snapshot.ts'
import { admitIsolatedFork, readmitIsolatedFork } from './lab-fork-pg-route.ts'
import type { IsolatedForkInput } from './lab-fork-pg-route.ts'
import type {
  ForkLifetimeScope,
  ForkReapOutcome,
  PoolLaunchOutcome,
} from './lab-fork-pool-types.ts'
import {
  forkFsSentinelOf,
  mintForkSentinelWriteDir,
  removeForkSentinelWriteDir,
} from './lab-fork-shared-mounts.ts'
import type { ForkSentinelWriteDir } from './lab-fork-shared-mounts.ts'
import type { FrozenSqliteS0 } from './lab-fork-sqlite-s0.ts'
import { settleForkSteps } from './lab-fork-volume-clone.ts'
import { CLEAN_S0_HEAP } from './lab-fork-warm-pod.ts'
import { openForkWarmReset } from './lab-fork-warm-reset.ts'
import type { ForkResetStores } from './lab-fork-warm-reset.ts'
import { readLaunchedFork } from './lab-fork-write-surface.ts'
import type { ForkMountOwner } from './lab-fork-write-surface.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import type { LabUniverseMembers } from './lab-runner-types.ts'
import { checkoutFaultOf, forkRefusal } from './lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** One fork's DB: its own copy of the frozen SQLite file, or whole clones of every frozen live server. */
export type ForkDb =
  | { readonly kind: 'sqlite'; readonly s0: FrozenSqliteS0; readonly staging: ForkDbStaging }
  | {
      readonly kind: 'cloned_server'
      readonly live: LabUniverseMembers
      readonly servers: readonly [ClonedServerS0, ...ClonedServerS0[]]
    }

/** Everything one launch created so far; its teardown works from this alone. */
export interface ForkBuild {
  readonly runId: string
  readonly db: ForkDb
  readonly containerName: string
  /** Whether the app container is claimed and may exist. */
  claimed: boolean
  /** The bridge, cloned servers, sinkhole and bridged endpoints. */
  readonly ledger: ForkLedger
  /** Every per-fork copy of the primary's volumes and binds, named before it exists. */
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
  readonly mountCache: LabForkMountCache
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

/** The env a fork launches with, the connections of its own databases, and how they mount and reset. */
interface BoundForkDb {
  readonly rewrite: LabForkDbEnvLaunch
  readonly connections: LabUniverseMembers
  readonly volume: AttachForkVolumeMount
  readonly staged: StagedForkMount
  readonly stores: ForkResetStores
}

const backendOf = (db: ForkDb): LabForkBackend =>
  db.kind === 'sqlite' ? 'sqlite_s0' : 'cloned_server'

export async function runLaunchPipeline(
  deps: LabForkCoordinatorDeps,
  launch: ForkLaunch,
): Promise<PoolLaunchOutcome<LaunchedForkUniverse>> {
  const { mode, forkId, build, signal } = launch
  const { runId } = build
  const { timed, phases, elapsedMs } = phaseClock(runId, forkId)
  const settled = (outcome: ForkLaunchSettled['outcome']): void => {
    const end = { outcome, launchMs: elapsedMs(), phases }
    const record: ForkLaunchSettled = { runId, forkId, mode, backend: backendOf(build.db), ...end }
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
  const { runId, db, containerName, ledger, clones } = build
  const { docker, exec, supervisor } = deps
  const { primary, originBase, internalPort: port, healthPath, healthTimeoutMs } = target

  const admission = await timed('admit', () => admitIsolatedFork(deps, launch.admission))
  if (admission.kind === 'unavailable')
    return forkRefusal(checkoutFaultOf(admission.reason), admission.detail)
  const { peers } = admission
  const readmit = (s: AbortSignal) =>
    readmitIsolatedFork(deps, { ...launch.admission, signal: s }, peers)

  const sentinel = mintForkSentinelWriteDir(deps.fsSentinelFor(runId), target.mounts)
  build.sentinelDir = sentinel.kind === 'private_write_dir' ? sentinel : null
  const app = {
    runId,
    primary,
    mounts: launch.admission.primaryMounts,
    forkUser: target.forkUser,
    bindImage: relayImageOf(deps.relayImage),
    mountCache: launch.mountCache,
  }
  const isolated = {
    ...{ runId, peers, resolver: target.resolver, signal },
    servers: db.kind === 'cloned_server' ? db.servers : [],
    readyTimeoutMs: healthTimeoutMs,
  }
  const [binding, isolation, sqlite, ownMounts] = await settleForkSteps(
    [
      timed('ingress', () => launch.openIngress(signal)),
      timed('isolation', () => startForkIsolation(deps, isolated, ledger)),
      db.kind === 'sqlite'
        ? timed('db_copy', () => copySqliteS0(deps, launch, db))
        : Promise.resolve(null),
      timed('mounts', () => cloneForkAppMounts(deps, app, clones, signal)),
    ],
    `lab fork ${forkId} launch`,
    signal,
  )
  const bound = sqlite ?? bindClonedServers(target, db, isolation)
  const { rewrite, connections, volume, staged, stores } = bound
  const { sentinelDir } = build
  const argv = target.runArgs({
    ...{ runId, containerName, rewrite, isolation, volume, staged },
    ownMounts: [...ownMounts, ...(sentinelDir?.own ?? [])],
    addedMounts: sentinelDir?.added ?? [],
    owner: supervisor.ownerExtraLabels(),
  })
  assertSandboxRuleArgv(argv, 'lab')
  const readmission = await timed('readmit', () => readmit(signal))
  if (readmission.kind === 'unavailable') return readmission
  supervisor.claimArtifact(runId, { kind: 'container', name: containerName, scope: 'fork' })
  build.claimed = true
  await timed('app_boot', () => docker(argv, signal))
  const exposed = {
    ...{ runId, forkId, container: containerName, forkNetwork: isolation.network },
    ...{ peers, binding, port, originBase, signal },
  }
  const { origin } = await timed('expose', () => exposeFork(deps, exposed, ledger, lifetime))
  const health = { origin, healthPath, timeoutMs: healthTimeoutMs, containerName }
  await timed('health', () => waitForForkHealthOrExit(docker, health, signal))
  const own = [containerName, ...isolation.clones.map(c => c.container)]
  const { writeSurface, entropy } = await timed('attest', async () => {
    const owners: ForkMountOwner[] = [
      ...clones.map(({ volume: { dataDir, volumeName } }) => {
        return { kind: 'app_volume_clone', target: dataDir, volumeName } as const
      }),
      ...stagedTargetOf(staged).map(db => ({ kind: 'host_staged_db', target: db }) as const),
    ]
    if (sentinelDir !== null) owners.push({ kind: 'host_sentinel', target: sentinelDir.writeDir })
    const launched = { container: containerName, launchArgv: argv, owners }
    const facts = await readLaunchedFork(docker, launched, signal)
    launch.sampleRss(own)
    lifetime.onBeforeTeardown(await deps.watchForkSensors(runId, containerName, signal))
    return facts
  })
  const writableClones = clonedMountsOf(clones, writeSurface.clonedMounts, bound)
  const dbReset = openForkWarmReset(forkBoundExecutor(exec, lifetime), stores)
  const mountSnapshot = () =>
    openForkMountSnapshot(deps, {
      ...{ runId, imageName: app.bindImage, user: target.forkUser },
      ...{ mounts: writableClones, clones, lifetime },
    })
  const universe: LaunchedForkUniverse = {
    ...{ forkId, backend: backendOf(db), origin, containerName, connections },
    fsSentinel: forkFsSentinelOf(sentinel),
    warmReset: writableClones.length === 0 ? dbReset : withClonedMounts(dbReset, mountSnapshot()),
    ...{ writeSurface, entropy, heap: CLEAN_S0_HEAP },
  }
  // Without its proxy a fork answers nobody, so its proxy counts as part of it.
  const vitality = (s: AbortSignal) => readForkVitality(docker, [...own, binding.proxyContainer], s)
  return { kind: 'launched', lease: { universe, readmit, vitality, lifetime } }
}

/** The fork's own copy of the run's SQLite `S_0`: a clone of its volume, or a host file the fork mounts. */
async function copySqliteS0(
  deps: LabForkCoordinatorDeps,
  { target, forkId, build, signal }: ForkLaunch,
  { s0, staging }: Extract<ForkDb, { readonly kind: 'sqlite' }>,
): Promise<BoundForkDb> {
  const { runId, containerName, clones } = build
  const cloned = () => sqliteS0Cloned.publish({ runId, forkId, from: s0.copy.kind })
  switch (staging.kind) {
    case 'in_place': {
      if (s0.copy.kind !== 'volume') throw new Error(`lab fork ${forkId}: S_0 is in no volume`)
      const { rewrite } = staging
      const { volume: live, liveFile } = rewrite
      const nonce = randomBytes(4).toString('hex')
      const into = { ...live, volumeName: labDataVolumeName(runId, 'fork', nonce) }
      const content = { kind: 'whole' } as const
      const copy = { runId, imageName: target.image, fromVolume: s0.copy.volume, into, content }
      await cloneAttachForkVolume(deps, copy, clones, signal)
      cloned()
      // The app reads its own clone volume at the live path; the `S_0` file beside it is only what a reset reads.
      const conn = { engine: 'sqlite', container: containerName, file: liveFile } as const
      return {
        rewrite,
        connections: [conn],
        volume: { kind: 'clone', live, cloneName: into.volumeName },
        staged: { kind: 'none' },
        stores: { kind: 'sqlite', store: { kind: 'in_container', conn, s0File: s0.file } },
      }
    }
    case 'host_staged': {
      const { mount, connection, store } = await staging.stage(containerName)
      cloned()
      return {
        rewrite: staging.rewrite,
        connections: [connection],
        volume: { kind: 'live_mounts' },
        staged: mount,
        stores: { kind: 'sqlite', store },
      }
    }
    default:
      return assertNever(staging)
  }
}

/** The fork's cloned servers, bound in place of the live ones once they answer. */
function bindClonedServers(target: ForkTarget, db: ForkDb, isolation: ForkIsolation): BoundForkDb {
  if (db.kind !== 'cloned_server') throw new Error('lab fork: a SQLite fork has no cloned server')
  const { env, extraEnv, primary: primaryContainer } = target
  const { live, servers } = db
  return {
    ...pgClonedServerLaunch({ env, extraEnv, primaryContainer, live, isolation }),
    volume: { kind: 'live_mounts' },
    staged: { kind: 'none' },
    stores: { kind: 'cloned_servers', servers, isolation },
  }
}

/** The fork's clones the engine reports writable at `targets`, and where each one's content sits. */
function clonedMountsOf(
  clones: readonly AttachForkVolumeClone[],
  targets: readonly string[],
  { volume, stores }: BoundForkDb,
): readonly ClonedForkMount[] {
  return clones.flatMap(({ volume: { volumeName, dataDir: target } }): ClonedForkMount[] => {
    if (!targets.includes(target)) return []
    if (volume.kind !== 'clone' || volume.cloneName !== volumeName)
      return [{ target, volumeName, content: { kind: 'subpath' } }]
    if (stores.kind !== 'sqlite' || stores.store.kind !== 'in_container')
      throw new Error(`lab fork: the data volume at ${target} holds no SQLite file of the fork`)
    const { file: liveFile } = stores.store.conn
    return [{ target, volumeName, content: { kind: 'sqlite_volume', liveFile } }]
  })
}

/** In-container target of a staged SQLite mount. */
function stagedTargetOf(staged: StagedForkMount): readonly string[] {
  switch (staged.kind) {
    case 'none':
      return []
    case 'dir':
      return [ATTACH_SQLITE_FORK_MOUNT]
    case 'file':
      return [staged.targetFile]
    default:
      return assertNever(staged)
  }
}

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
  await reapForkClones(deps, runId, clones, step, TEARDOWN_SIGNAL)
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
