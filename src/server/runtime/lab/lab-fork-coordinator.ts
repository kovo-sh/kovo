/**
 * The one lab fork engine (`layer: runtime`, sandbox-lab only): a fork is an isolated copy of a run's live primary over
 * its own copy of the live databases, reachable on its own loopback origin, while the live stack stays untouched. What
 * differs between a lab Kovo booted and a stack attached by `--origin` is behind {@link ForkTargetAdapter}
 * (`lab-fork-adapter-booted.ts`, `lab-fork-adapter-attach.ts`); everything else happens here, once.
 *
 *   - Universe: the adapter attests the target and its live databases, then ONE `S_0` is frozen: every live server into
 *     its own volume (`lab-fork-pg-route.ts`), or a SQLite file into the warm DB pool.
 *   - Admission (`admitIsolatedFork`): one for every engine and both modes, asked again right before `docker run` and
 *     before a hand-over.
 *   - Launch: the fork's own `--internal` bridge with a clone of every server, its own copy of every mount, its own FS
 *     sentinel dir, then the primary's own launch under a fresh name. Every engine object is claimed in the run's ledger
 *     before it is created. The host reaches the fork through the run's one proxy (`lab-fork-ingress-proxy.ts`).
 *   - Teardown: everything on the host that uses the fork (forwarder, sensor watch, `docker stats`, warm resets, the
 *     caller's DB calls) is bound to its lifetime and ends first. Then the app container goes, and only once it is gone
 *     what it depends on. A container the engine kept is `retained` with all of that intact, and the next `dispose` or
 *     `disposeRun` tries again; a failed launch is held to the same rule.
 *   - Run phases, standbys, hand-overs and leases belong to the pool (`lab-fork-pool.ts`).
 */
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { assertNever } from '../../../shared/run-status.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import {
  cloneAttachForkVolume,
  waitForForkHealthOrExit,
  type AttachForkVolumeClone,
  type AttachForkVolumeMount,
  type AttachMount,
  type ForkOwnMount,
  type StagedForkMount,
} from './lab-attach-fork-launch.ts'
import { ATTACH_SQLITE_FORK_MOUNT } from './lab-attach-sqlite-stage.ts'
import { cloneForkAppMounts, reapForkClones } from './lab-fork-app-mounts.ts'
import { relayImageOf, startForkIsolation, stopForkIsolation } from './lab-fork-cloned-server.ts'
import type {
  ClonedServerS0,
  ForkIo,
  ForkIsolation,
  ForkLedger,
  LabForkRelayImage,
} from './lab-fork-cloned-server.ts'
import { pgClonedServerLaunch, s0ForkDbPairs } from './lab-fork-db-env.ts'
import type { LabForkDbEnvLaunch, LabForkDbEnvRefusal, LabForkDbPair } from './lab-fork-db-env.ts'
import { exposeFork } from './lab-fork-ingress-proxy.ts'
import type { ForkIngressBinding } from './lab-fork-ingress-proxy.ts'
import { forkBoundExecutor, openForkLifetime, readForkVitality } from './lab-fork-lifetime.ts'
import { LabForkRssLedger, measureForkSetRss } from './lab-fork-memory.ts'
import { LabForkMountCache } from './lab-fork-mount-cache.ts'
import { readHostAvailMemBytes } from '../sandbox/worker-backend-docker.ts'
import type { ForkOriginBase } from './lab-fork-origin.ts'
import type { ForkPgResolverPlan } from './lab-fork-pg-bridge.ts'
import {
  admitIsolatedFork,
  dropClonedForkServers,
  findForkIsolation,
  freezeClonedForkServers,
  readmitIsolatedFork,
} from './lab-fork-pg-route.ts'
import type { IsolatedForkInput, PgForkRunServers, PgServerFronts } from './lab-fork-pg-route.ts'
import { LabForkPool } from './lab-fork-pool.ts'
import type {
  ForkLifetimeScope,
  ForkReapOutcome,
  ForkTemplateKey,
  PooledFork,
  PoolForkOutcome,
  PoolLaunchOutcome,
  PoolPrewarmOutcome,
} from './lab-fork-pool-types.ts'
import {
  admissionMounts,
  forkFsSentinelOf,
  mintForkSentinelWriteDir,
  removeForkSentinelWriteDir,
} from './lab-fork-shared-mounts.ts'
import type { ForkFsSentinel, ForkSentinelWriteDir } from './lab-fork-shared-mounts.ts'
import { forkDbPairs } from './lab-fork-universe-discovery.ts'
import type { SqliteForkStore } from './lab-fork-sqlite-reset.ts'
import { CLEAN_S0_HEAP } from './lab-fork-warm-pod.ts'
import type { CleanS0Heap, ForkWriteSurface, WarmPodResetPort } from './lab-fork-warm-pod.ts'
import { openForkWarmReset } from './lab-fork-warm-reset.ts'
import type { ForkResetStores } from './lab-fork-warm-reset.ts'
import { readForkWriteSurface } from './lab-fork-write-surface.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import type { LabPrimaryVolume } from './lab-runner-base.ts'
import type {
  LabFsSentinelMount,
  LabUniverseForkBackend,
  LabUniverseForkHandle,
  LabUniverseMembers,
  LabUniversePort,
} from './lab-runner-types.ts'
import { checkoutFaultOf, standingOnPrimary, unsettled } from './lab-s0-forkability.ts'
import type {
  ContainerSpawnMeter,
  RefusedFinding,
  S0Finding,
  S0Ledger,
  S0Reading,
  UnsettledFinding,
} from './lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** How a fork's DB was forked: a warm-pool checkout (SQLite), or whole cloned servers on its own bridge. */
export type LabForkBackend = LabUniverseForkBackend | 'cloned_server'

/** What one launch hands the pool. */
export interface LaunchedForkUniverse {
  readonly forkId: string
  readonly backend: LabForkBackend
  readonly origin: string
  readonly containerName: string
  /** The fork's DB connections, index-aligned with the live DBs it redirects. */
  readonly connections: LabUniverseMembers
  /** Where the host plants and lists this fork's FS sentinels (its own dir, never the live services'). */
  readonly fsSentinel: ForkFsSentinel
  /** Puts the fork's own DB back under its running app (`lab-fork-warm-reset.ts`). */
  readonly warmReset: WarmPodResetPort
  /** Where its app container can persist a write (`lab-fork-write-surface.ts`). */
  readonly writeSurface: ForkWriteSurface
  /** No round has dialed a launched fork yet: the pool never takes one back. */
  readonly heap: CleanS0Heap
}

/** One live fork universe as its caller holds it: its own primary container, DB fork and host loopback origin. */
export type LabForkUniverse = PooledFork<LaunchedForkUniverse>
export type LabForkOutcome = PoolForkOutcome<LaunchedForkUniverse>

/** A run's fork port (`LabRunner.forkPortFor`). */
export interface LabForkPort {
  /** The target's frozen `S_0` forkability, attested once per run without starting a container. */
  forkability(signal: AbortSignal): Promise<S0Reading>
  fork(signal: AbortSignal): Promise<LabForkOutcome>
  /** Start single-flight S_0 freeze and keep the warm standby (a second fork on slow boots) while `signal` is unaborted. */
  prewarm(signal: AbortSignal): Promise<PoolPrewarmOutcome>
}

/** A SQLite fork file copied out of the primary: the mount the fork reads it by, and its connection in the fork. */
export interface StagedForkDb {
  readonly mount: Exclude<StagedForkMount, { readonly kind: 'none' }>
  readonly connection: DbConnection
  /** The staged file and the `S_0` copy a warm reset puts it back to. */
  readonly store: SqliteForkStore
}

type RewriteOf<K extends LabForkDbEnvLaunch['kind']> = Extract<LabForkDbEnvLaunch, { kind: K }>

/** Where a pool fork's DB file is when the fork launches, and the env that names it. */
export type ForkDbStaging =
  /** In the fork's own clone of the primary's data volume. */
  | { readonly kind: 'in_place'; readonly rewrite: RewriteOf<'exact_volume_clone'> }
  | {
      readonly kind: 'host_staged'
      readonly rewrite: RewriteOf<'rewritten' | 'exact_file_mount'>
      stage(container: string, signal: AbortSignal): Promise<StagedForkDb>
      /** Removes the staged copy (idempotent). */
      remove(): void
    }

/** How a pool fork's DB replaces the live one, or why its env cannot be pointed at it. */
export type ForkDbPlan =
  | { readonly kind: 'refused'; readonly reason: LabForkDbEnvRefusal }
  | { readonly kind: 'launch'; readonly staging: ForkDbStaging }

/** What a fork's `docker run` names of its own: nothing in it is the live primary's. */
export interface ForkRunInput {
  readonly runId: string
  readonly containerName: string
  readonly rewrite: LabForkDbEnvLaunch
  readonly isolation: Pick<ForkIsolation, 'network' | 'resolver'>
  readonly volume: AttachForkVolumeMount
  readonly ownMounts: readonly ForkOwnMount[]
  /** Fork-owned `--mount` values with no live counterpart. */
  readonly addedMounts: readonly string[]
  readonly staged: StagedForkMount
  readonly owner: Record<string, string>
}

/** The live primary a fork copies, as the engine and its launch attest it now. */
export interface ForkTarget {
  readonly kind: 'target'
  readonly primary: { readonly name: string; readonly id: string }
  readonly image: string
  readonly env: Readonly<Record<string, string>>
  readonly extraEnv: Readonly<Record<string, string>>
  readonly forkUser: string
  readonly mounts: readonly AttachMount[]
  /** The network whose names the fork bridge mirrors, and the primary's others (none of them mirrored). */
  readonly networkName: string
  readonly otherNetworks: readonly string[]
  readonly externalBridgePeerIds: ReadonlySet<string>
  readonly resolver: ForkPgResolverPlan
  readonly originBase: ForkOriginBase
  readonly internalPort: number
  readonly healthPath: string
  readonly healthTimeoutMs: number
  planDb(pairs: readonly [LabForkDbPair, ...LabForkDbPair[]], forkId: string): ForkDbPlan
  runArgs(input: ForkRunInput): string[]
}

/** A target whose live databases are attested: what `S_0` is frozen from, and what the adapter keeps of it. */
export interface AttestedForkUniverse<Facts> {
  readonly kind: 'attested'
  readonly live: LabUniverseMembers
  readonly networkName: string
  readonly primary: { readonly name: string; readonly id: string }
  /** The host-known fronts of a live server. */
  readonly fronts: PgServerFronts
  readonly facts: Facts
}

/** Everything that depends on how a run came by its target. */
export interface ForkTargetAdapter<Facts, K extends ForkTemplateKey> {
  /** Error prefix, and the `mode` of the launch channel. */
  readonly label: string
  readonly mode: 'booted' | 'attach'
  /** Read the target and its live databases; no container is started. */
  attest(runId: string, signal: AbortSignal): Promise<AttestedForkUniverse<Facts> | RefusedFinding>
  originOf(runId: string): string | undefined
  /** The container id of the primary Kovo launched for the run, or `undefined` while it has none. */
  primaryIdOf(runId: string): string | undefined
  keyOf(runId: string): K | undefined
  /** The target on `key`'s template, or why nothing can be launched on it now. */
  targetOf(runId: string, facts: Facts, key: K): ForkTarget | UnsettledFinding
  /** The fork primary's own memory limit. */
  memoryLimitOf(facts: Facts, key: K): string
  /** The proxy that serves the run's `fork.sock`. */
  ingress(runId: string, key: K, signal: AbortSignal): Promise<ForkIngressBinding>
  /** Drop what the run holds here (idempotent; a failed drop is retried by the next). */
  drop(runId: string): Promise<void>
}

export interface LabForkCoordinatorDeps extends ForkIo {
  readonly universe: Pick<LabUniversePort, 'start' | 'checkout' | 'disposeRun'>
  /** The image of an attach run's proxy and of the helper that copies app mounts. */
  readonly relayImage: LabForkRelayImage
  /** The run's armed FS sentinel (live: `LabRunner.fsSentinelMountFor`): a fork swaps its write bind for its own. */
  readonly fsSentinelFor: (runId: string) => LabFsSentinelMount | undefined
  /** The runner's one frozen `S_0` per run, shared by its coordinators. */
  readonly s0: S0Ledger
  /** Join a fork's app container to the run's eBPF sensor watch (`lab-runner-sensors.ts`); resolves its release. */
  readonly watchForkSensors: (
    runId: string,
    container: string,
    signal: AbortSignal,
  ) => Promise<() => Promise<void>>
}

interface ReadyStart<Facts> {
  readonly kind: 'ready'
  readonly live: LabUniverseMembers
  readonly pg: PgForkRunServers
  readonly facts: Facts
}

/** One fork's DB: a warm-pool checkout with its env plan, or whole clones of every frozen live server. */
type ForkDb =
  | {
      readonly kind: 'pool'
      readonly handle: LabUniverseForkHandle
      readonly plan: Extract<ForkDbPlan, { readonly kind: 'launch' }>
    }
  | {
      readonly kind: 'cloned_server'
      readonly servers: readonly [ClonedServerS0, ...ClonedServerS0[]]
    }

/** Everything one launch created so far; its teardown works from this alone. */
interface ForkBuild {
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
interface ForkLaunch<Facts, K extends ForkTemplateKey> {
  readonly started: ReadyStart<Facts>
  readonly key: K
  readonly target: ForkTarget
  readonly forkId: string
  readonly build: ForkBuild
  readonly lifetime: ForkLifetimeScope
  readonly signal: AbortSignal
}

/** One message per launched fork: `{ runId, forkId, mode, backend }`. */
const forkLaunched = channel('lab.fork.launched')

/** A teardown is never aborted: each engine call it makes is bounded by the engine runner. */
const TEARDOWN_SIGNAL = new AbortController().signal

const throwAll = (failures: readonly unknown[], message: string): void => {
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1) throw new AggregateError(failures, message)
}

const rejectionsOf = (settled: readonly PromiseSettledResult<unknown>[]): unknown[] =>
  settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : []))

const clonedVolumeOf = (rewrite: LabForkDbEnvLaunch): LabPrimaryVolume | null =>
  rewrite.kind === 'exact_volume_clone' ? rewrite.volume : null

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

/** Run-scoped fork universes over one kind of target; disposed on stop / stopAll / session close. */
export class LabForkCoordinator<Facts, K extends ForkTemplateKey> {
  readonly #adapter: ForkTargetAdapter<Facts, K>
  readonly #deps: LabForkCoordinatorDeps
  readonly #pool: LabForkPool<ReadyStart<Facts>, K, LaunchedForkUniverse>
  /** Measured fork-set memory per run: sizes the standby depth. */
  readonly #rss = new LabForkRssLedger()
  /** What `deps.exec`'s engine never changes about its containers: every admission and mount clone reads it. */
  readonly #mountCache = new LabForkMountCache()
  /** Failed launches whose teardown left something behind, by run: the pool never owned them. */
  readonly #stranded = new Map<string, Set<ForkLifetimeScope>>()
  /** Runs whose drop has not succeeded yet, with the frozen servers still to remove: a later `disposeRun` retries. */
  readonly #undropped = new Map<string, Set<PgForkRunServers>>()

  constructor(adapter: ForkTargetAdapter<Facts, K>, deps: LabForkCoordinatorDeps) {
    this.#adapter = adapter
    this.#deps = deps
    this.#pool = new LabForkPool({
      label: adapter.label,
      now: () => performance.now(),
      s0: deps.s0,
      exec: deps.exec,
      originOf: runId => adapter.originOf(runId),
      primaryIdOf: runId => adapter.primaryIdOf(runId),
      keyOf: runId => adapter.keyOf(runId),
      start: (runId, signal, meter) => this.#start(runId, signal, meter),
      survey: (runId, started, exec, signal) => this.#survey(runId, started, exec, signal),
      standbyDepth: (runId, { pg, facts }, key, demand) =>
        this.#rss.standbyDepth(runId, adapter.memoryLimitOf(facts, key), pg, {
          ...demand,
          hostAvailableBytes: readHostAvailMemBytes(),
        }),
      launch: (runId, started, key, signal) => this.#launch(runId, started, key, signal),
      dropStarted: (runId, started) => this.#dropStarted(runId, started),
    })
  }

  portFor(runId: string): LabForkPort {
    return {
      forkability: signal => this.#pool.forkability(runId, signal),
      fork: signal => this.#pool.fork(runId, signal),
      prewarm: signal => this.#pool.prewarm(runId, signal),
    }
  }

  /** Whether the run has a universe (starting, started or being dropped). */
  isLive(runId: string): boolean {
    return this.#pool.isLive(runId)
  }

  /** End the run's forks and drop its universe; rejects with every failure, and what one left is retried here. */
  async disposeRun(runId: string): Promise<void> {
    // A live run is dropped by its pool; one that already ended may still hold what an earlier drop left.
    const ended = !this.isLive(runId) && this.#leftoverRuns().has(runId)
    const work = [this.#pool.disposeRun(runId), ...(ended ? [this.#dropLeftovers(runId)] : [])]
    throwAll(rejectionsOf(await Promise.allSettled(work)), this.#dropMessage(runId))
  }

  async disposeAll(): Promise<void> {
    const ended = [...this.#leftoverRuns()].filter(runId => !this.isLive(runId))
    const work = [this.#pool.disposeAll(), ...ended.map(runId => this.#dropLeftovers(runId))]
    const failures = rejectionsOf(await Promise.allSettled(work))
    throwAll(failures, `${this.#adapter.label} disposeAll failed`)
  }

  #leftoverRuns(): ReadonlySet<string> {
    return new Set([...this.#stranded.keys(), ...this.#undropped.keys()])
  }

  #dropMessage(runId: string): string {
    return `${this.#adapter.label} drop of run ${runId} failed`
  }

  // ---- Universe ----

  /** Drop the run's stranded launches, warm pool, frozen server `S_0`s and ingress; each step is idempotent. */
  async #dropStarted(runId: string, started: ReadyStart<Facts> | null): Promise<void> {
    const undropped = this.#undropped.get(runId) ?? new Set<PgForkRunServers>()
    this.#undropped.set(runId, undropped)
    if (started !== null) undropped.add(started.pg)
    const failures = await this.#closeStranded(runId)
    const pools = [this.#deps.universe.disposeRun(runId), this.#rss.drop(runId)]
    failures.push(...rejectionsOf(await Promise.allSettled(pools)))
    failures.push(...(await this.#dropHeld(runId)))
    throwAll(failures, this.#dropMessage(runId))
  }

  /** Drop what an ended run's earlier drop left. */
  async #dropLeftovers(runId: string): Promise<void> {
    const failures = await this.#closeStranded(runId)
    failures.push(...(await this.#dropHeld(runId)))
    throwAll(failures, this.#dropMessage(runId))
  }

  /** Retry the teardown of every stranded launch; answers what still failed. */
  async #closeStranded(runId: string): Promise<unknown[]> {
    const stranded = this.#stranded.get(runId)
    if (stranded === undefined) return []
    const failures: unknown[] = []
    await Promise.all(
      [...stranded].map(async lifetime => {
        const outcome = await lifetime.close()
        if (outcome.kind === 'retained') failures.push(...outcome.errors)
        else stranded.delete(lifetime)
      }),
    )
    if (stranded.size === 0) this.#stranded.delete(runId)
    return failures
  }

  /** Remove the run's frozen servers, then what its adapter holds; answers every failure and keeps what it left. */
  async #dropHeld(runId: string): Promise<unknown[]> {
    const undropped = this.#undropped.get(runId) ?? new Set<PgForkRunServers>()
    const servers = await Promise.allSettled(
      [...undropped].map(async pg => {
        await dropClonedForkServers(this.#deps, runId, pg)
        undropped.delete(pg)
      }),
    )
    const failures = rejectionsOf([
      ...servers,
      ...(await Promise.allSettled([this.#adapter.drop(runId)])),
    ])
    if (failures.length === 0) this.#undropped.delete(runId)
    return failures
  }

  /** Attest the target, then freeze its ONE `S_0`: every live server's volume, or the warm DB pool. */
  async #start(
    runId: string,
    signal: AbortSignal,
    meter: ContainerSpawnMeter,
  ): Promise<ReadyStart<Facts> | RefusedFinding> {
    const attested = await this.#adapter.attest(runId, signal)
    if (attested.kind !== 'attested') return attested
    const { live, networkName, fronts, primary, facts } = attested
    const { docker, exec, supervisor, universe } = this.#deps
    const metered = { docker: meter.docker(docker), exec: meter.exec(exec), supervisor }
    const pg = await freezeClonedForkServers(metered, { runId, live, networkName, fronts, signal })
    const ready = { kind: 'ready', live, pg, facts } as const
    if (pg.kind === 'frozen') return ready
    const outcome = await universe.start(runId, live, metered.exec, signal)
    if (outcome.kind === 'warm') return ready
    const { reason } = outcome
    return reason === 'engine_unforkable'
      ? standingOnPrimary(exec, { runId, primary, refusal: { proof: 'primary', reason }, signal })
      : unsettled(reason, 'the DB universe pool did not start')
  }

  /** Whether the started universe can be forked: the env plan and the admission every checkout runs. */
  async #survey(
    runId: string,
    { live, pg, facts }: ReadyStart<Facts>,
    exec: DbPlantExecutor,
    signal: AbortSignal,
  ): Promise<S0Finding> {
    const key = this.#adapter.keyOf(runId)
    if (key === undefined)
      return unsettled('template_retargeting', `run ${runId} has no live primary to fork now`)
    const target = this.#adapter.targetOf(runId, facts, key)
    if (target.kind === 'unsettled') return target
    if (pg.kind === 'frozen')
      return findForkIsolation({ exec }, this.#admission(runId, target, pg.servers, null, signal))
    const plan = target.planDb(s0ForkDbPairs(live), 's0')
    if (plan.kind === 'refused') {
      const { primary } = target
      const refusal = { proof: 'primary', reason: plan.reason } as const
      return standingOnPrimary(exec, { runId, primary, refusal, signal })
    }
    const cloned = clonedVolumeOf(plan.staging.rewrite)
    return findForkIsolation({ exec }, this.#admission(runId, target, [], cloned, signal))
  }

  #admission(
    runId: string,
    target: ForkTarget,
    servers: readonly ClonedServerS0[],
    cloned: LabPrimaryVolume | null,
    signal: AbortSignal,
  ): IsolatedForkInput {
    const { networkName, otherNetworks, primary, externalBridgePeerIds } = target
    const sentinel = this.#deps.fsSentinelFor(runId)
    return {
      ...{ runId, networkName, otherNetworks, primary, externalBridgePeerIds, servers, signal },
      mountCache: this.#mountCache,
      ...admissionMounts(target.mounts, { cloned, sentinel }),
    }
  }

  // ---- Launch ----

  async #launch(
    runId: string,
    started: ReadyStart<Facts>,
    key: K,
    signal: AbortSignal,
  ): Promise<PoolLaunchOutcome<LaunchedForkUniverse>> {
    const target = this.#adapter.targetOf(runId, started.facts, key)
    if (target.kind === 'unsettled') return { kind: 'unavailable', reason: target.fault }
    const db = await this.#checkoutDb(runId, started, target)
    if (db.kind === 'unavailable') return db
    const forkId =
      db.kind === 'pool' ? db.handle.forkId : `kovo-pgfork-${randomBytes(8).toString('hex')}`
    const build: ForkBuild = {
      ...{ runId, db, claimed: false, clones: [], sentinelDir: null },
      containerName: `kovo-lab-fork-${randomBytes(6).toString('hex')}`,
      ledger: { runId, created: [] },
    }
    const lifetime = openForkLifetime(forkId, () => this.#reap(build))
    let outcome: PoolLaunchOutcome<LaunchedForkUniverse>
    try {
      outcome = await this.#launchIn({ started, key, target, forkId, build, lifetime, signal })
    } catch (error) {
      throwAll(
        [error, ...(await this.#abandon(runId, lifetime))],
        `${this.#adapter.label} ${forkId} launch and teardown both failed`,
      )
      throw error
    }
    if (outcome.kind === 'unavailable')
      throwAll(
        await this.#abandon(runId, lifetime),
        `${this.#adapter.label} ${forkId} teardown failed`,
      )
    return outcome
  }

  /** The fork's DB: the frozen servers (no pool), else one warm-pool checkout and its env plan. */
  async #checkoutDb(
    runId: string,
    { live, pg }: ReadyStart<Facts>,
    target: ForkTarget,
  ): Promise<ForkDb | Extract<PoolLaunchOutcome<LaunchedForkUniverse>, { kind: 'unavailable' }>> {
    if (pg.kind === 'frozen') return { kind: 'cloned_server', servers: pg.servers }
    const checkout = this.#deps.universe.checkout(runId)
    if (checkout.kind === 'unsupported')
      return { kind: 'unavailable', reason: checkoutFaultOf(checkout.reason) }
    const { handle } = checkout
    const pairs = forkDbPairs(live, handle.connections)
    const plan: ForkDbPlan =
      pairs === null
        ? { kind: 'refused', reason: 'db_env_unrewritable' }
        : target.planDb(pairs, handle.forkId)
    if (plan.kind === 'launch') return { kind: 'pool', handle, plan }
    await handle.dispose()
    return { kind: 'unavailable', reason: checkoutFaultOf(plan.reason) }
  }

  async #launchIn(input: ForkLaunch<Facts, K>): Promise<PoolLaunchOutcome<LaunchedForkUniverse>> {
    const { target, forkId, build, lifetime, signal } = input
    const { runId, db, containerName, ledger, clones } = build
    const { docker, exec, supervisor } = this.#deps
    const { primary, originBase, internalPort: port, healthPath, healthTimeoutMs } = target
    const servers = db.kind === 'cloned_server' ? db.servers : []
    const cloned = db.kind === 'pool' ? clonedVolumeOf(db.plan.staging.rewrite) : null
    const admitted = this.#admission(runId, target, servers, cloned, signal)
    const admission = await admitIsolatedFork(this.#deps, admitted)
    if (admission.kind === 'unavailable')
      return { kind: 'unavailable', reason: checkoutFaultOf(admission.reason) }
    const { peers } = admission
    const readmit = (s: AbortSignal) =>
      readmitIsolatedFork(this.#deps, { ...admitted, signal: s }, peers)
    const binding = await this.#adapter.ingress(runId, input.key, signal)

    build.sentinelDir = mintForkSentinelWriteDir(this.#deps.fsSentinelFor(runId), target.mounts)
    const volume = await this.#cloneSqliteVolume(build, target, signal)
    const isolation = await startForkIsolation(
      this.#deps,
      {
        ...{ runId, servers, peers, resolver: target.resolver, signal },
        readyTimeoutMs: healthTimeoutMs,
      },
      ledger,
    )
    const { rewrite, connections, staged, stores } = await this.#bindDb(input, isolation)
    const app = {
      runId,
      primary,
      mounts: admitted.primaryMounts,
      forkUser: target.forkUser,
      bindImage: relayImageOf(this.#deps.relayImage),
      mountCache: this.#mountCache,
    }
    const ownMounts = await cloneForkAppMounts(this.#deps, app, clones, signal)
    const { sentinelDir } = build
    const argv = target.runArgs({
      ...{ runId, containerName, rewrite, isolation, volume, staged },
      ownMounts: [...ownMounts, ...(sentinelDir?.own ?? [])],
      addedMounts: sentinelDir?.added ?? [],
      owner: supervisor.ownerExtraLabels(),
    })
    assertSandboxRuleArgv(argv, 'lab')
    const readmission = await readmit(signal)
    if (readmission.kind === 'unavailable') return readmission
    supervisor.claimArtifact(runId, { kind: 'container', name: containerName, scope: 'fork' })
    build.claimed = true
    await docker(argv, signal)
    const { origin } = await exposeFork(
      this.#deps,
      {
        ...{ runId, forkId, container: containerName, forkNetwork: isolation.network },
        ...{ peers, binding, port, originBase, signal },
      },
      ledger,
      lifetime,
    )
    const health = { origin, healthPath, timeoutMs: healthTimeoutMs, containerName }
    await waitForForkHealthOrExit(docker, health, signal)
    const hostOwned = [
      ...(volume.kind === 'clone' ? [volume.live.dataDir] : []),
      ...stagedTargetOf(staged),
      ...(sentinelDir === null ? [] : [sentinelDir.writeDir]),
    ]
    const writeSurface = await readForkWriteSurface(docker, containerName, hostOwned, signal)
    const own = [containerName, ...isolation.clones.map(c => c.container)]
    this.#rss.sampleWithin(runId, lifetime, s => measureForkSetRss(docker, own, s))
    lifetime.onBeforeTeardown(await this.#deps.watchForkSensors(runId, containerName, signal))
    const backend = db.kind === 'pool' ? db.handle.backend : 'cloned_server'
    forkLaunched.publish({ runId, forkId, mode: this.#adapter.mode, backend })
    const universe: LaunchedForkUniverse = {
      ...{ forkId, backend, origin, containerName, connections },
      fsSentinel: forkFsSentinelOf(sentinelDir),
      warmReset: openForkWarmReset(forkBoundExecutor(exec, lifetime), stores),
      ...{ writeSurface, heap: CLEAN_S0_HEAP },
    }
    // Without its proxy a fork answers nobody, so its proxy counts as part of it.
    const vitality = (s: AbortSignal) =>
      readForkVitality(docker, [...own, binding.proxyContainer], s)
    return { kind: 'launched', lease: { universe, readmit, vitality, lifetime } }
  }

  /** The fork's own clone of a volume-backed SQLite primary's data volume, `S_0` installed over the live file. */
  async #cloneSqliteVolume(
    { runId, db, clones }: ForkBuild,
    target: ForkTarget,
    signal: AbortSignal,
  ): Promise<AttachForkVolumeMount> {
    if (db.kind !== 'pool' || db.plan.staging.kind !== 'in_place') return { kind: 'live_mounts' }
    const { volume: live, liveFile, forkFile } = db.plan.staging.rewrite
    const nonce = randomBytes(4).toString('hex')
    const into = { ...live, volumeName: labDataVolumeName(runId, 'fork', nonce) }
    const content = { kind: 'sqlite_fork', liveFile, forkFile } as const
    const copy = { runId, imageName: target.image, fromVolume: live.volumeName, into, content }
    await cloneAttachForkVolume(this.#deps, copy, clones, signal)
    return { kind: 'clone', live, cloneName: into.volumeName }
  }

  /** The env the fork launches with and the connections of its own databases, once its servers answer. */
  async #bindDb(
    { started, target, build, signal }: ForkLaunch<Facts, K>,
    isolation: ForkIsolation,
  ): Promise<{
    readonly rewrite: LabForkDbEnvLaunch
    readonly connections: LabUniverseMembers
    readonly staged: StagedForkMount
    readonly stores: ForkResetStores
  }> {
    const { db, containerName } = build
    if (db.kind === 'cloned_server') {
      const { env, extraEnv, primary: primaryContainer } = target
      const { live } = started
      const bound = pgClonedServerLaunch({ env, extraEnv, primaryContainer, live, isolation })
      const stores = { kind: 'cloned_servers', servers: db.servers, isolation } as const
      return { ...bound, staged: { kind: 'none' }, stores }
    }
    const { staging } = db.plan
    switch (staging.kind) {
      case 'in_place': {
        // The app reads its own clone volume, at the live path: never the pool's file beside the live one.
        const { rewrite } = staging
        const { liveFile: file, forkFile: s0File } = rewrite
        const conn = { engine: 'sqlite', container: containerName, file } as const
        const stores = { kind: 'sqlite', store: { kind: 'in_container', conn, s0File } } as const
        return { rewrite, connections: [conn], staged: { kind: 'none' }, stores }
      }
      case 'host_staged': {
        const { rewrite } = staging
        const { mount, connection, store } = await staging.stage(containerName, signal)
        const stores = { kind: 'sqlite', store } as const
        return { rewrite, connections: [connection], staged: mount, stores }
      }
      default:
        return assertNever(staging)
    }
  }

  // ---- Teardown ----

  /** Tear a failed launch down; one that left something behind is kept for the run's drop. Answers its failures. */
  async #abandon(runId: string, lifetime: ForkLifetimeScope): Promise<readonly unknown[]> {
    const outcome = await lifetime.close()
    if (outcome.kind === 'gone') return outcome.faults
    const stranded = this.#stranded.get(runId) ?? new Set<ForkLifetimeScope>()
    this.#stranded.set(runId, stranded.add(lifetime))
    return outcome.errors
  }

  /** One attempt to remove what `build` holds. While the app container is there, nothing it depends on goes. */
  async #reap(build: ForkBuild): Promise<ForkReapOutcome> {
    const { runId, containerName, ledger, clones, db } = build
    const { supervisor } = this.#deps
    if (build.claimed) {
      const removed = await supervisor.removeContainerOutcome(undefined, runId, containerName)
      if (removed === 'retained')
        return {
          kind: 'retained',
          remaining: [containerName, ...heldNames(ledger), ...clones.map(c => c.volume.volumeName)],
          errors: [new Error(`${this.#adapter.label}: container ${containerName} was not removed`)],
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
    await step(() => stopForkIsolation(this.#deps, ledger))
    await reapForkClones(this.#deps, runId, clones, step, TEARDOWN_SIGNAL)
    const { sentinelDir } = build
    if (sentinelDir !== null)
      await step(() => {
        removeForkSentinelWriteDir(sentinelDir)
        build.sentinelDir = null
      })
    if (db.kind === 'pool') {
      const { staging } = db.plan
      if (staging.kind === 'host_staged') await step(() => staging.remove())
      // The pool drops a tuple once: what a failed drop left goes with the pool itself.
      await step(() => db.handle.dispose())
    }
    const remaining = [...heldNames(ledger), ...clones.map(c => c.volume.volumeName)]
    if (build.sentinelDir !== null) remaining.push(build.sentinelDir.hostDir)
    return remaining.length > 0
      ? { kind: 'retained', remaining, errors }
      : { kind: 'gone', faults: errors }
  }
}
