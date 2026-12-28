/**
 * The one lab fork engine (`layer: runtime`, sandbox-lab only): a fork is an isolated copy of a run's live primary over
 * its own copy of the live databases, reachable on its own loopback origin, while the live stack stays untouched. What
 * differs between a lab Kovo booted and a stack attached by `--origin` is behind {@link ForkTargetAdapter}
 * (`lab-fork-adapter-booted.ts`, `lab-fork-adapter-attach.ts`); everything else happens here, once.
 *
 *   - Universe: the adapter attests the target and its live databases, then ONE `S_0` is frozen: every live server into
 *     its own volume (`lab-fork-pg-route.ts`), or the SQLite file into the copy every fork is made from
 *     (`lab-fork-sqlite-s0.ts`).
 *   - Admission (`admitIsolatedFork`): one for every engine and both modes, asked again right before `docker run` and
 *     before a hand-over.
 *   - Launch: the fork's own `--internal` bridge with a clone of every server, its own copy of every mount, its own FS
 *     sentinel dir, then the primary's own launch under a fresh name (`lab-fork-launch-pipeline.ts`). Every engine object is claimed in the run's ledger
 *     before it is created. The host reaches the fork through the run's one proxy (`lab-fork-ingress-proxy.ts`).
 *   - Grade: where the host and the target allow it (`lab-fork-snapshot.ts`), a checkout that needs fresh state alone is
 *     a clone of the run's one VM template; every other fork, and every fork of a run without one, boots on its own.
 *   - Teardown: everything on the host that uses the fork (forwarder, sensor watch, `docker stats`, the caller's
 *     DB calls) is bound to its lifetime and ends first. Then the app container goes, and only once it is gone
 *     what it depends on. A container the engine kept is `retained` with all of that intact, and the next `dispose` or
 *     `disposeRun` tries again; a failed launch is held to the same rule.
 *   - Run phases, standbys, hand-overs and leases belong to the pool (`lab-fork-pool.ts`).
 */
import { randomBytes } from 'node:crypto'
import { channel } from 'node:diagnostics_channel'
import { availableParallelism } from 'node:os'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import type {
  AttachForkVolumeMount,
  AttachMount,
  ForkOwnMount,
  StagedForkMount,
} from './lab-attach-fork-launch.ts'
import { forkVolumeIo, relayImageOf } from './lab-fork-cloned-server.ts'
import type {
  ClonedServerS0,
  ForkIo,
  ForkIsolation,
  LabForkRelayImage,
} from './lab-fork-cloned-server.ts'
import type { LabForkDbEnvLaunch, LabForkDbEnvRefusal, LabForkDbPair } from './lab-fork-db-env.ts'
import type { ForkIngressBinding } from './lab-fork-ingress-proxy.ts'
import { reapForkBuild, runLaunchPipeline } from './lab-fork-launch-pipeline.ts'
import type { ForkBuild, ForkDb } from './lab-fork-launch-pipeline.ts'
import { openForkLifetime } from './lab-fork-lifetime.ts'
import { LabForkRssLedger, limitEstimateBytes, measureForkSetRss } from './lab-fork-memory.ts'
import type { ForkEntropyGrade } from './lab-fork-memory.ts'
import { LabForkMountCache } from './lab-fork-mount-cache.ts'
import { readHostAvailMemBytes } from '../sandbox/worker-backend-docker.ts'
import type { ForkOriginBase } from './lab-fork-origin.ts'
import type { ForkPgResolverPlan } from './lab-fork-pg-bridge.ts'
import {
  admitIsolatedFork,
  dropClonedForkServers,
  findForkIsolation,
  freezeClonedForkServers,
} from './lab-fork-pg-route.ts'
import type { IsolatedForkInput, PgForkRunServers, PgServerFronts } from './lab-fork-pg-route.ts'
import { LabForkPool } from './lab-fork-pool.ts'
import type {
  ForkCheckoutRefusal,
  ForkLifetimeScope,
  ForkTemplateKey,
  ForkUnavailable,
  PooledFork,
  PoolLaunchOutcome,
  PoolPrewarmOutcome,
} from './lab-fork-pool-types.ts'
import { admissionMounts } from './lab-fork-shared-mounts.ts'
import type { ForkFsSentinel } from './lab-fork-shared-mounts.ts'
import { mintSqliteS0, sqliteS0Pairs, SqliteS0Store } from './lab-fork-sqlite-s0.ts'
import type { FrozenSqliteS0, SqliteS0 } from './lab-fork-sqlite-s0.ts'
import type { AttestedCleanS0Heap } from './vm/vm-clone-gates.ts'
import { LabVolumeCloneError } from './lab-fork-volume-clone.ts'
import { RunForkTemplate } from './lab-fork-snapshot.ts'
import type { ForkSnapshots, SnapshotCandidate } from './lab-fork-snapshot.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import type { EngineEndpoint } from '../../core/ports/engine-endpoint.ts'
import type {
  CheckedOutForkEntropy,
  ForkCheckoutOutcome,
  ForkNeed,
} from '../../core/ports/fork-entropy.ts'
import type { LabPrimaryVolume } from './lab-runner-base.ts'
import type { LabFsSentinelMount, LabUniverseMembers } from './lab-runner-types.ts'
import { checkoutFaultOf, forkRefusal, standingOnPrimary, unsettled } from './lab-s0-forkability.ts'
import type {
  ContainerSpawnMeter,
  RefusedFinding,
  S0Finding,
  S0Ledger,
  S0Reading,
  UnsettledFinding,
} from './lab-s0-forkability.ts'

/** How a fork's DB was forked: its own copy of the frozen SQLite file, or whole cloned servers on its own bridge. */
export type LabForkBackend = 'sqlite_s0' | 'cloned_server'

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
  /** Runs the fork's DB commands on the engine its containers live on. */
  readonly dbExecutor: ForkDbExecutor
  /** Its app container's own boot, or the VM template it woke from. */
  readonly entropy: CheckedOutForkEntropy
  /** Proof that no round has dialed it yet: the pool never takes one back. */
  readonly heap: AttestedCleanS0Heap
}

/** A DB executor that names the engine it reaches: a clone's containers do not exist on the host's. */
export type ForkDbExecutor = DbPlantExecutor & { readonly endpoint: EngineEndpoint }

/** One live fork universe as its caller holds it: its own primary container, DB fork and host loopback origin. */
export type LabForkUniverse = PooledFork<LaunchedForkUniverse>
export type LabForkOutcome<N extends ForkNeed = ForkNeed> = ForkCheckoutOutcome<
  N,
  LabForkUniverse,
  ForkUnavailable
>

/** A run's fork port (`LabRunner.forkPortFor`). */
export interface LabForkPort {
  /** The target's frozen `S_0` forkability, attested once per run without starting a container. */
  forkability(signal: AbortSignal): Promise<S0Reading>
  /** A fork that serves `need`: only an independent boot answers one that needs it. */
  fork<N extends ForkNeed>(signal: AbortSignal, need: N): Promise<LabForkOutcome<N>>
  /** Start single-flight S_0 freeze and keep the run's fork stock while `signal` is unaborted. */
  prewarm(signal: AbortSignal): Promise<PoolPrewarmOutcome>
}

/** A fork's own host copy of the SQLite `S_0`: the mount the fork reads it by, and its connection in the fork. */
export interface StagedForkDb {
  readonly mount: Exclude<StagedForkMount, { readonly kind: 'none' }>
  readonly connection: DbConnection
}

type RewriteOf<K extends LabForkDbEnvLaunch['kind']> = Extract<LabForkDbEnvLaunch, { kind: K }>

/** Where a SQLite fork's DB file is when the fork launches, and the env that names it. */
export type ForkDbStaging =
  /** In the fork's own copy of the primary's data volume. */
  | { readonly kind: 'in_place'; readonly rewrite: RewriteOf<'exact_volume_clone'> }
  | {
      readonly kind: 'host_staged'
      readonly rewrite: RewriteOf<'rewritten' | 'exact_file_mount'>
      /** The host file the run's `S_0` is streamed out to once: every fork's copy is made from it. */
      readonly s0HostFile: string
      stage(container: string): Promise<StagedForkDb>
      /** Removes the staged copy (idempotent). */
      remove(): void
    }

/** How a SQLite fork's DB replaces the live one, or why its env cannot be pointed at it. */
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
  /** Live mounts the fork launches without: a guest carries none of the run's sentinel binds. */
  readonly droppedMounts: readonly AttachMount[]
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
  /** The fork primary's own `--cpus` quota. */
  cpuLimitOf(facts: Facts, key: K): string
  /** The proxy that serves the run's `fork.sock`. */
  ingress(runId: string, key: K, signal: AbortSignal): Promise<ForkIngressBinding>
  /** Drop what the run holds here (idempotent; a failed drop is retried by the next). */
  drop(runId: string): Promise<void>
}

export interface LabForkCoordinatorDeps extends ForkIo {
  /** The image of an attach run's proxy and of the helper that copies app mounts. */
  readonly relayImage: LabForkRelayImage
  /** The run's armed FS sentinel (live: `LabRunner.fsSentinelMountFor`): a fork swaps its write bind for its own. */
  readonly fsSentinelFor: (runId: string) => LabFsSentinelMount | undefined
  /** The runner's one frozen `S_0` per run, shared by its coordinators. */
  readonly s0: S0Ledger
  /** Whether this host can clone a run's target from a VM snapshot, and with what. */
  readonly snapshots: ForkSnapshots
  /** Join a fork's app container to the run's eBPF sensor watch (`lab-runner-sensors.ts`); resolves its release. */
  readonly watchForkSensors: (
    runId: string,
    container: string,
    signal: AbortSignal,
  ) => Promise<() => Promise<void>>
}

/** What a run's forks are made from: every live server's frozen volume, or the one frozen SQLite file. */
export type RunS0 =
  | {
      readonly kind: 'cloned_server'
      readonly pg: Extract<PgForkRunServers, { readonly kind: 'frozen' }>
    }
  | { readonly kind: 'sqlite'; readonly s0: FrozenSqliteS0 }

interface ReadyStart<Facts> {
  readonly kind: 'ready'
  readonly live: LabUniverseMembers
  readonly s0: RunS0
  readonly facts: Facts
  readonly template: RunForkTemplate
}

const NO_SERVERS: PgForkRunServers = { kind: 'none' }
const serversOf = (s0: RunS0): PgForkRunServers =>
  s0.kind === 'cloned_server' ? s0.pg : NO_SERVERS

const throwAll = (failures: readonly unknown[], message: string): void => {
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1) throw new AggregateError(failures, message)
}

const rejectionsOf = (settled: readonly PromiseSettledResult<unknown>[]): unknown[] =>
  settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : []))

const clonedVolumeOf = (rewrite: LabForkDbEnvLaunch): LabPrimaryVolume | null =>
  rewrite.kind === 'exact_volume_clone' ? rewrite.volume : null

/** Run-scoped fork universes over one kind of target; disposed on stop / stopAll / session close. */
export class LabForkCoordinator<Facts, K extends ForkTemplateKey> {
  readonly #adapter: ForkTargetAdapter<Facts, K>
  readonly #deps: LabForkCoordinatorDeps
  readonly #pool: LabForkPool<ReadyStart<Facts>, K, LaunchedForkUniverse>
  /** Measured fork-set memory per run: sizes the stock, and each new measure lets the queue boot again. */
  readonly #rss = new LabForkRssLedger(() => this.#pool.pump())
  /** What the live target's engine never changes about its containers: every admission and mount clone reads it. */
  readonly #mountCache = new LabForkMountCache()
  /** Every run's frozen SQLite file. */
  readonly #sqlite: SqliteS0Store
  /** Failed launches whose teardown left something behind, by run: the pool never owned them. */
  readonly #stranded = new Map<string, Set<ForkLifetimeScope>>()
  /** Runs whose drop has not succeeded yet, with the frozen servers still to remove: a later `disposeRun` retries. */
  readonly #undropped = new Map<string, Set<PgForkRunServers>>()
  /** The VM template of each run that made one, until it is gone. */
  readonly #templates = new Map<string, Set<RunForkTemplate>>()

  constructor(adapter: ForkTargetAdapter<Facts, K>, deps: LabForkCoordinatorDeps) {
    this.#adapter = adapter
    this.#deps = deps
    this.#sqlite = new SqliteS0Store(forkVolumeIo(deps))
    this.#pool = new LabForkPool({
      label: adapter.label,
      now: () => performance.now(),
      s0: deps.s0,
      exec: deps.live.exec,
      originOf: runId => adapter.originOf(runId),
      primaryIdOf: runId => adapter.primaryIdOf(runId),
      keyOf: runId => adapter.keyOf(runId),
      start: (runId, signal, meter) => this.#start(runId, signal, meter),
      survey: (runId, started, exec, signal) => this.#survey(runId, started, exec, signal),
      gradeOf: (_runId, { template }, key, need) =>
        need.kind === 'fresh_state' ? template.freshGradeOf(key) : 'independent_boot',
      sizing: (runId, { s0, facts }, key, grade, demand) =>
        this.#rss.sizing(runId, grade, adapter.memoryLimitOf(facts, key), serversOf(s0), {
          ...demand,
          hostAvailableBytes: readHostAvailMemBytes(),
          hostCpus: availableParallelism(),
          forkCpus: Number(adapter.cpuLimitOf(facts, key)),
        }),
      launch: (runId, started, key, grade, signal) =>
        this.#launch(runId, started, key, grade, signal),
      dropStarted: (runId, started) => this.#dropStarted(runId, started),
    })
  }

  portFor(runId: string): LabForkPort {
    return {
      forkability: signal => this.#pool.forkability(runId, signal),
      fork: (signal, need) => this.#pool.fork(runId, signal, need),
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
    return new Set([
      ...[...this.#stranded.keys(), ...this.#undropped.keys()],
      ...[...this.#sqlite.heldRuns(), ...this.#templates.keys()],
    ])
  }

  #dropMessage(runId: string): string {
    return `${this.#adapter.label} drop of run ${runId} failed`
  }

  // ---- Universe ----

  /** Drop the run's stranded launches, frozen `S_0` and ingress; each step is idempotent. */
  async #dropStarted(runId: string, started: ReadyStart<Facts> | null): Promise<void> {
    const undropped = this.#undropped.get(runId) ?? new Set<PgForkRunServers>()
    this.#undropped.set(runId, undropped)
    if (started?.s0.kind === 'cloned_server') undropped.add(started.s0.pg)
    const failures = await this.#closeStranded(runId)
    failures.push(...rejectionsOf(await Promise.allSettled([this.#rss.drop(runId)])))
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

  /** Remove the run's frozen `S_0`, then what its adapter holds; answers every failure and keeps what it left. */
  async #dropHeld(runId: string): Promise<unknown[]> {
    const undropped = this.#undropped.get(runId) ?? new Set<PgForkRunServers>()
    const servers = await Promise.allSettled(
      [...undropped].map(async pg => {
        await dropClonedForkServers(this.#deps, runId, pg)
        undropped.delete(pg)
      }),
    )
    const templates = await Promise.allSettled(
      [...(this.#templates.get(runId) ?? [])].map(async template => {
        await template.close()
        this.#templates.get(runId)?.delete(template)
      }),
    )
    if (this.#templates.get(runId)?.size === 0) this.#templates.delete(runId)
    const failures = rejectionsOf([
      ...[...servers, ...templates],
      ...(await Promise.allSettled([this.#sqlite.drop(runId)])),
      ...(await Promise.allSettled([this.#adapter.drop(runId)])),
    ])
    if (failures.length === 0) this.#undropped.delete(runId)
    return failures
  }

  /** Attest the target, then freeze its ONE `S_0`: every live server's volume, or the SQLite file. */
  async #start(
    runId: string,
    signal: AbortSignal,
    meter: ContainerSpawnMeter,
  ): Promise<ReadyStart<Facts> | RefusedFinding> {
    const attested = await this.#adapter.attest(runId, signal)
    if (attested.kind !== 'attested') return attested
    const { live, networkName, fronts, primary, facts } = attested
    const { live: target, pod, supervisor } = this.#deps
    const { exec } = target
    const metered: ForkIo = {
      live: { ...target, exec: meter.exec(exec) },
      pod: { ...pod, docker: meter.docker(pod.docker) },
      supervisor,
    }
    const pg = await freezeClonedForkServers(metered, { runId, live, networkName, fronts, signal })
    if (pg.kind === 'frozen') {
      const s0: RunS0 = { kind: 'cloned_server', pg }
      const template = await this.#templateOf(runId, facts, live, s0, signal)
      return { kind: 'ready', live, s0, facts, template }
    }
    const standing = (reason: 'engine_unforkable' | 'db_connections_ambiguous') =>
      standingOnPrimary(exec, { runId, primary, refusal: { proof: 'primary', reason }, signal })
    const [conn, ...others] = live
    if (conn.engine !== 'sqlite') return standing('engine_unforkable')
    if (others.length > 0) return standing('db_connections_ambiguous')
    const s0 = mintSqliteS0(conn)
    const planned = await this.#planSqlite(runId, facts, s0, signal)
    if (planned.kind !== 'planned') return planned
    const { target: primaryNow, staging } = planned
    const from = { primaryId: primaryNow.primary.id, imageName: primaryNow.image }
    try {
      const copied = await this.#sqlite.freeze(forkVolumeIo(metered), {
        runId,
        s0,
        staging,
        ...from,
        signal,
      })
      const frozen: RunS0 = { kind: 'sqlite', s0: copied }
      const template = await this.#templateOf(runId, facts, live, frozen, signal)
      return { kind: 'ready', live, s0: frozen, facts, template }
    } catch (error) {
      if (!(error instanceof LabVolumeCloneError)) throw error
      return unsettled('fork_volume_clone_failed', error.message)
    }
  }

  /** The run's VM template, if this host can make one of the target; nothing is started before a clone is wanted. */
  async #templateOf(
    runId: string,
    facts: Facts,
    live: LabUniverseMembers,
    s0: RunS0,
    signal: AbortSignal,
  ): Promise<RunForkTemplate> {
    const key = this.#adapter.keyOf(runId)
    const target = this.#targetNow(runId, facts)
    const { live: engine, pod, supervisor, relayImage } = this.#deps
    const candidateOf = (key: K, primaryNow: ForkTarget): SnapshotCandidate => ({
      ...{ runId, key, target: primaryNow, live, s0, signal, env: runtimeConfigEnv() },
      ...{ io: { live: engine, pod, supervisor }, relayImage: relayImageOf(relayImage) },
      memoryBytes: limitEstimateBytes(this.#adapter.memoryLimitOf(facts, key), serversOf(s0)),
      cpus: Number(this.#adapter.cpuLimitOf(facts, key)),
      sentinelSpec: this.#deps.fsSentinelFor(runId),
      admit: () => {
        const servers = s0.kind === 'cloned_server' ? s0.pg.servers : []
        const cloned = s0.kind === 'sqlite' ? this.#clonedNow(primaryNow, s0.s0) : null
        const admission = this.#admission(runId, primaryNow, servers, cloned, signal)
        return admitIsolatedFork(this.#deps, admission)
      },
    })
    const template = new RunForkTemplate({
      ...{ runId, engine: this.#deps.snapshots.engine, custody: this.#deps.supervisor },
      ...{ rss: this.#rss, s0EpochOf: () => this.#s0EpochOf(runId) },
      eligibility:
        key === undefined || target.kind === 'unsettled'
          ? { kind: 'cold_docker_only', detail: 'the run has no live primary to snapshot now' }
          : await this.#deps.snapshots.eligibilityOf(candidateOf(key, target)),
    })
    const held = this.#templates.get(runId) ?? new Set<RunForkTemplate>()
    this.#templates.set(runId, held.add(template))
    return template
  }

  /** The live volume each fork of `target` gets its own copy of, for its SQLite file. */
  #clonedNow(target: ForkTarget, s0: SqliteS0): LabPrimaryVolume | null {
    const plan = target.planDb(sqliteS0Pairs(s0), 's0')
    return plan.kind === 'launch' ? clonedVolumeOf(plan.staging.rewrite) : null
  }

  /** The epoch of the `S_0` frozen for the run's current target. */
  #s0EpochOf(runId: string): string | undefined {
    const origin = this.#adapter.originOf(runId)
    const reading = origin === undefined ? undefined : this.#deps.s0.get({ runId, origin })
    return reading?.value.kind === 'forkable' ? reading.value.s0Epoch : undefined
  }

  /** How the target's forks would replace the live SQLite file now, or why none can. */
  async #planSqlite(
    runId: string,
    facts: Facts,
    s0: SqliteS0,
    signal: AbortSignal,
  ): Promise<
    | { readonly kind: 'planned'; readonly target: ForkTarget; readonly staging: ForkDbStaging }
    | RefusedFinding
  > {
    const target = this.#targetNow(runId, facts)
    if (target.kind === 'unsettled') return target
    const plan = target.planDb(sqliteS0Pairs(s0), 's0')
    if (plan.kind === 'launch') return { kind: 'planned', target, staging: plan.staging }
    const refusal = { proof: 'primary', reason: plan.reason } as const
    return standingOnPrimary(this.#deps.live.exec, {
      runId,
      primary: target.primary,
      refusal,
      signal,
    })
  }

  #targetNow(runId: string, facts: Facts): ForkTarget | UnsettledFinding {
    const key = this.#adapter.keyOf(runId)
    return key === undefined
      ? unsettled('template_retargeting', `run ${runId} has no live primary to fork now`)
      : this.#adapter.targetOf(runId, facts, key)
  }

  /** Whether the started universe can be forked: the env plan and the admission every checkout runs. */
  async #survey(
    runId: string,
    { s0, facts }: ReadyStart<Facts>,
    exec: DbPlantExecutor,
    signal: AbortSignal,
  ): Promise<S0Finding> {
    if (s0.kind === 'sqlite') {
      const planned = await this.#planSqlite(runId, facts, s0.s0, signal)
      if (planned.kind !== 'planned') return planned
      const { target, staging } = planned
      const cloned = clonedVolumeOf(staging.rewrite)
      return findForkIsolation(
        { live: { ...this.#deps.live, exec } },
        this.#admission(runId, target, [], cloned, signal),
      )
    }
    const target = this.#targetNow(runId, facts)
    if (target.kind === 'unsettled') return target
    const { servers } = s0.pg
    return findForkIsolation(
      { live: { ...this.#deps.live, exec } },
      this.#admission(runId, target, servers, null, signal),
    )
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
    grade: ForkEntropyGrade,
    signal: AbortSignal,
  ): Promise<PoolLaunchOutcome<LaunchedForkUniverse>> {
    const target = this.#adapter.targetOf(runId, started.facts, key)
    if (target.kind === 'unsettled') return forkRefusal(target.fault, target.detail)
    if (grade === 'template_clone') {
      const clone = await started.template.clone(target, signal)
      // Reported where it failed; this launch boots cold either way.
      if (clone.kind === 'launched') return clone
    }
    const token = randomBytes(8).toString('hex')
    const forkId = `${started.s0.kind === 'sqlite' ? 'kovo-fork' : 'kovo-pgfork'}-${token}`
    const db = forkDbOf(started, target, forkId)
    if (db.kind === 'unavailable') return db
    const servers = db.kind === 'cloned_server' ? db.servers : []
    const cloned = db.kind === 'sqlite' ? clonedVolumeOf(db.staging.rewrite) : null
    const build: ForkBuild = {
      ...{ runId, db, claimed: false, clones: [], sentinelDir: null },
      containerName: `kovo-lab-fork-${randomBytes(6).toString('hex')}`,
      ledger: { runId, created: [] },
    }
    const lifetime = openForkLifetime(forkId, () =>
      reapForkBuild(this.#deps, this.#adapter.label, build),
    )
    let outcome: PoolLaunchOutcome<LaunchedForkUniverse>
    try {
      outcome = await runLaunchPipeline(this.#deps, {
        ...{ mode: this.#adapter.mode, target, forkId, build, lifetime, signal },
        admission: this.#admission(runId, target, servers, cloned, signal),
        mountCache: this.#mountCache,
        openIngress: s => this.#adapter.ingress(runId, key, s),
        sampleRss: containers =>
          this.#rss.sampleWithin(runId, 'independent_boot', lifetime, s =>
            measureForkSetRss(this.#deps.pod.docker, containers, s),
          ),
      })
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

  // ---- Teardown ----

  /** Tear a failed launch down; one that left something behind is kept for the run's drop. Answers its failures. */
  async #abandon(runId: string, lifetime: ForkLifetimeScope): Promise<readonly unknown[]> {
    const outcome = await lifetime.close()
    if (outcome.kind === 'gone') return outcome.faults
    const stranded = this.#stranded.get(runId) ?? new Set<ForkLifetimeScope>()
    this.#stranded.set(runId, stranded.add(lifetime))
    return outcome.errors
  }
}

/** What one fork's databases are copied from, or why `target` is no longer the one `S_0` was frozen from. */
export function forkDbOf(
  { live, s0: from }: Pick<ReadyStart<unknown>, 'live' | 's0'>,
  target: ForkTarget,
  forkId: string,
): ForkDb | ForkCheckoutRefusal {
  if (from.kind === 'cloned_server')
    return { kind: 'cloned_server', live, servers: from.pg.servers }
  const { s0 } = from
  const plan = target.planDb(sqliteS0Pairs(s0), forkId)
  if (plan.kind === 'refused') return { kind: 'unavailable', reason: checkoutFaultOf(plan.reason) }
  const { staging } = plan
  const frozenFrom = s0.copy.kind === 'volume' ? s0.copy.liveVolume : null
  return clonedVolumeOf(staging.rewrite)?.volumeName === (frozenFrom ?? undefined)
    ? { kind: 'sqlite', s0, staging }
    : { kind: 'unavailable', reason: 'fork_primary_drifted' }
}
