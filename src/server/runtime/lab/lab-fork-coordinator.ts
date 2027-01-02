/**
 * The one lab fork engine (`layer: runtime`, sandbox-lab only): a fork is an isolated copy of a run's live primary over
 * its own copy of the live databases, reachable on its own loopback origin, while the live stack stays untouched. What
 * differs between a lab Kovo booted and a stack attached by `--origin` is behind {@link ForkTargetAdapter}
 * (`lab-fork-adapter-booted.ts`, `lab-fork-adapter-attach.ts`); everything else happens here, once.
 *
 *   - Universe: the adapter attests the target and its live databases, then ONE `S_0` is frozen (`lab-fork-run-s0.ts`):
 *     every live sibling that is no database server and the app's own mounts, each SQLite file where it is, as they stand
 *     under one short pause (`lab-fork-opaque-sibling.ts`). Then every live server is dumped into its own volume
 *     (`lab-fork-pg-route.ts`), and SQLite looks at the frozen files (`lab-fork-sqlite-check.ts`).
 *   - Admission (`admitIsolatedFork`): one for every engine and both modes, asked again right before `docker run` and
 *     before a hand-over.
 *   - Launch: the fork's own `--internal` bridge with a clone of every server, its own copy of every mount, its own
 *     FS sentinel dir, then the primary's own launch, its env verbatim, under a fresh name
 *     (`lab-fork-launch-pipeline.ts`). Every engine
 *     object is claimed in the run's ledger before it is created. The host reaches the fork through the run's one
 *     proxy (`lab-fork-ingress-proxy.ts`).
 *   - Grade: where the host and the target allow it (`lab-fork-snapshot.ts`), a checkout that needs fresh state alone is
 *     a clone of the run's one VM template; every other fork, and every fork of a run without one, boots on its own.
 *   - Teardown: everything on the host that uses the fork (forwarder, sensor watch, `docker stats`, the caller's
 *     DB calls) is bound to its lifetime and ends first. Then the app container goes, and only once it is gone
 *     what it depends on. A container the engine kept is `retained` with all of that intact, and the next `dispose` or
 *     `disposeRun` tries again; a failed launch is held to the same rule.
 *   - Run phases, standbys, hand-overs and leases belong to the pool (`lab-fork-pool.ts`).
 */
import type { LabForkId } from '../../../shared/brands.ts'
import { labForkIds } from '../../core/ids/lab-ids.ts'
import { randomBytes } from 'node:crypto'
import { availableParallelism } from 'node:os'
import { assertNever } from '../../../shared/run-status.ts'
import { isErr } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import type { ContainerHost } from './lab-container-processes.ts'
import type { ReadLabCopy } from './lab-copy-rows.ts'
import type { AppRootfs, AttachMount, ForkOwnMount, PrimaryUser } from './lab-attach-fork-launch.ts'
import { isClonedServerEngine } from './lab-fork-cloned-server-contracts.ts'
import { forkVolumeIo, relayImageOf, stopForkIsolation } from './lab-fork-cloned-server.ts'
import type {
  ClonedServerS0,
  ForkIo,
  ForkIsolation,
  ForkLedger,
  LabForkRelayImage,
} from './lab-fork-cloned-server.ts'
import type { ForkIngressBinding } from './lab-fork-ingress-proxy.ts'
import type { ForkStatementJournalPort } from './lab-fork-journal-binding.ts'
import { reapForkBuild, runLaunchPipeline } from './lab-fork-launch-pipeline.ts'
import type { ForkBuild } from './lab-fork-launch-pipeline.ts'
import { openForkLifetime } from './lab-fork-lifetime.ts'
import { LabForkRssLedger, measureForkSetRss } from './lab-fork-memory.ts'
import type { ForkEntropyGrade } from './lab-fork-memory.ts'
import { LabForkMountCache } from './lab-fork-mount-cache.ts'
import { readHostAvailMemBytes } from '../sandbox/worker-backend-docker.ts'
import type { ForkOriginBase } from './lab-fork-origin.ts'
import type { ForkPgResolverPlan } from './lab-fork-pg-bridge.ts'
import {
  dropClonedForkServers,
  findForkIsolation,
  freezeClonedForkServers,
  inspectForkServers,
  planForkSiblings,
} from './lab-fork-pg-route.ts'
import type { IsolatedForkInput, PgServerFronts } from './lab-fork-pg-route.ts'
import { LabForkPool } from './lab-fork-pool.ts'
import type {
  ForkLifetimeScope,
  ForkTemplateKey,
  ForkUnavailable,
  PooledFork,
  PoolLaunchOutcome,
  PoolPrewarmOutcome,
} from './lab-fork-pool-types.ts'
import { dropOpaqueS0 } from './lab-fork-opaque-sibling.ts'
import type { HeldOpaqueS0 } from './lab-fork-opaque-sibling.ts'
import { composeRunS0, freezeOpaqueS0, limitEstimateBytes } from './lab-fork-run-s0.ts'
import type { RunS0 } from './lab-fork-run-s0.ts'
import { admissionMounts } from './lab-fork-shared-mounts.ts'
import type { ForkFsSentinel } from './lab-fork-shared-mounts.ts'
import { ensureLabHelperImage } from './lab-image-presence.ts'
import { refusedSqliteOf } from './lab-fork-sqlite-check.ts'
import { heldMountOf } from './lab-fork-stack-mounts.ts'
import type { AttestedCleanS0Heap } from './vm/vm-clone-gates.ts'
import { volatileSiblingsOf } from './lab-fork-volatile-siblings.ts'
import { volumeCloneError } from './lab-fork-volume-clone.ts'
import type { VolumeCloneFault } from './lab-fork-volume-clone.ts'
import { RunForkTemplate } from './lab-fork-snapshot.ts'
import type { ForkSnapshots, SnapshotCandidate } from './lab-fork-snapshot.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import type { EngineEndpoint } from '../../core/ports/engine-endpoint.ts'
import type { EngineCpus } from './lab-engine-cpus.ts'
import type {
  CheckedOutForkEntropy,
  ForkCheckoutOutcome,
  ForkColdRestartPort,
  ForkNeed,
} from '../../core/ports/fork-entropy.ts'
import type { ForkOobPeers } from '../../core/ports/fork-oob-peers.ts'
import type { LaunchedCopy } from './lab-launched-copy.ts'
import type { LabForkSensorWatch } from './lab-runner-sensors.ts'
import type { LabFsSentinelMount } from './lab-runner-types.ts'
import { checkoutFaultOf, forkRefusal, standingOnPrimary, unsettled } from './lab-s0-forkability.ts'
import type {
  ContainerSpawnMeter,
  RefusedFinding,
  S0Finding,
  S0Ledger,
  S0Reading,
  UnsettledFinding,
} from './lab-s0-forkability.ts'
import type { ForkSqlMembers, LabForkBackend } from './lab-s0-universe.ts'

/** What one launch hands the pool. */
export interface LaunchedForkUniverse {
  readonly forkId: LabForkId
  readonly backend: LabForkBackend
  readonly origin: string
  readonly containerName: string
  /** Whose callbacks at the run's canary relay are this fork's own. */
  readonly oobPeers: ForkOobPeers
  readonly sql: BoundForkSql
  /** Where the host plants and lists this fork's FS sentinels (its own dir, never the live services'). */
  readonly fsSentinel: ForkFsSentinel
  /** What its own cloned servers attest they ran. */
  readonly statementJournal: ForkStatementJournalPort
  /** Whether the run's eBPF sensors watch every container of it now: a restart of its app joins them anew. */
  readonly sensorWatch: () => LabForkSensorWatch['kind']
  /** Its app container's launch boot, or the VM template it woke from. */
  readonly entropy: CheckedOutForkEntropy
  /** The app's in-place restart on a host-owned container, or an explicit refusal. */
  readonly coldRestart: ForkColdRestartPort
  /** Proof that no round has dialed it yet: the pool never takes one back. */
  readonly heap: AttestedCleanS0Heap
}

/**
 * The sensor ports of a launched fork: every property but its identity, its databases (the prove host reads those through
 * `dbSnapshots`) and its `heap` proof. Derived by exclusion, so a new property counts as a sensor until someone says otherwise here,
 * and `tests/fork-sensor-seam-matrix.test.ts` stops compiling until it has a case for it.
 */
export type ForkSensorKey = Exclude<
  keyof LaunchedForkUniverse,
  'forkId' | 'backend' | 'origin' | 'containerName' | 'sql' | 'heap'
>

/** A DB executor that names the engine it reaches: a clone's containers do not exist on the host's. */
export type ForkDbExecutor = DbPlantExecutor & { readonly endpoint: EngineEndpoint }

/** A fork's own databases, each where its live one is in the container that stands in for the live one, or that it has none. */
export type BoundForkSql =
  | { readonly kind: 'none' }
  | (ForkSqlMembers & {
      readonly kind: 'bound'
      /** Runs the fork's DB commands on the engine its containers live on. */
      readonly dbExecutor: ForkDbExecutor
    })
  /** A copy of an installed lab: the server has no engine to run a client on, and its gate reads every row for it. */
  | { readonly kind: 'copy_rows'; readonly read: ReadLabCopy }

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
  /** A fork that serves `need`, including app lifecycle custody when a restart is required. */
  fork<N extends ForkNeed>(signal: AbortSignal, need: N): Promise<LabForkOutcome<N>>
  /** Start single-flight S_0 freeze and keep the run's fork stock while `signal` is unaborted. */
  prewarm(signal: AbortSignal): Promise<PoolPrewarmOutcome>
}

/** What a fork's `docker run` names of its own: nothing in it is the live primary's. */
export interface ForkRunInput {
  readonly runId: string
  readonly containerName: string
  /** What its app runs on: a committed rootfs replaces the launch's own image. */
  readonly rootfs: AppRootfs
  /** Who the fork runs as: the owner of the copies it mounts (`FrozenApp.user`). */
  readonly forkUser: string
  readonly isolation: Pick<ForkIsolation, 'network' | 'resolver'>
  readonly ownMounts: readonly ForkOwnMount[]
  /** Fork-owned `--mount` values with no live counterpart. */
  readonly addedMounts: readonly string[]
  /** Live mounts the fork launches without: the run's sentinel binds, in a guest or a fork that has no pair of its own. */
  readonly droppedMounts: readonly AttachMount[]
  readonly owner: Record<string, string>
  /** The CPUs of the engine the fork runs on, which refuses a `--cpus` above them. */
  readonly engineCpus: EngineCpus
}

/** The live primary a fork copies, as the engine and its launch attest it now. */
export interface ForkTarget {
  readonly kind: 'target'
  readonly primary: { readonly name: string; readonly id: string }
  readonly image: string
  readonly primaryUser: PrimaryUser
  readonly mounts: readonly AttachMount[]
  readonly externalBridgePeerIds: ReadonlySet<string>
  readonly resolver: ForkPgResolverPlan
  readonly originBase: ForkOriginBase
  readonly internalPort: number
  readonly healthPath: string
  readonly healthTimeoutMs: number
  runArgs(input: ForkRunInput): string[]
}

/** A target whose live databases are attested: what `S_0` is frozen from, and what the adapter keeps of it. */
export interface AttestedForkUniverse<Facts> {
  readonly kind: 'attested'
  /** Every live database discovered in the target. */
  readonly databases: readonly DbConnection[]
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
  /** How a freeze reads the processes of the live containers it pauses. */
  readonly containerHost: ContainerHost
  /** Join a fork's app container and its siblings' to the run's eBPF sensor watch (`lab-runner-sensors.ts`). */
  readonly watchForkSensors: (
    copy: LaunchedCopy,
    signal: AbortSignal,
  ) => Promise<LabForkSensorWatch>
}

/** One part of a run's `S_0` on the engine. */
type HeldS0 =
  | { readonly kind: 'servers'; readonly servers: readonly ClonedServerS0[] }
  | { readonly kind: 'opaque'; readonly opaque: HeldOpaqueS0 }
  /** What the look at its SQLite files made; empty once that settled. */
  | { readonly kind: 'sqlite_check'; readonly ledger: ForkLedger }

interface ReadyStart<Facts> {
  readonly kind: 'ready'
  readonly s0: RunS0
  readonly facts: Facts
  readonly template: RunForkTemplate
}

const messageOf = (error: unknown): string =>
  error instanceof Error ? error.message : String(error)

const throwAll = (failures: readonly unknown[], message: string): void => {
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1) throw new AggregateError(failures, message)
}

const rejectionsOf = (settled: readonly PromiseSettledResult<unknown>[]): unknown[] =>
  settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : []))

/** Run-scoped fork universes over one kind of target; disposed on stop / stopAll / session close. */
export class LabForkCoordinator<Facts, K extends ForkTemplateKey> {
  readonly #adapter: ForkTargetAdapter<Facts, K>
  readonly #deps: LabForkCoordinatorDeps
  readonly #pool: LabForkPool<ReadyStart<Facts>, K, LaunchedForkUniverse>
  /** Measured fork-set memory per run: sizes the stock, and each new measure lets the queue boot again. */
  readonly #rss = new LabForkRssLedger(() => this.#pool.pump())
  /** What the live target's engine never changes about its containers: every admission and mount clone reads it. */
  readonly #mountCache = new LabForkMountCache()
  /** Failed launches whose teardown left something behind, by run: the pool never owned them. */
  readonly #stranded = new Map<string, Set<ForkLifetimeScope>>()
  /** What each run's `S_0` holds on the engine until it is dropped: a drop that failed is retried by `disposeRun`. */
  readonly #held = new Map<string, Set<HeldS0>>()
  /** The VM template of each run that made one, until it is gone. */
  readonly #templates = new Map<string, Set<RunForkTemplate>>()

  constructor(adapter: ForkTargetAdapter<Facts, K>, deps: LabForkCoordinatorDeps) {
    this.#adapter = adapter
    this.#deps = deps
    this.#pool = new LabForkPool({
      label: adapter.label,
      now: () => performance.now(),
      s0: deps.s0,
      exec: deps.live.exec,
      originOf: runId => adapter.originOf(runId),
      keyOf: runId => adapter.keyOf(runId),
      start: (runId, signal, meter) => this.#start(runId, signal, meter),
      survey: (runId, started, exec, signal) => this.#survey(runId, started, exec, signal),
      gradeOf: (_runId, { template }, key, need) =>
        need.kind === 'fresh_state' ? template.freshGradeOf(key) : 'independent_boot',
      sizing: (runId, { s0, facts }, key, grade, demand) =>
        this.#rss.sizing(runId, grade, this.#limitEstimateOf(facts, key, s0), {
          ...demand,
          hostAvailableBytes: readHostAvailMemBytes(),
          hostCpus: availableParallelism(),
          forkCpus: Number(adapter.cpuLimitOf(facts, key)),
        }),
      launch: (runId, started, key, grade, signal) =>
        this.#launch(runId, started, key, grade, signal),
      dropStarted: runId => this.#dropStarted(runId),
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
    return new Set([...this.#stranded.keys(), ...this.#held.keys(), ...this.#templates.keys()])
  }

  #dropMessage(runId: string): string {
    return `${this.#adapter.label} drop of run ${runId} failed`
  }

  // ---- Universe ----

  /** Drop the run's stranded launches, frozen `S_0` and ingress; each step is idempotent. */
  async #dropStarted(runId: string): Promise<void> {
    if (!this.#held.has(runId)) this.#held.set(runId, new Set())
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
    const held = this.#held.get(runId) ?? new Set<HeldS0>()
    const dropped = await Promise.allSettled(
      [...held].map(async part => {
        await this.#dropPart(runId, part)
        held.delete(part)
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
      ...[...dropped, ...templates],
      ...(await Promise.allSettled([this.#adapter.drop(runId)])),
    ])
    if (failures.length === 0) this.#held.delete(runId)
    return failures
  }

  #dropPart(runId: string, part: HeldS0): Promise<void> {
    switch (part.kind) {
      case 'servers':
        return dropClonedForkServers(this.#deps, runId, part.servers)
      case 'opaque':
        return dropOpaqueS0(forkVolumeIo(this.#deps), runId, part.opaque)
      case 'sqlite_check':
        return stopForkIsolation(this.#deps, part.ledger)
      default:
        return assertNever(part)
    }
  }

  #hold(runId: string, part: HeldS0): void {
    this.#held.set(runId, (this.#held.get(runId) ?? new Set<HeldS0>()).add(part))
  }

  /** Attest the target, then freeze its ONE `S_0`: every live sibling with the app's own mounts, then its databases. */
  async #start(
    runId: string,
    signal: AbortSignal,
    meter: ContainerSpawnMeter,
  ): Promise<ReadyStart<Facts> | RefusedFinding> {
    const attested = await this.#adapter.attest(runId, signal)
    if (attested.kind !== 'attested') return attested
    const { facts, databases, fronts } = attested
    const { live: engine, pod, supervisor } = this.#deps
    const metered: ForkIo = {
      live: { ...engine, exec: meter.exec(engine.exec) },
      pod: { ...pod, docker: meter.docker(pod.docker) },
      supervisor,
    }
    // Everything that can refuse is read, then the brief copies are made, before a live server is asked for a dump.
    const live = databases.filter(isClonedServerEngine)
    const servers = await inspectForkServers(metered, { live, fronts, signal })
    const target = this.#targetNow(runId, facts)
    if (target.kind === 'unsettled') return target
    const admission = this.#admission(runId, target, { servers, siblings: [] }, signal)
    const plan = await planForkSiblings(metered, admission)
    if (plan.kind !== 'planned') return this.#refusedOver(databases, plan)
    const { primaryMounts: mounts, hostOwnedMounts } = admission
    const { image: appImage, primary, primaryUser, externalBridgePeerIds } = target
    const helperImage = relayImageOf(this.#deps.relayImage)
    // Before anything is paused or copied: every copy helper runs this image with `--pull=never`.
    try {
      await ensureLabHelperImage(metered.pod.docker, helperImage, runtimeConfigEnv(), signal)
    } catch (error) {
      if (signal.aborted) throw error
      return unsettled('fork_helper_image_missing', messageOf(error))
    }
    const opaque = await freezeOpaqueS0(metered, {
      ...{ runId, stack: plan.stack, mounts, databases, hostOwnedMounts, primaryUser },
      ...{ externalBridgePeerIds, mountCache: this.#mountCache, helperImage, signal },
      host: this.#deps.containerHost,
    })
    if (opaque.kind === 'unsettled') return opaque
    if (opaque.kind === 'refused') {
      const { refusal, detail } = opaque
      console.warn(`[lab] fork of ${primary.name} refused: ${detail}`)
      return standingOnPrimary(this.#deps.live.exec, { runId, primary, refusal, signal })
    }
    this.#hold(runId, { kind: 'opaque', opaque: opaque.held })
    // The dumps come first: the less time passes, the closer the servers are to what the pause froze.
    const frozen = await freezeClonedForkServers(metered, { runId, servers, signal })
    if (isErr(frozen)) return unsettled(frozen.error.fault, frozen.error.detail)
    const dumped = frozen.value
    this.#hold(runId, { kind: 'servers', servers: dumped })
    const checking = { runId, s0: opaque, appImage, helperImage, signal }
    const ledger: ForkLedger = { runId, created: [] }
    this.#hold(runId, { kind: 'sqlite_check', ledger })
    const refused = await refusedSqliteOf(metered, checking, ledger)
    if (refused !== null) return refused
    const s0 = composeRunS0(dumped, opaque)
    const template = await this.#templateOf(runId, facts, { target, s0, peers: plan.peers }, signal)
    return { kind: 'ready', s0, facts, template }
  }

  /** The run's VM template, if this host can make one of the target; nothing is started before a clone is wanted. */
  async #templateOf(
    runId: string,
    facts: Facts,
    frozen: Pick<SnapshotCandidate, 'target' | 's0' | 'peers'>,
    signal: AbortSignal,
  ): Promise<RunForkTemplate> {
    const key = this.#adapter.keyOf(runId)
    const { live: engine, pod, supervisor, relayImage, snapshots } = this.#deps
    const candidateOf = (key: K): SnapshotCandidate => ({
      ...{ ...frozen, runId, key, signal, env: runtimeConfigEnv() },
      ...{ io: { live: engine, pod, supervisor }, relayImage: relayImageOf(relayImage) },
      memoryBytes: this.#limitEstimateOf(facts, key, frozen.s0),
      cpus: Number(this.#adapter.cpuLimitOf(facts, key)),
      sentinelSpec: this.#deps.fsSentinelFor(runId),
    })
    const template = new RunForkTemplate({
      ...{ runId, engine: snapshots.engine, custody: supervisor, rss: this.#rss },
      ...{ s0State: frozen.s0.s0StateDigest, s0EpochOf: () => this.#s0EpochOf(runId) },
      eligibility:
        key === undefined
          ? { kind: 'cold_docker_only', detail: 'the run has no live primary to snapshot now' }
          : await snapshots.eligibilityOf(candidateOf(key)),
    })
    const held = this.#templates.get(runId) ?? new Set<RunForkTemplate>()
    this.#templates.set(runId, held.add(template))
    return template
  }

  /** What an unmeasured fork of `s0` counts as. */
  #limitEstimateOf(facts: Facts, key: K, s0: RunS0): number {
    return limitEstimateBytes(this.#adapter.memoryLimitOf(facts, key), s0, runtimeConfigEnv())
  }

  /** The epoch of the `S_0` frozen for the run's current target. */
  #s0EpochOf(runId: string): string | undefined {
    const origin = this.#adapter.originOf(runId)
    const reading = origin === undefined ? undefined : this.#deps.s0.get({ runId, origin })
    return reading?.value.kind === 'forkable' ? reading.value.s0Epoch : undefined
  }

  #targetNow(runId: string, facts: Facts): ForkTarget | UnsettledFinding {
    const key = this.#adapter.keyOf(runId)
    return key === undefined
      ? unsettled('template_retargeting', `run ${runId} has no live primary to fork now`)
      : this.#adapter.targetOf(runId, facts, key)
  }

  /** Whether the started universe can be forked: the admission every checkout runs. */
  async #survey(
    runId: string,
    { s0, facts }: ReadyStart<Facts>,
    exec: DbPlantExecutor,
    signal: AbortSignal,
  ): Promise<S0Finding> {
    const target = this.#targetNow(runId, facts)
    if (target.kind === 'unsettled') return target
    const live = { ...this.#deps.live, exec }
    const finding = await findForkIsolation({ live }, this.#admission(runId, target, s0, signal))
    return finding.kind === 'forkable'
      ? { kind: 'forkable', volatileSiblings: volatileSiblingsOf(s0.siblings) }
      : this.#refusedOver(s0.observers, finding)
  }

  /**
   * `finding` about a target with these `databases`. Nothing lists an attached stack whole, so one no database was
   * found in may hold a missed one: it is never refused for good, or its proofs would run on the live target.
   */
  #refusedOver(databases: readonly unknown[], finding: RefusedFinding): RefusedFinding {
    if (finding.kind !== 'standing' || databases.length > 0) return finding
    const { mode } = this.#adapter
    switch (mode) {
      case 'booted':
        return finding
      case 'attach': {
        const detail = `${finding.reason}, but a database of the attached stack may have been missed`
        return unsettled(checkoutFaultOf(finding.reason), detail)
      }
      default:
        return assertNever(mode)
    }
  }

  #admission(
    runId: string,
    target: ForkTarget,
    { servers, siblings }: Pick<IsolatedForkInput, 'servers'> & Pick<RunS0, 'siblings'>,
    signal: AbortSignal,
  ): IsolatedForkInput {
    const { primary, externalBridgePeerIds } = target
    const sentinel = this.#deps.fsSentinelFor(runId)
    return {
      ...{ runId, primary, servers, externalBridgePeerIds, signal },
      siblings: new Set(siblings.map(({ live }) => live.id)),
      mountCache: this.#mountCache,
      ...admissionMounts(target.mounts, sentinel),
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
    const { s0 } = started
    const forkId = labForkIds.fresh(s0.servers.length > 0 ? 'kovo-pgfork' : 'kovo-fork')
    const admission = this.#admission(runId, target, s0, signal)
    const drifted = admission.primaryMounts.find(m => heldMountOf(s0.app.mounts, m) === undefined)
    if (drifted !== undefined)
      return forkRefusal('fork_primary_drifted', `S_0 holds no mount at ${drifted.target}`)
    const build: ForkBuild = {
      ...{ runId, s0, claimed: false, clones: [], sentinelDir: null },
      containerName: `kovo-lab-fork-${randomBytes(6).toString('hex')}`,
      ledger: { runId, created: [] },
    }
    const lifetime = openForkLifetime(forkId, () =>
      reapForkBuild(this.#deps, this.#adapter.label, build),
    )
    let ran: Result<PoolLaunchOutcome<LaunchedForkUniverse>, VolumeCloneFault>
    try {
      ran = await runLaunchPipeline(this.#deps, {
        ...{ mode: this.#adapter.mode, target, forkId, build, lifetime, signal, admission },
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
    if (isErr(ran)) {
      const left = await this.#abandon(runId, lifetime)
      if (left.length > 0)
        throwAll(
          [volumeCloneError(ran.error), ...left],
          `${this.#adapter.label} ${forkId} launch and teardown both failed`,
        )
      console.warn(`[lab] ${this.#adapter.label} of run ${runId} refused: ${ran.error.detail}`)
      return { kind: 'unavailable', reason: ran.error.fault }
    }
    const outcome = ran.value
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
