/**
 * Live fork-universe router (`layer: runtime`, sandbox-lab only): an isolated copy of a booted lab's primary,
 * running against one checked-out DB universe fork (`lab-universe-pool.ts`) and reachable over its own host loopback
 * origin, while the live run's primary, DB and proxy target stay untouched.
 *
 *   - Universe: the first `fork` of a run discovers the run's own lab DBs (`kovo_lab` scope, `dev.kovo.run` label,
 *     each server expanded to its sibling databases; any discovery / listing gap refuses the fork) and selects
 *     them ({@link selectForkDbConnections}: every server database, or the one SQLite file), so `S_0` is frozen after
 *     boot AND after any seed adoption. ONE `S_0` per engine: a server universe (Postgres, MySQL, MariaDB) freezes each
 *     live server once into an `S_0` volume (`lab-fork-pg-route.ts`) and never touches the warm DB pool; a SQLite
 *     universe starts the pool over that tuple (`LabUniversePort.start`). No DB or a mixed candidate set is a typed
 *     `unavailable` outcome.
 *   - DB redirection fails closed ({@link rewriteForkDbEnv}). Server engines (`cloned_server`): the env stays verbatim
 *     and a clone of each server answers, on the fork's own bridge, every name the live server and its `kovo-db-tap`
 *     front answer. A volume-backed SQLite primary keeps its env verbatim and mounts its own clone of the
 *     data volume with `S_0` installed over the live file path (`lab-fork-volume-clone.ts`); any other SQLite
 *     placement is `sqlite_tmpfs_unshareable`.
 *   - Isolation, ONE path for every engine (`admitIsolatedFork`; a SQLite / pool fork just clones no server): a primary
 *     sharing a socket dir (by target or host source) or a writable mount source with a live server or any other running
 *     container is `live_mount_shared`. Every fork runs ONLY on its own `--internal` bridge, which also carries the
 *     fork's own `kovo-net-sinkhole` when the live launch names the run's (its Layer 6C witnesses) and ONLY this run's
 *     host-stamped relays (the lab proxy's `kovo-egress` sink, a `kovo-ext` pipe; `lab-fork-pg-peers.ts`); any other
 *     peer the target itself runs (a live compose sibling, a live-server front) is `fork_peers_unreachable`; one of
 *     another run or the engine could not inspect is `fork_peers_unattested`.
 *   - Container: the primary's own launch input (already-built image, non-root `--user`, `--cap-drop ALL`,
 *     `no-new-privileges`, `--read-only`; only the fork's own bridge, with the live launch's resolver mirrored) under a
 *     fresh name with NO live service alias, labelled `dev.kovo.role=fork`, named in the run's write-ahead record
 *     before `run`. It shares no live mount but the read-only FS sentinel file and a read-only volume with no
 *     writer: its cloned data volume, a clone of every other mount (`lab-fork-app-mounts.ts`) and a private
 *     FS-sentinel write dir (in place of the run's shared one, `lab-fork-shared-mounts.ts`) are its own.
 *   - Re-admission: the live stack can change while a fork builds or a standby idles, so the same admission runs again
 *     right before `docker run` and, once the fork is healthy, before any fork (cold or standby) is handed over
 *     (`readmitIsolatedFork`, `lab-fork-run-state.ts`).
 *   - Routing: the host writes `fork-<forkId>.target` (`<container>:<port>`: the fork's one-way ingress relay on the
 *     live network) into the run's proxy dir and binds a loopback forwarder that prefixes every
 *     connection with `FORK <forkId>\n`; the proxy's `fork.sock` resolves the id only from that file. N forks run
 *     concurrently; no engine port is ever published.
 *   - Teardown (a fork's `dispose`, `disposeRun`, `disposeAll`, every failed launch) closes the forwarder, removes the
 *     target file, reaps the container, its isolation (relay, cloned servers, bridge), cloned volume and sentinel dir and
 *     drops the pool fork tuple, rejecting with every failure; `disposeRun` then removes the run's server `S_0`s.
 */
import { createHash, randomBytes } from 'node:crypto'
import type { Server as TcpServer } from 'node:net'
import { assertNever } from '../../../shared/run-status.ts'
import type { StandingUnforkableReason } from '../../core/ports/target-forkability.ts'
import { canonicalJson } from '../../core/scope/policy-manifest.ts'
import { readLabRunRecord } from '../sandbox/container-supervisor.ts'
import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import {
  closeForwarderBounded,
  trackForwarderSockets,
} from '../sandbox/container-supervisor-reaper.ts'
import type { DbPlantExecutor } from './db-plant.ts'
import type { ForkPgResolverPlan } from './lab-fork-pg-bridge.ts'
import type { PgForkBridgePeer } from './lab-fork-pg-peers.ts'
import {
  admitIsolatedFork,
  dropClonedForkServers,
  findForkIsolation,
  freezeClonedForkServers,
  primaryMountsOfArgs,
  readableMountsOfArgs,
  readmitIsolatedFork,
} from './lab-fork-pg-route.ts'
import type {
  ForkReadmission,
  IsolatedForkInput,
  PgForkRunServers,
  PgServerFronts,
} from './lab-fork-pg-route.ts'
import { startForkPgIsolation, stopForkPgIsolation } from './lab-fork-pg-server.ts'
import type { ForkPgLedger, LabForkRelayImage } from './lab-fork-pg-server.ts'
import { relayImageOf, startForkIngressRelay } from './lab-fork-cloned-server.ts'
import type { ClonedServerS0 } from './lab-fork-cloned-server.ts'
import { openForkWarmReset } from './lab-fork-warm-reset.ts'
import type { WarmPodResetPort } from './lab-fork-warm-pod.ts'
import { LabForkRssLedger, measureForkSetRss } from './lab-fork-memory.ts'
import { LabForkRunState, TEARDOWN_SIGNAL, throwAll } from './lab-fork-run-state.ts'
import type { LabForkCheckoutRefusal, LabForkLaunchOutcome } from './lab-fork-run-state.ts'
import {
  ambiguousDbFinding,
  checkoutFaultOf,
  noLabDbFinding,
  standingOnPrimary,
  unsettled,
} from './lab-s0-forkability.ts'
import type {
  ContainerSpawnMeter,
  LabForkFault,
  RefusedFinding,
  S0Finding,
  S0Ledger,
  S0Reading,
  UnsettledFinding,
} from './lab-s0-forkability.ts'
import {
  pgClonedServerLaunch,
  REFUSED_UNREWRITABLE,
  rewriteForkDbEnv,
  s0ForkDbPairs,
  selectForkDbConnections,
} from './lab-fork-db-env.ts'
import type { LabForkDbEnvLaunch, LabForkDbEnvRewrite, LabForkDbPair } from './lab-fork-db-env.ts'
/** The launchable env rewrite, named here for `lab-attach-fork-launch.ts` (the type lives in `lab-fork-db-env.ts`). */
export type { LabForkDbEnvLaunch } from './lab-fork-db-env.ts'
import { forkDbPairs } from './lab-fork-universe-discovery.ts'
import type { LabForkLiveDbDiscovery } from './lab-fork-universe-discovery.ts'
import {
  installForkSqliteSnapshot,
  rebasedSqliteSidecarPaths,
  removeForkVolume,
} from './lab-fork-volume-clone.ts'
import { cloneForkAppMounts, reapForkClones } from './lab-fork-app-mounts.ts'
import {
  admissionMounts,
  bootedForkMountArgs,
  forkFsSentinelOf,
  mintForkSentinelWriteDir,
  readonlyMountArgs,
  removeForkSentinelWriteDir,
} from './lab-fork-shared-mounts.ts'
import type {
  ForkFsSentinel,
  ForkSentinelWriteDir,
  LabForkMountArgs,
} from './lab-fork-shared-mounts.ts'
import { buildLabContainerRunArgs } from './lab-proxy-container-args.ts'
import type { LabContainerResolver, LabContainerRunArgsInput } from './lab-proxy-container-args.ts'
import type { LabServiceLaunch } from './lab-launch-profile.ts'
import {
  createForkLoopbackForwarder,
  removeLabForkTarget,
  writeLabForkTarget,
} from './lab-proxy-relay.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { forkOriginAt, forkOriginBase } from './lab-fork-origin.ts'
import { waitForForkHealthOrExit } from './lab-attach-fork-launch.ts'
import type { AttachForkVolumeClone } from './lab-attach-fork-launch.ts'
import type { LabPrimaryData, LabPrimaryVolume, LabPrimaryVolumePort } from './lab-runner-base.ts'
import { reapLabLaunchContainers } from './lab-runner-launch.ts'
import type {
  LabFsSentinelMount,
  LabUniverseForkBackend,
  LabUniverseForkHandle,
  LabUniverseMembers,
  LabUniversePort,
} from './lab-runner-types.ts'

/** The live primary's verbatim launch: the fork re-runs it (rewritten DB env, fresh name, no live alias). */
export type LabForkPrimaryLaunch =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'launched'
      readonly runArgs: LabContainerRunArgsInput
      readonly container: { readonly name: string; readonly id: string }
    }

/** Everything one fork launch needs from the live run (read at fork time: a patch swap refreshes it). */
export interface LabForkTemplate {
  readonly runArgs: LabContainerRunArgsInput
  readonly primaryContainer: { readonly name: string; readonly id: string }
  readonly primaryData: LabPrimaryData
  /** What every service container the run launched can keep. */
  readonly services: readonly LabServiceLaunch[]
  readonly proxyDir: string
  /** The live primary's own origin: a fork answers under its scheme and host. */
  readonly liveOrigin: string
  /** The port the live proxy target dials (discovered at boot, may differ from the launch `PORT`). */
  readonly internalPort: number
  readonly healthPath: string
  readonly healthTimeoutMs: number
}

/**
 * Why a run cannot fork: a standing fact of its target, frozen at `S_0`, or a fault that proves nothing standing
 * (`core/ports/target-forkability.ts` says what each one means).
 */
export type LabForkUnavailableReason = StandingUnforkableReason | LabForkFault

/** How a fork's DB was forked: a warm-pool checkout (SQLite), or whole cloned PostgreSQL servers on its own bridge. */
export type LabForkBackend = LabUniverseForkBackend | 'cloned_server'

/** One live fork universe: its own primary container, DB fork and host loopback origin. */
export interface LabForkUniverse {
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
  /** Tears the fork down (idempotent; rejects with every teardown failure). */
  dispose(): Promise<void>
}

export type LabForkOutcome =
  | { readonly kind: 'forked'; readonly fork: LabForkUniverse }
  | { readonly kind: 'unavailable'; readonly reason: LabForkUnavailableReason }

/** How a prewarm settled: `ready` only once `S_0` froze AND a standby fork armed (or went to a live claimant). */
export type LabForkPrewarmOutcome =
  | { readonly kind: 'ready' }
  | { readonly kind: 'unavailable'; readonly reason: LabForkUnavailableReason }
  | { readonly kind: 'aborted' }

/** A run's fork port (`LabRunner.forkPortFor`). */
export interface LabForkPort {
  /** The target's frozen `S_0` forkability, attested once per run without starting a container. */
  forkability(signal: AbortSignal): Promise<S0Reading>
  fork(signal: AbortSignal): Promise<LabForkOutcome>
  /** Start single-flight S_0 freeze and keep the warm standby (a second fork on slow boots) while `signal` is unaborted. */
  prewarm(signal: AbortSignal): Promise<LabForkPrewarmOutcome>
}

/**
 * The network every fork primary joins, whatever its engine: ONLY the fork's own `--internal` bridge, on that bridge's
 * resolver (its own sinkhole when the live launch names the run's, else the engine's); never the live network.
 */
export interface LabForkNetwork {
  readonly name: string
  readonly resolver: LabContainerResolver
}

/** The env and mounts one fork primary launches with. */
export interface LabForkRunInput {
  readonly env: Record<string, string>
  readonly extraEnv: Record<string, string>
  readonly mounts: LabForkMountArgs
  readonly network: LabForkNetwork
}

/**
 * The fork primary's `docker run` argv: the live launch under `containerName`, unaliased, labelled `role=fork`, only on
 * its own bridge (that bridge's resolver), every mount it shares with the live primary forced `readonly`.
 */
export function buildLabForkRunArgs(
  template: Pick<LabForkTemplate, 'runArgs'>,
  containerName: string,
  launch: LabForkRunInput,
): string[] {
  const { network } = launch
  const argv = buildLabContainerRunArgs({
    ...template.runArgs,
    containerName,
    env: launch.env,
    extraEnv: launch.extraEnv,
    mountArgs: [...readonlyMountArgs(launch.mounts.shared), ...launch.mounts.own],
    networkAliases: [],
    networkIdentity: { kind: 'fork_unaliased' },
    networkName: network.name,
    resolver: network.resolver,
  })
  const [verb, detach, ...rest] = argv
  return [verb, detach, '--label', `${LAB_LABELS.role}=fork`, ...rest]
}

/** Claim a post-boot fork container in the run's ledger before `docker run`; a run without a record is not live. */
function writeAheadForkContainer(
  supervisor: Pick<ContainerSupervisor, 'stateDir' | 'claimArtifact'>,
  runId: string,
  containerName: string,
): void {
  if (readLabRunRecord(supervisor.stateDir, runId) === null)
    throw new Error(`lab fork: run ${runId} has no write-ahead record`)
  supervisor.claimArtifact(runId, { kind: 'container', name: containerName, scope: 'fork' })
}

interface ReadyStart {
  readonly kind: 'ready'
  readonly live: LabUniverseMembers
  readonly pg: PgForkRunServers
}

/** The template a booted fork launches on, keyed by its launch-relevant content (health timeout aside). */
interface TemplateKey {
  readonly id: string
  readonly template: LabForkTemplate
}

function templateKeyOf(template: LabForkTemplate): TemplateKey {
  const { healthTimeoutMs: _healthTimeoutMs, ...launch } = template
  const id = createHash('sha256').update(canonicalJson(launch)).digest('hex')
  return { id, template }
}

/** A launchable warm-pool rewrite (a booted lab primary is never host-staged; a server never forks in the pool). */
type PoolForkLaunch = Extract<LabForkDbEnvLaunch, { kind: 'rewritten' | 'exact_volume_clone' }>

/**
 * One fork's DB (a warm-pool checkout, or whole clones of every frozen live server) and its admitted isolation: the
 * live peers its own bridge carries and that bridge's resolver plan.
 */
type ForkDb = {
  readonly peers: readonly PgForkBridgePeer[]
  readonly resolver: ForkPgResolverPlan
  readonly readmit: (signal: AbortSignal) => Promise<ForkReadmission>
} & (
  | {
      readonly kind: 'pool'
      readonly handle: LabUniverseForkHandle
      readonly rewrite: PoolForkLaunch
    }
  | {
      readonly kind: 'cloned_server'
      readonly forkId: string
      readonly live: LabUniverseMembers
      readonly servers: readonly [ClonedServerS0, ...ClonedServerS0[]]
    }
)

/** A booted fork's DB env over its (live -> fork) pairs: one decision for a checkout and for the `S_0` survey. */
const bootedForkDbRewrite = (
  { runArgs, primaryData, primaryContainer }: LabForkTemplate,
  pairs: readonly [LabForkDbPair, ...LabForkDbPair[]],
): LabForkDbEnvRewrite =>
  rewriteForkDbEnv({
    env: runArgs.env,
    extraEnv: runArgs.extraEnv,
    pairs,
    primaryData:
      primaryData.kind === 'volume' ? { kind: 'volume_clone', volume: primaryData } : primaryData,
    primaryContainer,
  })

export interface LabForkRouterDeps {
  readonly docker: DockerRunner
  readonly exec: DbPlantExecutor
  /** The run's candidate live DBs (live: `discoverLabForkLiveDbs`). */
  readonly discover: (runId: string, signal: AbortSignal) => Promise<LabForkLiveDbDiscovery>
  /** Clones the primary's data volume for a volume-backed SQLite fork (live: `LabRunner.primaryVolumes`). */
  readonly volumes: Pick<LabPrimaryVolumePort, 'clone'>
  readonly supervisor: ContainerSupervisor
  readonly universe: Pick<LabUniversePort, 'start' | 'checkout' | 'disposeRun'>
  readonly templateFor: (runId: string) => LabForkTemplate | undefined
  /** The run's host-known fronts of a live server (its `kovo-db-tap`), by the server's attested names. */
  readonly dbFronts: (runId: string) => PgServerFronts
  /** The image of an isolated fork's one-way ingress relay. */
  readonly relayImage: LabForkRelayImage
  /** An isolated fork bridge's own sinkhole plan from the run's armed sensors (live: `LabRunWireSensors`). */
  readonly forkResolverFor: (runId: string) => ForkPgResolverPlan
  /** The run's armed FS sentinel (live: `LabRunner.fsSentinelMountFor`): a fork swaps its write bind for its own. */
  readonly fsSentinelFor: (runId: string) => LabFsSentinelMount | undefined
  /** The runner's one frozen `S_0` per run, shared with the attach router. */
  readonly s0: S0Ledger
  /** Join a fork's app container to the run's eBPF sensor watch (`lab-runner-sensors.ts`); resolves its release. */
  readonly watchForkSensors: (
    runId: string,
    container: string,
    signal: AbortSignal,
  ) => Promise<() => Promise<void>>
}

/** Run-scoped fork universes over the runner's DB universe pool; disposed on stop / stopAll. */
export class LabForkRouter {
  readonly #deps: LabForkRouterDeps
  /** Run lifetime, single-flight start, standby and teardown order (`lab-fork-run-state.ts`). */
  readonly #state: LabForkRunState<ReadyStart, TemplateKey>
  /** Measured fork-set memory per run: sizes the standby depth (`lab-fork-memory.ts`). */
  readonly #rss = new LabForkRssLedger()

  constructor(deps: LabForkRouterDeps) {
    this.#deps = deps
    this.#state = new LabForkRunState<ReadyStart, TemplateKey>({
      label: 'lab fork',
      now: () => performance.now(),
      start: (runId, signal, meter) => this.#startUniverse(runId, signal, meter),
      originOf: runId => this.#deps.templateFor(runId)?.liveOrigin,
      primaryIdOf: runId => this.#deps.templateFor(runId)?.primaryContainer.id,
      s0: deps.s0,
      exec: deps.exec,
      survey: (runId, started, exec, signal) => this.#survey(runId, started, exec, signal),
      keyOf: runId => {
        const template = this.#deps.templateFor(runId)
        return template === undefined ? undefined : templateKeyOf(template)
      },
      forkMemoryBytes: (runId, { pg }, { template }) =>
        this.#rss.forkMemoryBytes(runId, template.runArgs.memoryLimit, pg),
      launch: (runId, started, key, signal) => this.#launchFork(runId, started, key, signal),
      dropStarted: (runId, started) => this.#dropStarted(runId, started),
    })
  }

  portFor(runId: string): LabForkPort {
    return {
      forkability: signal => this.#state.forkability(runId, signal),
      fork: signal => this.#state.fork(runId, signal),
      prewarm: signal => this.#state.prewarm(runId, signal),
    }
  }

  /**
   * Aborts the run's lifetime (pool start, every in-flight launch, the standby), waits for racing launches to settle,
   * then disposes every fork and drops the run's warm pool and server `S_0`s.
   */
  disposeRun(runId: string): Promise<void> {
    return this.#state.disposeRun(runId)
  }

  disposeAll(): Promise<void> {
    return this.#state.disposeAll()
  }

  /** The run's warm pool (`S_0` + standby) and frozen server `S_0`s; both are idempotent. */
  async #dropStarted(runId: string, started: ReadyStart | null): Promise<void> {
    const failures: unknown[] = []
    await this.#deps.universe.disposeRun(runId).catch((e: unknown) => void failures.push(e))
    await this.#rss.drop(runId)
    if (started !== null)
      await dropClonedForkServers(this.#io, runId, started.pg).catch((e: unknown) =>
        failures.push(e),
      )
    throwAll(failures, `lab fork drop of run ${runId} failed`)
  }

  /** The engine, DB executor and run ledger every isolation step runs through. */
  get #io() {
    return { docker: this.#deps.docker, exec: this.#deps.exec, supervisor: this.#deps.supervisor }
  }

  /**
   * Discover and select the live DBs, then freeze the universe's ONE `S_0`: every live server's volume, or
   * (any other engine) the warm DB pool.
   */
  async #startUniverse(
    runId: string,
    signal: AbortSignal,
    meter: ContainerSpawnMeter,
  ): Promise<ReadyStart | RefusedFinding> {
    const { exec, universe } = this.#deps
    // Checked before discovery: a run whose template is away (startup, a patch swap) never lists containers.
    if (this.#deps.templateFor(runId) === undefined) return this.#retargeting(runId)
    const discovery = await this.#deps.discover(runId, signal)
    if (discovery.kind === 'gaps') return unsettled(discovery.reason, discovery.gaps.join('; '))
    const template = this.#deps.templateFor(runId)
    if (template === undefined) return this.#retargeting(runId)
    const { primaryContainer: primary } = template
    const selected = selectForkDbConnections(discovery.conns)
    if (selected.kind === 'unavailable') {
      if (selected.reason === 'no_lab_db') {
        const rediscover = () => this.#deps.discover(runId, signal)
        const { services } = template
        return noLabDbFinding(exec, { runId, primary, services, signal, rediscover })
      }
      const holders = discovery.conns.map(conn => conn.container)
      return ambiguousDbFinding(exec, { runId, primary, holders, signal })
    }
    const { live } = selected
    const networkName = template.runArgs.networkName
    const fronts = this.#deps.dbFronts(runId)
    const { docker, supervisor } = this.#deps
    const metered = { docker: meter.docker(docker), exec: meter.exec(exec), supervisor }
    const pg = await freezeClonedForkServers(metered, { runId, live, networkName, fronts, signal })
    if (pg.kind === 'frozen') return { kind: 'ready', live, pg }
    const outcome = await universe.start(runId, live, metered.exec, signal)
    if (outcome.kind === 'warm') return { kind: 'ready', live, pg }
    const { reason } = outcome
    return reason === 'engine_unforkable'
      ? standingOnPrimary(exec, { runId, primary, refusal: { proof: 'primary', reason }, signal })
      : unsettled(reason, 'the DB universe pool did not start')
  }

  #retargeting(runId: string): RefusedFinding {
    return unsettled('template_retargeting', `run ${runId} has no live primary to fork now`)
  }

  /** Whether the started universe can be forked: the env rewrite and the admission every checkout runs. */
  async #survey(
    runId: string,
    started: ReadyStart,
    exec: Pick<DbPlantExecutor, 'run'>,
    signal: AbortSignal,
  ): Promise<S0Finding> {
    const template = this.#deps.templateFor(runId)
    if (template === undefined) return this.#retargeting(runId)
    if (this.#resolverFor(runId, template) === null)
      return unsettled('fork_peers_unattested', "the run's sinkhole is not armed")
    if (started.pg.kind === 'frozen') {
      const { servers } = started.pg
      const input = this.#admission(runId, template, servers, null, signal)
      return input.kind === 'unsettled' ? input : findForkIsolation({ exec }, input.admission)
    }
    const rewrite = bootedForkDbRewrite(template, s0ForkDbPairs(started.live))
    if (rewrite.kind !== 'rewritten' && rewrite.kind !== 'exact_volume_clone') {
      const reason = rewrite.kind === 'refused' ? rewrite.reason : 'db_env_unrewritable'
      const { primaryContainer: primary } = template
      return standingOnPrimary(exec, {
        runId,
        primary,
        refusal: { proof: 'primary', reason },
        signal,
      })
    }
    const cloned = rewrite.kind === 'exact_volume_clone' ? rewrite.volume : null
    const input = this.#admission(runId, template, [], cloned, signal)
    return input.kind === 'unsettled' ? input : findForkIsolation({ exec }, input.admission)
  }

  /** The fork bridge's resolver mirroring the live launch's, or null while the run's sinkhole is not armed for it. */
  #resolverFor(runId: string, template: LabForkTemplate): ForkPgResolverPlan | null {
    const live = template.runArgs.resolver
    const plan = live.kind === 'engine_internal' ? live : this.#deps.forkResolverFor(runId)
    return plan.kind === (live.kind === 'lab_sinkhole' ? 'fork_sinkhole' : 'engine_internal')
      ? plan
      : null
  }

  async #launchFork(
    runId: string,
    started: ReadyStart,
    { template }: TemplateKey,
    signal: AbortSignal,
  ): Promise<LabForkLaunchOutcome> {
    const db = await this.#forkDb(runId, started, template, signal)
    return db.kind === 'unavailable' ? db : this.#launch(runId, template, db, signal)
  }

  /**
   * The fork's DB and admitted isolation: clones of the frozen servers (no pool), else one warm-pool checkout and its
   * env rewrite; either way the ONE admission (`admitIsolatedFork`) over the live primary's mounts.
   */
  async #forkDb(
    runId: string,
    started: ReadyStart,
    template: LabForkTemplate,
    signal: AbortSignal,
  ): Promise<ForkDb | LabForkCheckoutRefusal> {
    // The fork mirrors the live launch's resolver: the run's sinkhole becomes the fork bridge's own one.
    const resolver = this.#resolverFor(runId, template)
    if (resolver === null) return { kind: 'unavailable', reason: 'fork_peers_unattested' }
    const { pg } = started
    if (pg.kind === 'frozen') {
      const { servers } = pg
      const admission = await this.#admit(runId, template, servers, null, signal)
      if (admission.kind === 'unavailable') return admission
      const forkId = `kovo-pgfork-${randomBytes(8).toString('hex')}`
      const { peers, readmit } = admission
      return {
        kind: 'cloned_server',
        ...{ forkId, live: started.live, servers, peers, resolver, readmit },
      }
    }
    const checkout = this.#deps.universe.checkout(runId)
    if (checkout.kind === 'unsupported')
      return { kind: 'unavailable', reason: checkoutFaultOf(checkout.reason) }
    const { handle } = checkout
    const pairs = forkDbPairs(started.live, handle.connections)
    const rewrite = pairs === null ? REFUSED_UNREWRITABLE : bootedForkDbRewrite(template, pairs)
    switch (rewrite.kind) {
      case 'rewritten':
      case 'exact_volume_clone': {
        const cloned = rewrite.kind === 'exact_volume_clone' ? rewrite.volume : null
        const admission = await this.#admit(runId, template, [], cloned, signal).catch(
          async (err: unknown) => {
            await handle.dispose()
            throw err
          },
        )
        if (admission.kind === 'admitted')
          return {
            kind: 'pool',
            ...{ handle, rewrite, peers: admission.peers, resolver, readmit: admission.readmit },
          }
        await handle.dispose()
        return admission
      }
      case 'refused':
        await handle.dispose()
        return { kind: 'unavailable', reason: checkoutFaultOf(rewrite.reason) }
      // A booted lab primary is never host-staged, and the pool never forks a server: refuse them all the same.
      case 'exact_file_mount':
      case 'cloned_server':
        await handle.dispose()
        return { kind: 'unavailable', reason: checkoutFaultOf('db_env_unrewritable') }
      default:
        return assertNever(rewrite)
    }
  }

  /** The ONE fork admission over the live primary's mounts, with its own re-admission. */
  async #admit(
    runId: string,
    template: LabForkTemplate,
    servers: readonly ClonedServerS0[],
    cloned: LabPrimaryVolume | null,
    signal: AbortSignal,
  ): Promise<
    | Extract<ForkReadmission, { kind: 'unavailable' }>
    | ({ readonly kind: 'admitted' } & Pick<ForkDb, 'peers' | 'readmit'>)
  > {
    const readable = this.#admission(runId, template, servers, cloned, signal)
    if (readable.kind === 'unsettled') return { kind: 'unavailable', reason: readable.fault }
    const input = readable.admission
    const admission = await admitIsolatedFork(this.#io, input)
    if (admission.kind === 'unavailable')
      return { kind: 'unavailable', reason: checkoutFaultOf(admission.reason) }
    const { peers } = admission
    const readmit = (s: AbortSignal): Promise<ForkReadmission> =>
      readmitIsolatedFork(this.#io, { ...input, signal: s }, peers)
    return { kind: 'admitted', peers, readmit }
  }

  #admission(
    runId: string,
    { runArgs, primaryContainer: primary }: LabForkTemplate,
    servers: readonly ClonedServerS0[],
    cloned: LabPrimaryVolume | null,
    signal: AbortSignal,
  ): { readonly kind: 'readable'; readonly admission: IsolatedForkInput } | UnsettledFinding {
    const booted = primaryMountsOfArgs(runArgs.mountArgs)
    if (booted.kind === 'unreadable') return unsettled('fork_mounts_unattested', booted.detail)
    const sentinel = this.#deps.fsSentinelFor(runId)
    const admission = {
      runId,
      networkName: runArgs.networkName,
      otherNetworks: [], // a booted lab's primary joins its run bridge only
      primary,
      ...admissionMounts(booted.mounts, { cloned, sentinel }),
      servers,
      externalBridgePeerIds: new Set<string>(), // a booted lab's bridge carries only its own relays
      signal,
    }
    return { kind: 'readable', admission }
  }

  async #launch(
    runId: string,
    template: LabForkTemplate,
    db: ForkDb,
    signal: AbortSignal,
  ): Promise<LabForkLaunchOutcome> {
    const { docker, supervisor, volumes } = this.#deps
    const forkId = db.kind === 'pool' ? db.handle.forkId : db.forkId
    const containerName = `kovo-lab-fork-${randomBytes(6).toString('hex')}`
    let named = false
    /** Isolation resources (bridge, cloned servers, relay): reaped once the fork container is gone. */
    const ledger: ForkPgLedger = { runId, created: [] }
    let forwarder: TcpServer | undefined
    let forkVolume: LabPrimaryVolume | undefined
    /** Every per-fork clone of the primary's other mounts, named write-ahead. */
    const clones: AttachForkVolumeClone[] = []
    let sentinelDir: ForkSentinelWriteDir | null = null
    let teardown: Promise<void> | null = null
    const dispose = (): Promise<void> =>
      (teardown ??= (async () => {
        const failures: unknown[] = []
        const step = async (run: () => unknown): Promise<void> => {
          try {
            await run()
          } catch (error) {
            failures.push(error)
          }
        }
        if (forwarder) {
          const server = forwarder
          await step(() => closeForwarderBounded(server))
        }
        await step(() => removeLabForkTarget(template.proxyDir, forkId))
        // Isolation and the volume go only once the container is gone; retained ones stay named for recovery.
        let gone = false
        const reap = () => reapLabLaunchContainers(supervisor, undefined, runId, [containerName])
        await step(async () => (gone = !named || (await reap()).length === 0))
        if (gone) await step(() => stopForkPgIsolation(this.#io, ledger))
        if (forkVolume && gone) {
          const volume = forkVolume
          await step(async () => {
            await removeForkVolume(docker, volume, TEARDOWN_SIGNAL)
            const claim = { kind: 'volume', name: volume.volumeName, scope: 'fork' } as const
            supervisor.releaseArtifact(runId, claim, 'removed')
          })
        }
        if (gone) await reapForkClones(this.#io, runId, clones, step, TEARDOWN_SIGNAL)
        if (sentinelDir !== null && gone) {
          const dir = sentinelDir
          await step(() => removeForkSentinelWriteDir(dir))
        }
        if (db.kind === 'pool') await step(() => db.handle.dispose())
        throwAll(failures, `lab fork ${forkId} teardown failed`)
      })())
    try {
      const readyTimeoutMs = template.healthTimeoutMs
      let clone: { readonly live: LabPrimaryVolume; readonly cloneName: string } | null = null
      const live = readableMountsOfArgs(template.runArgs.mountArgs)
      const fsSentinel = this.#deps.fsSentinelFor(runId)
      sentinelDir = mintForkSentinelWriteDir(fsSentinel, live)
      if (db.kind === 'pool') {
        const { rewrite } = db
        if (rewrite.kind === 'exact_volume_clone') {
          const { volume: live, liveFile, forkFile } = rewrite
          const { imageName } = template.runArgs
          const from = live.volumeName
          const sidecars = rebasedSqliteSidecarPaths(live.dataDir, liveFile)
          const cloned = await volumes.clone(runId, live, from, imageName, signal, sidecars)
          forkVolume = cloned
          clone = { live, cloneName: cloned.volumeName }
          const install = { runId, forkVolume: cloned, imageName, liveFile, forkFile }
          await installForkSqliteSnapshot(docker, install, signal)
        }
      }
      // Every fork, whatever its engine, runs only on its own `--internal` bridge (a pool fork's holds no clone).
      const servers = db.kind === 'cloned_server' ? db.servers : []
      const { peers, resolver } = db
      const isolate = { runId, servers, peers, resolver, readyTimeoutMs, signal }
      const isolation = await startForkPgIsolation(this.#io, isolate, ledger)
      const network = { name: isolation.network, resolver: isolation.resolver }
      const { env, extraEnv } = template.runArgs
      const { primaryContainer } = template
      // A cloned-server fork's env decision over its real (live -> clone) pairs: verbatim, every live name a clone's.
      const {
        rewrite,
        connections,
      }: { rewrite: LabForkDbEnvLaunch; connections: LabUniverseMembers } =
        db.kind === 'pool'
          ? { rewrite: db.rewrite, connections: db.handle.connections }
          : pgClonedServerLaunch({ env, extraEnv, primaryContainer, live: db.live, isolation })
      const cloned = clone?.live ?? null
      const { primaryMounts } = admissionMounts(live, { cloned, sentinel: fsSentinel })
      const app = {
        runId,
        primary: primaryContainer,
        mounts: primaryMounts,
        forkUser: template.runArgs.user,
        bindImage: relayImageOf(this.#deps.relayImage),
      }
      const own = await cloneForkAppMounts(this.#io, app, clones, signal)
      if (sentinelDir !== null) own.push(...sentinelDir.own)
      const added = sentinelDir?.added ?? []
      const mounts = bootedForkMountArgs(template.runArgs.mountArgs, { clone, own, added })
      const argv = buildLabForkRunArgs(template, containerName, { ...rewrite, mounts, network })
      const readmission = await db.readmit(signal)
      if (readmission.kind === 'unavailable') {
        await dispose()
        return readmission
      }
      writeAheadForkContainer(supervisor, runId, containerName)
      named = true
      await docker(argv, signal)
      const relay = await startForkIngressRelay(
        this.#io,
        {
          runId,
          liveNetwork: template.runArgs.networkName,
          forkNetwork: isolation.network,
          target: containerName,
          port: template.internalPort,
          exposure: { kind: 'live_network' },
          image: this.#deps.relayImage,
          readyTimeoutMs,
          signal,
        },
        ledger,
      )
      const targetHost = relay.container
      writeLabForkTarget(template.proxyDir, forkId, targetHost, template.internalPort)
      const originBase = forkOriginBase(template.liveOrigin)
      const bound = await createForkLoopbackForwarder(template.proxyDir, forkId, originBase.bind)
      forwarder = bound.server
      trackForwarderSockets(bound.server)
      const origin = forkOriginAt(originBase, bound.port)
      const { healthPath, healthTimeoutMs: timeoutMs } = template
      await waitForForkHealthOrExit(
        docker,
        { origin, healthPath, timeoutMs, containerName },
        signal,
      )
      const set = [containerName, targetHost, ...isolation.clones.map(c => c.container)]
      this.#rss.sample(runId, () => measureForkSetRss(docker, set, signal))
      const unwatch = await this.#deps.watchForkSensors(runId, containerName, signal) // last step: nothing throws after
      const warm = openForkWarmReset(this.#deps.exec, { servers, isolation, connections })
      const fork: LabForkUniverse = {
        forkId,
        backend: db.kind === 'pool' ? db.handle.backend : 'cloned_server',
        origin,
        containerName,
        connections,
        fsSentinel: forkFsSentinelOf(sentinelDir),
        warmReset: warm.port,
        dispose: () => {
          void unwatch() // `watch_remove` goes out first, never awaited (`lab-runner-sensors.ts`)
          return warm.stop().then(dispose)
        },
      }
      return { kind: 'forked', fork, readmit: db.readmit }
    } catch (err) {
      await dispose().catch((teardownErr: unknown) => {
        throw new AggregateError(
          [err, teardownErr],
          `lab fork ${forkId} launch and teardown both failed`,
        )
      })
      throw err
    }
  }
}
