/**
 * Live fork-universe router (`layer: runtime`, sandbox-lab only): an isolated copy of a booted lab's primary,
 * running against one checked-out DB universe fork (`lab-universe-pool.ts`) and reachable over its own host loopback
 * origin, while the live run's primary, DB and proxy target stay untouched.
 *
 *   - Universe: the first `fork` of a run discovers the run's own lab DBs (`kovo_lab` scope, `dev.kovo.run` label,
 *     each Postgres server expanded to its sibling databases; any discovery / listing gap refuses the fork) and selects
 *     them ({@link selectForkDbConnections}: every Postgres database, or the one SQLite file), so `S_0` is frozen after
 *     boot AND after any seed adoption. ONE `S_0` per engine: a Postgres universe freezes each live server once into
 *     an `S_0` volume (`lab-fork-pg-route.ts`) and never touches the warm DB pool; any other universe starts the pool
 *     over that tuple (`LabUniversePort.start`). No DB, a mixed candidate set, or an unforkable engine (`mysql` /
 *     `mariadb`) is a typed `unavailable` outcome.
 *   - DB redirection fails closed ({@link rewriteForkDbEnv}). Postgres (`pg_cloned_server`): the env stays verbatim
 *     and every fork runs ONLY on its own `--internal` bridge, where a clone of each server answers every name the
 *     live server and its `kovo-db-tap` front answer; a primary sharing a PostgreSQL socket dir or mount source is
 *     `db_env_unrewritable`. The bridge also carries the fork's own `kovo-net-sinkhole` when the live launch names
 *     the run's (its Layer 6C witnesses) and ONLY this run's host-stamped relays (the lab proxy's `kovo-egress` sink,
 *     a `kovo-ext` pipe; `lab-fork-pg-peers.ts`); any other peer (a live compose sibling, another run's container, an
 *     uninspectable one, a live-server front) is `fork_peers_unreachable`. A volume-backed SQLite primary keeps its env verbatim and mounts its own clone of the
 *     data volume with `S_0` installed over the live file path (`lab-fork-volume-clone.ts`); any other SQLite
 *     placement is `sqlite_tmpfs_unshareable`.
 *   - Container: the primary's own launch input (already-built image, non-root `--user`, `--cap-drop ALL`,
 *     `no-new-privileges`, `--read-only`; the run's `--internal` network, or the fork's own bridge, with the live
 *     launch's resolver) under a fresh name with NO live service alias, labelled `dev.kovo.role=fork`, named in the
 *     run's write-ahead record before `run`.
 *   - Routing: the host writes `fork-<forkId>.target` (`<container>:<port>`: the fork itself, or the one-way ingress
 *     relay of an isolated fork) into the run's proxy dir and binds a loopback forwarder that prefixes every
 *     connection with `FORK <forkId>\n`; the proxy's `fork.sock` resolves the id only from that file. N forks run
 *     concurrently; no engine port is ever published.
 *   - Teardown (a fork's `dispose`, `disposeRun`, `disposeAll`, and every failed launch) closes the forwarder, removes
 *     the target file, reaps the container, then its isolation (relay, cloned servers, bridge), removes its
 *     cloned volume and drops the pool fork tuple, rejecting with every failure; `disposeRun` then removes the run's
 *     server `S_0`s.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import type { Server as TcpServer } from 'node:net'
import { assertNever } from '../../../shared/run-status.ts'
import { waitForHealthCheck } from '../../lab-proxy.ts'
import { readLabRunRecord, writeLabRunRecord } from '../sandbox/container-supervisor.ts'
import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import {
  closeForwarderBounded,
  trackForwarderSockets,
} from '../sandbox/container-supervisor-reaper.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import type { ForkPgResolverPlan } from './lab-fork-pg-bridge.ts'
import type { PgForkBridgePeer } from './lab-fork-pg-peers.ts'
import {
  admitPgFork,
  dropPgForkServers,
  freezePgForkServers,
  pgForkConnections,
  primaryMountsOfArgs,
} from './lab-fork-pg-route.ts'
import type { PgForkRunServers, PgServerFronts } from './lab-fork-pg-route.ts'
import {
  startForkIngressRelay,
  startForkPgIsolation,
  stopForkPgIsolation,
} from './lab-fork-pg-server.ts'
import type {
  ForkPgIsolation,
  ForkPgLedger,
  LabForkRelayImage,
  PgServerS0,
} from './lab-fork-pg-server.ts'
import { forkDbPairs, untilAborted } from './lab-fork-universe-discovery.ts'
import type { LabForkLiveDbDiscovery } from './lab-fork-universe-discovery.ts'
import {
  forkVolumeMountArgs,
  installForkSqliteSnapshot,
  removeForkVolume,
} from './lab-fork-volume-clone.ts'
import { buildLabContainerRunArgs } from './lab-proxy-container-args.ts'
import type { LabContainerResolver, LabContainerRunArgsInput } from './lab-proxy-container-args.ts'
import {
  createForkLoopbackForwarder,
  removeLabForkTarget,
  writeLabForkTarget,
} from './lab-proxy-relay.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { withLabContainerExitDiagnostics } from './lab-runner-base.ts'
import type { LabPrimaryData, LabPrimaryVolume, LabPrimaryVolumePort } from './lab-runner-base.ts'
import { reapLabLaunchContainers } from './lab-runner-launch.ts'
import type {
  LabUniverseForkBackend,
  LabUniverseForkHandle,
  LabUniverseMembers,
  LabUniversePort,
  LabUniverseUnsupportedReason,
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
  readonly proxyDir: string
  /** The port the live proxy target dials (discovered at boot, may differ from the launch `PORT`). */
  readonly internalPort: number
  readonly healthPath: string
  readonly healthTimeoutMs: number
}

export type LabForkDbEnvRefusal = 'db_env_unrewritable' | 'sqlite_tmpfs_unshareable'

/**
 * Attach mode: the primary's SQLite fork snapshot was streamed to a private host dir the fork mounts at `mountDir`.
 * `liveDir` says whether the live file's directory is the fork's own (`fork_private`: no primary mount covers it, so
 * the fork's `-wal` / `-shm` / `-journal` siblings land in the fork's own rootfs) or a mount shared with the live
 * primary (`shared_mount`): only a `fork_private` dir admits {@link LabForkDbEnvRewrite} `exact_file_mount`.
 */
export type LabForkSqliteHostStaged = {
  readonly kind: 'host_staged'
  readonly mountDir: string
  readonly liveDir: 'fork_private' | 'shared_mount'
}

export type LabForkUnavailableReason =
  | LabUniverseUnsupportedReason
  | LabForkDbEnvRefusal
  | 'no_lab_target'
  | 'no_lab_db'
  | 'db_connections_ambiguous'
  /** A discovery gap or an unlisted sibling database: an undiscovered live DB could still be reached by a fork. */
  | Extract<LabForkLiveDbDiscovery, { kind: 'gaps' }>['reason']
  /** The run was disposed while this fork was starting; anything it launched is already torn down. */
  | 'run_disposed'
  /** Attach mode: the primary joins several networks and none is the ONE it shares with the live DB. */
  | 'attach_network_ambiguous'
  /** Attach mode: the primary runs as root, so its SQLite file is unshareable with a non-root fork. */
  | 'sqlite_root_owned'
  /** A cloned-server fork's bridge can never carry a live peer, or the live launch's sinkhole is not re-armable. */
  | 'fork_peers_unreachable'

/** How a fork's DB was forked: a warm-pool checkout (SQLite), or whole cloned PostgreSQL servers on its own bridge. */
export type LabForkBackend = LabUniverseForkBackend | 'pg_cloned_server'

/** One live fork universe: its own primary container, DB fork and host loopback origin. */
export interface LabForkUniverse {
  readonly forkId: string
  readonly backend: LabForkBackend
  readonly origin: string
  readonly containerName: string
  /** The fork's DB connections, index-aligned with the live DBs it redirects. */
  readonly connections: LabUniverseMembers
  /** Tears the fork down (idempotent; rejects with every teardown failure). */
  dispose(): Promise<void>
}

export type LabForkOutcome =
  | { readonly kind: 'forked'; readonly fork: LabForkUniverse }
  | { readonly kind: 'unavailable'; readonly reason: LabForkUnavailableReason }

/** A run's fork port (`LabRunner.forkPortFor`). */
export interface LabForkPort {
  fork(signal: AbortSignal): Promise<LabForkOutcome>
}

export type LabForkDbEnvRewrite =
  | {
      readonly kind: 'rewritten'
      readonly env: Record<string, string>
      readonly extraEnv: Record<string, string>
      /** Env keys whose value now names the fork instead of the live DB. */
      readonly keys: readonly string[]
    }
  /**
   * Attach mode, code-configured SQLite (no env value names the live file): the env stays verbatim and the staged
   * fork file is bind-mounted at exactly `targetFile` (the live path) inside the fork container.
   */
  | {
      readonly kind: 'exact_file_mount'
      readonly env: Record<string, string>
      readonly extraEnv: Record<string, string>
      readonly targetFile: string
    }
  /**
   * Booted lab, SQLite on the primary's named data volume (env- or code-configured): the env stays verbatim and the
   * fork mounts its own clone of `volume` instead of it, with the `S_0` fork file (`forkFile`, a sibling of the live
   * file inside that volume) moved over `liveFile` and the live file's `-wal` / `-shm` / `-journal` removed.
   */
  | {
      readonly kind: 'exact_volume_clone'
      readonly env: Record<string, string>
      readonly extraEnv: Record<string, string>
      readonly volume: LabPrimaryVolume
      readonly liveFile: string
      readonly forkFile: string
    }
  /**
   * Postgres: the env stays verbatim; the fork runs on its own `--internal` bridge where a clone of each live server
   * answers that server's names (`lab-fork-pg-route.ts`).
   */
  | {
      readonly kind: 'pg_cloned_server'
      readonly env: Record<string, string>
      readonly extraEnv: Record<string, string>
    }
  | { readonly kind: 'refused'; readonly reason: LabForkDbEnvRefusal }

/** A rewrite the fork can launch with. */
export type LabForkDbEnvLaunch = Exclude<LabForkDbEnvRewrite, { readonly kind: 'refused' }>

/** Booted lab: each fork of the primary's volume-backed SQLite gets its own clone of `volume`. */
export type LabForkSqliteVolumeClone = {
  readonly kind: 'volume_clone'
  readonly volume: LabPrimaryVolume
}

/** One live DB and its checked-out fork (index-aligned members of one universe tuple). */
export interface LabForkDbPair {
  readonly live: DbConnection
  readonly fork: DbConnection
}

const REFUSED_UNREWRITABLE = { kind: 'refused', reason: 'db_env_unrewritable' } as const

/** Absolute, normalized, strictly inside `dir`, and safe as one `--mount` / argv path. */
const fileUnder = (file: string, dir: string): boolean => {
  const root = posix.normalize(dir)
  return (
    posix.isAbsolute(file) &&
    posix.normalize(file) === file &&
    file.startsWith(root.endsWith('/') ? root : `${root}/`) &&
    !file.includes(',') &&
    !file.includes('"')
  )
}

/** Separators of URL / DSN syntax: a token between two of them is one path / connection component. */
const DSN_SEPARATORS = '/;=&?:@,\'" \t\n\r'

const decodeOrNull = (text: string): string | null => {
  try {
    return decodeURIComponent(text)
  } catch {
    return null // a malformed `%` escape: the component cannot be attested, so it fails closed below
  }
}

/** Whether an un-decoded value carries `name` as one whole URL / DSN component (fails closed: any position counts). */
function carriesComponent(value: string, name: string): boolean {
  let token = ''
  for (const c of `${value} `) {
    if (!DSN_SEPARATORS.includes(c)) {
      token += c
      continue
    }
    if (token === name || decodeOrNull(token) === name) return true
    token = ''
  }
  return false
}

type SqliteEnvValue =
  | { readonly kind: 'unchanged' }
  | { readonly kind: 'rewritten'; readonly value: string }
  | { readonly kind: 'refused' }

/**
 * Redirect the primary from every live DB to its fork, failing closed whenever any env value could still reach a live
 * DB. Postgres (every pair, both sides): the env stays verbatim (`pg_cloned_server`: the launch isolates the fork
 * on its own bridge with a clone of every live server). SQLite (exactly one pair): a
 * booted primary's volume-backed file is `exact_volume_clone` (env verbatim, per-fork volume); attach mode rewrites
 * into a named-volume data dir the fork mounts too, or a host-staged dir ({@link LabForkSqliteHostStaged}); every
 * occurrence of the live file path names the fork file, and a value still naming the live file is refused.
 * Zero rewrites: refused.
 */
export function rewriteForkDbEnv(input: {
  readonly env: Readonly<Record<string, string>>
  readonly extraEnv: Readonly<Record<string, string>>
  readonly pairs: readonly [LabForkDbPair, ...LabForkDbPair[]]
  readonly primaryData: LabPrimaryData | LabForkSqliteHostStaged | LabForkSqliteVolumeClone
  readonly primaryContainer: { readonly name: string; readonly id: string }
}): LabForkDbEnvRewrite {
  const [{ live, fork }] = input.pairs
  let rewrite: (value: string) => SqliteEnvValue
  switch (live.engine) {
    case 'mysql':
    case 'mariadb':
      return REFUSED_UNREWRITABLE
    case 'postgres': {
      if (
        input.pairs.some(pair => pair.live.engine !== 'postgres' || pair.fork.engine !== 'postgres')
      )
        return REFUSED_UNREWRITABLE
      return { kind: 'pg_cloned_server', env: { ...input.env }, extraEnv: { ...input.extraEnv } }
    }
    case 'sqlite': {
      if (input.pairs.length !== 1 || fork.engine !== 'sqlite') return REFUSED_UNREWRITABLE
      const { name, id } = input.primaryContainer
      const data = input.primaryData
      const inPrimary = live.container === name || live.container === id
      const forkDir = posix.dirname(fork.file)
      if (data.kind === 'volume_clone')
        return inPrimary &&
          fileUnder(live.file, data.volume.dataDir) &&
          fileUnder(fork.file, data.volume.dataDir) &&
          forkDir === posix.dirname(live.file) &&
          fork.file !== live.file
          ? {
              kind: 'exact_volume_clone',
              env: { ...input.env },
              extraEnv: { ...input.extraEnv },
              volume: data.volume,
              liveFile: live.file,
              forkFile: fork.file,
            }
          : { kind: 'refused', reason: 'sqlite_tmpfs_unshareable' }
      const shared =
        (data.kind === 'volume' && forkDir === posix.normalize(data.dataDir)) ||
        (data.kind === 'host_staged' && forkDir === data.mountDir)
      if (!inPrimary || !shared) return { kind: 'refused', reason: 'sqlite_tmpfs_unshareable' }
      const liveName = posix.basename(live.file)
      rewrite = value => {
        const next = value.replaceAll(live.file, fork.file)
        if (carriesComponent(next, liveName)) return { kind: 'refused' }
        return next === value ? { kind: 'unchanged' } : { kind: 'rewritten', value: next }
      }
      break
    }
    default:
      return assertNever(live)
  }
  const keys: string[] = []
  let refused = false
  const apply = (map: Readonly<Record<string, string>>): Record<string, string> =>
    Object.fromEntries(
      Object.entries(map).map(([key, value]) => {
        const next = rewrite(value)
        switch (next.kind) {
          case 'unchanged':
            return [key, value]
          case 'rewritten':
            keys.push(key)
            return [key, next.value]
          case 'refused':
            refused = true
            return [key, value]
          default:
            return assertNever(next)
        }
      }),
    )
  const env = apply(input.env)
  const extraEnv = apply(input.extraEnv)
  if (refused) return REFUSED_UNREWRITABLE
  if (keys.length > 0) return { kind: 'rewritten', env, extraEnv, keys }
  // No env value names the live DB: only a host-staged SQLite file whose directory is the fork's own can still be
  // redirected (bind-mounted at the exact live path); anything else could leave the fork on the live DB.
  const data = input.primaryData
  if (
    live.engine === 'sqlite' &&
    data.kind === 'host_staged' &&
    data.liveDir === 'fork_private' &&
    posix.dirname(live.file) !== live.file &&
    fileUnder(live.file, '/')
  )
    return { kind: 'exact_file_mount', env, extraEnv, targetFile: live.file }
  return REFUSED_UNREWRITABLE
}

export type LabForkDbSelection =
  | { readonly kind: 'selected'; readonly live: LabUniverseMembers }
  | { readonly kind: 'unavailable'; readonly reason: 'no_lab_db' | 'db_connections_ambiguous' }

/**
 * The live DBs a fork redirects: a single discovered DB, else every discovered DB when all are Postgres (each server is
 * cloned whole, so whichever database a client names is the fork's own; no env value is ever read to choose). A
 * non-Postgres DB among several (a code-configured SQLite file is reachable without any env value) or a repeated
 * `(server, database)` is ambiguous.
 */
export function selectForkDbConnections(conns: readonly DbConnection[]): LabForkDbSelection {
  const [first, ...rest] = conns
  if (first === undefined) return { kind: 'unavailable', reason: 'no_lab_db' }
  if (rest.length === 0) return { kind: 'selected', live: [first] }
  const keys = new Set<string>()
  for (const conn of conns) {
    if (conn.engine !== 'postgres')
      return { kind: 'unavailable', reason: 'db_connections_ambiguous' }
    keys.add(JSON.stringify([conn.container, conn.database]))
  }
  return keys.size === conns.length
    ? { kind: 'selected', live: [first, ...rest] }
    : { kind: 'unavailable', reason: 'db_connections_ambiguous' }
}

/**
 * A cloned-server fork's launch env and DB connections: {@link rewriteForkDbEnv} decided over the fork's REAL pairs
 * (each live database -> the same database on its server's clone), which keeps the env verbatim; any other answer is
 * an invariant break and throws (the caller tears the fork down).
 */
export function pgClonedServerLaunch(input: {
  readonly env: Readonly<Record<string, string>>
  readonly extraEnv: Readonly<Record<string, string>>
  readonly primaryContainer: { readonly name: string; readonly id: string }
  readonly live: LabUniverseMembers
  readonly isolation: ForkPgIsolation
}): {
  readonly rewrite: Extract<LabForkDbEnvLaunch, { kind: 'pg_cloned_server' }>
  readonly connections: LabUniverseMembers
} {
  const connections = pgForkConnections(input.live, input.isolation)
  const pairs = forkDbPairs(input.live, connections)
  const rewrite =
    pairs === null
      ? REFUSED_UNREWRITABLE
      : rewriteForkDbEnv({ ...input, pairs, primaryData: { kind: 'none' } })
  if (rewrite.kind !== 'pg_cloned_server')
    throw new Error(`lab fork: a cloned-server fork's env rewrite is ${rewrite.kind}`)
  return { rewrite, connections }
}

/**
 * The network a fork primary joins: the run's lab network (its resolver kept), or the fork's own isolated bridge with
 * that bridge's resolver (its own sinkhole when the live launch names the run's, else the engine's).
 */
export type LabForkNetwork =
  | { readonly kind: 'live' }
  | { readonly kind: 'isolated'; readonly name: string; readonly resolver: LabContainerResolver }

/** The env and mounts one fork primary launches with (the live mounts, or the per-fork volume swapped in). */
export interface LabForkRunInput {
  readonly env: Record<string, string>
  readonly extraEnv: Record<string, string>
  readonly mountArgs: readonly string[]
  readonly network: LabForkNetwork
}

/**
 * The fork primary's `docker run` argv: the live launch under `containerName`, unaliased, labelled `role=fork`; an
 * isolated fork joins only its own bridge, on that bridge's resolver.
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
    mountArgs: [...launch.mountArgs],
    networkAliases: [],
    networkIdentity: { kind: 'fork_unaliased' },
    ...(network.kind === 'isolated'
      ? { networkName: network.name, resolver: network.resolver }
      : {}),
  })
  const [verb, detach, ...rest] = argv
  return [verb, detach, '--label', `${LAB_LABELS.role}=fork`, ...rest]
}

/** The run's fork template, or `undefined` while the run has no live primary / proxy. */
export function labForkTemplateOf(input: {
  readonly launch: LabForkPrimaryLaunch | undefined
  readonly primaryData: LabPrimaryData
  readonly target: { readonly internalPort: number; readonly healthPath: string } | undefined
  readonly proxyDir: string | undefined
  readonly healthTimeoutMs: number
}): LabForkTemplate | undefined {
  const { launch, target, proxyDir } = input
  if (launch?.kind !== 'launched' || target === undefined || proxyDir === undefined)
    return undefined
  return {
    runArgs: launch.runArgs,
    primaryContainer: launch.container,
    primaryData: input.primaryData,
    proxyDir,
    internalPort: target.internalPort,
    healthPath: target.healthPath,
    healthTimeoutMs: input.healthTimeoutMs,
  }
}

/** Name a post-boot fork container in the run's write-ahead record (owned by this process) before `docker run`. */
function writeAheadForkContainer(
  supervisor: Pick<ContainerSupervisor, 'stateDir' | 'ownerPid'>,
  runId: string,
  containerName: string,
): void {
  const record = readLabRunRecord(supervisor.stateDir, runId)
  if (record === null || record.pid !== supervisor.ownerPid)
    throw new Error(
      `lab fork: run ${runId} write-ahead record is missing or not owned by pid ${supervisor.ownerPid}`,
    )
  writeLabRunRecord(supervisor.stateDir, {
    ...record,
    containerNames: [...record.containerNames, containerName],
    updatedAt: Date.now(),
  })
}

const throwAll = (failures: readonly unknown[], message: string): void => {
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1) throw new AggregateError(failures, message)
}

type UniverseStart =
  | { readonly kind: 'ready'; readonly live: LabUniverseMembers; readonly pg: PgForkRunServers }
  | { readonly kind: 'unavailable'; readonly reason: LabForkUnavailableReason }

/** A launchable warm-pool rewrite (a booted lab primary is never host-staged; Postgres never forks in the pool). */
type PoolForkLaunch = Extract<LabForkDbEnvLaunch, { kind: 'rewritten' | 'exact_volume_clone' }>

/** One fork's DB: a warm-pool checkout (SQLite), or whole clones of every frozen live Postgres server. */
type ForkDb =
  | {
      readonly kind: 'pool'
      readonly handle: LabUniverseForkHandle
      readonly rewrite: PoolForkLaunch
    }
  | {
      readonly kind: 'pg_cloned_server'
      readonly forkId: string
      readonly live: LabUniverseMembers
      readonly servers: readonly [PgServerS0, ...PgServerS0[]]
      readonly peers: readonly PgForkBridgePeer[]
      readonly resolver: ForkPgResolverPlan
    }

/**
 * One run's fork state. `lifetime` (aborted by `disposeRun`) owns the shared warm pool and every launch, so no single
 * caller's `AbortSignal` can tear the pool down for the others; `inflight` lets `disposeRun` await launches racing it.
 */
interface ForkRun {
  readonly lifetime: AbortController
  readonly started: Promise<UniverseStart>
  readonly forks: Map<string, LabForkUniverse>
  readonly inflight: Set<Promise<LabForkOutcome>>
}

export interface LabForkRouterDeps {
  readonly docker: DockerRunner
  readonly exec: DbPlantExecutor
  /** The run's candidate live DBs (live: `discoverLabForkLiveDbs`). */
  readonly discover: (runId: string, signal: AbortSignal) => Promise<LabForkLiveDbDiscovery>
  /** Clones the primary's data volume for a volume-backed SQLite fork (live: `LabRunner.primaryVolumes`). */
  readonly volumes: Pick<LabPrimaryVolumePort, 'clone'>
  readonly supervisor: ContainerSupervisor
  readonly universe: Pick<LabUniversePort, 'start' | 'checkout'>
  readonly templateFor: (runId: string) => LabForkTemplate | undefined
  /** The run's host-known fronts of a live Postgres server (its `kovo-db-tap`), by the server's attested names. */
  readonly dbFronts: (runId: string) => PgServerFronts
  /** The image of an isolated fork's one-way ingress relay. */
  readonly relayImage: LabForkRelayImage
  /** An isolated fork bridge's own sinkhole plan from the run's armed sensors (live: `LabRunWireSensors`). */
  readonly forkResolverFor: (runId: string) => ForkPgResolverPlan
}

/** Teardown runs after the run's lifetime may have aborted: volume removal is never cut short by it. */
const TEARDOWN_SIGNAL = new AbortController().signal

/** Run-scoped fork universes over the runner's DB universe pool; disposed on stop / stopAll. */
export class LabForkRouter {
  readonly #deps: LabForkRouterDeps
  readonly #runs = new Map<string, ForkRun>()

  constructor(deps: LabForkRouterDeps) {
    this.#deps = deps
  }

  portFor(runId: string): LabForkPort {
    return { fork: signal => this.#fork(runId, signal) }
  }

  /**
   * Aborts the run's lifetime (pool start, every in-flight launch), waits for racing launches to settle (each one
   * that finishes after this point tears itself down), then disposes every registered fork.
   */
  async disposeRun(runId: string): Promise<void> {
    const run = this.#runs.get(runId)
    if (run === undefined) return
    this.#runs.delete(runId)
    run.lifetime.abort(new Error(`lab fork run ${runId} disposed`))
    await Promise.allSettled(run.inflight)
    const settled = await Promise.allSettled([...run.forks.values()].map(fork => fork.dispose()))
    run.forks.clear()
    const failures = settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : []))
    const started = await run.started.catch(() => null)
    if (started?.kind === 'ready')
      await dropPgForkServers(this.#io, runId, started.pg).catch((e: unknown) => failures.push(e))
    throwAll(failures, `lab fork teardown of run ${runId} failed`)
  }

  async disposeAll(): Promise<void> {
    const settled = await Promise.allSettled(
      [...this.#runs.keys()].map(runId => this.disposeRun(runId)),
    )
    throwAll(
      settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : [])),
      'lab fork disposeAll failed',
    )
  }

  #ensureRun(runId: string): ForkRun {
    const existing = this.#runs.get(runId)
    if (existing !== undefined) return existing
    const lifetime = new AbortController()
    const run: ForkRun = {
      lifetime,
      started: this.#startUniverse(runId, lifetime.signal),
      forks: new Map(),
      inflight: new Set(),
    }
    this.#runs.set(runId, run)
    // A failed start is retried by the next fork (it launched nothing); each caller sees the rejection itself.
    run.started.catch(() => {
      if (this.#runs.get(runId) === run && run.forks.size === 0) this.#runs.delete(runId)
    })
    return run
  }

  /** The engine, DB executor and run ledger every isolation step runs through. */
  get #io() {
    return { docker: this.#deps.docker, exec: this.#deps.exec, supervisor: this.#deps.supervisor }
  }

  /**
   * Discover and select the live DBs, then freeze the universe's ONE `S_0`: every live Postgres server's volume, or
   * (any other engine) the warm DB pool.
   */
  async #startUniverse(runId: string, signal: AbortSignal): Promise<UniverseStart> {
    const { exec, universe } = this.#deps
    const discovery = await this.#deps.discover(runId, signal)
    if (discovery.kind === 'gaps') return { kind: 'unavailable', reason: discovery.reason }
    const template = this.#deps.templateFor(runId)
    if (template === undefined) return { kind: 'unavailable', reason: 'no_lab_target' }
    const selected = selectForkDbConnections(discovery.conns)
    if (selected.kind === 'unavailable') return selected
    const { live } = selected
    const networkName = template.runArgs.networkName
    const fronts = this.#deps.dbFronts(runId)
    const pg = await freezePgForkServers(this.#io, { runId, live, networkName, fronts, signal })
    if (pg.kind === 'frozen') return { kind: 'ready', live, pg }
    const outcome = await universe.start(runId, live, exec, signal)
    return outcome.kind === 'warm'
      ? { kind: 'ready', live, pg }
      : { kind: 'unavailable', reason: outcome.reason }
  }

  async #fork(runId: string, signal: AbortSignal): Promise<LabForkOutcome> {
    if (this.#deps.templateFor(runId) === undefined)
      return { kind: 'unavailable', reason: 'no_lab_target' }
    const run = this.#ensureRun(runId)
    const pending = this.#forkIn(runId, run, signal)
    run.inflight.add(pending)
    try {
      return await pending
    } finally {
      run.inflight.delete(pending)
    }
  }

  async #forkIn(runId: string, run: ForkRun, signal: AbortSignal): Promise<LabForkOutcome> {
    const started = await untilAborted(run.started, signal)
    if (started.kind === 'unavailable') return started
    if (this.#runs.get(runId) !== run) return { kind: 'unavailable', reason: 'run_disposed' }
    // Read after the (possibly long) universe start: a patch swap meanwhile retargets the template.
    const template = this.#deps.templateFor(runId)
    if (template === undefined) return { kind: 'unavailable', reason: 'no_lab_target' }
    const launchSignal = AbortSignal.any([signal, run.lifetime.signal])
    const db = await this.#forkDb(runId, started, template, launchSignal)
    if (db.kind === 'unavailable') return db
    const fork = await this.#launch(runId, run, template, db, launchSignal)
    if (this.#runs.get(runId) !== run) {
      await fork.dispose()
      return { kind: 'unavailable', reason: 'run_disposed' }
    }
    run.forks.set(fork.forkId, fork)
    return { kind: 'forked', fork }
  }

  /** The fork's DB: clones of the frozen Postgres servers (no pool), else one warm-pool checkout and its env rewrite. */
  async #forkDb(
    runId: string,
    started: Extract<UniverseStart, { kind: 'ready' }>,
    template: LabForkTemplate,
    signal: AbortSignal,
  ): Promise<ForkDb | Extract<LabForkOutcome, { kind: 'unavailable' }>> {
    const { pg } = started
    if (pg.kind === 'frozen') {
      const { servers } = pg
      // The fork mirrors the live launch's resolver: the run's sinkhole becomes the fork bridge's own one.
      const live = template.runArgs.resolver
      const resolver: ForkPgResolverPlan =
        live.kind === 'engine_internal' ? live : this.#deps.forkResolverFor(runId)
      if (resolver.kind !== (live.kind === 'lab_sinkhole' ? 'fork_sinkhole' : 'engine_internal'))
        return { kind: 'unavailable', reason: 'fork_peers_unreachable' }
      const admission = await admitPgFork(this.#io, {
        runId,
        networkName: template.runArgs.networkName,
        primary: template.primaryContainer,
        primaryMounts: primaryMountsOfArgs(template.runArgs.mountArgs),
        servers,
        signal,
      })
      if (admission.kind === 'unavailable') return admission
      const forkId = `kovo-pgfork-${randomBytes(8).toString('hex')}`
      const { peers } = admission
      return { kind: 'pg_cloned_server', forkId, live: started.live, servers, peers, resolver }
    }
    const checkout = this.#deps.universe.checkout(runId)
    if (checkout.kind === 'unsupported') return { kind: 'unavailable', reason: checkout.reason }
    const { handle } = checkout
    const pairs = forkDbPairs(started.live, handle.connections)
    const rewrite =
      pairs === null
        ? REFUSED_UNREWRITABLE
        : rewriteForkDbEnv({
            env: template.runArgs.env,
            extraEnv: template.runArgs.extraEnv,
            pairs,
            primaryData:
              template.primaryData.kind === 'volume'
                ? { kind: 'volume_clone', volume: template.primaryData }
                : template.primaryData,
            primaryContainer: template.primaryContainer,
          })
    switch (rewrite.kind) {
      case 'rewritten':
      case 'exact_volume_clone':
        return { kind: 'pool', handle, rewrite }
      case 'refused':
        await handle.dispose()
        return { kind: 'unavailable', reason: rewrite.reason }
      // A booted lab primary is never host-staged, and the pool never forks Postgres: refuse them all the same.
      case 'exact_file_mount':
      case 'pg_cloned_server':
        await handle.dispose()
        return { kind: 'unavailable', reason: 'db_env_unrewritable' }
      default:
        return assertNever(rewrite)
    }
  }

  async #launch(
    runId: string,
    run: ForkRun,
    template: LabForkTemplate,
    db: ForkDb,
    signal: AbortSignal,
  ): Promise<LabForkUniverse> {
    const { docker, supervisor, volumes } = this.#deps
    const forkId = db.kind === 'pool' ? db.handle.forkId : db.forkId
    const containerName = `kovo-lab-fork-${randomBytes(6).toString('hex')}`
    let named = false
    /** Isolation resources (bridge, cloned servers, relay): reaped once the fork container is gone. */
    const ledger: ForkPgLedger = { runId, created: [] }
    let forwarder: TcpServer | undefined
    let forkVolume: LabPrimaryVolume | undefined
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
          await step(() => removeForkVolume(docker, volume, TEARDOWN_SIGNAL))
        }
        if (db.kind === 'pool') await step(() => db.handle.dispose())
        run.forks.delete(forkId)
        throwAll(failures, `lab fork ${forkId} teardown failed`)
      })())
    try {
      let mountArgs: readonly string[] = template.runArgs.mountArgs
      const readyTimeoutMs = template.healthTimeoutMs
      let rewrite: LabForkDbEnvLaunch
      let network: LabForkNetwork = { kind: 'live' }
      let isolation: ForkPgIsolation | null = null
      let connections: LabUniverseMembers
      if (db.kind === 'pool') {
        rewrite = db.rewrite
        connections = db.handle.connections
        if (rewrite.kind === 'exact_volume_clone') {
          const live = rewrite.volume
          const { imageName } = template.runArgs
          const cloned = await volumes.clone(runId, live, live.volumeName, imageName, signal)
          forkVolume = cloned
          mountArgs = forkVolumeMountArgs(mountArgs, live, cloned.volumeName)
          const { liveFile, forkFile } = rewrite
          const install = { runId, forkVolume: cloned, imageName, liveFile, forkFile }
          await installForkSqliteSnapshot(docker, install, signal)
        }
      } else {
        const { servers, peers, resolver } = db
        const isolate = { runId, servers, peers, resolver, readyTimeoutMs, signal }
        isolation = await startForkPgIsolation(this.#io, isolate, ledger)
        network = { kind: 'isolated', name: isolation.network, resolver: isolation.resolver }
        // The env decision over the fork's real (live -> clone) pairs: verbatim, since every live name is a clone's.
        const { env, extraEnv } = template.runArgs
        const { primaryContainer } = template
        const launch = { env, extraEnv, primaryContainer, live: db.live, isolation }
        ;({ rewrite, connections } = pgClonedServerLaunch(launch))
      }
      const argv = buildLabForkRunArgs(template, containerName, { ...rewrite, mountArgs, network })
      writeAheadForkContainer(supervisor, runId, containerName)
      named = true
      await docker(argv, signal)
      let targetHost = containerName
      if (isolation !== null) {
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
        targetHost = relay.container
      }
      writeLabForkTarget(template.proxyDir, forkId, targetHost, template.internalPort)
      const bound = await createForkLoopbackForwarder(template.proxyDir, forkId)
      forwarder = bound.server
      trackForwarderSockets(bound.server)
      const origin = `http://127.0.0.1:${bound.port}`
      await waitForHealthCheck(
        origin,
        template.healthPath,
        template.healthTimeoutMs,
        Date.now(),
        signal,
      ).catch(async (err: unknown) => {
        throw signal.aborted
          ? err
          : await withLabContainerExitDiagnostics(docker, containerName, err)
      })
      return {
        forkId,
        backend: db.kind === 'pool' ? db.handle.backend : 'pg_cloned_server',
        origin,
        containerName,
        connections,
        dispose,
      }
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
