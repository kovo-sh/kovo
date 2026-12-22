/**
 * Live fork-universe router (`layer: runtime`, sandbox-lab only): an isolated copy of a booted lab's primary,
 * running against one checked-out DB universe fork (`lab-universe-pool.ts`) and reachable over its own host loopback
 * origin, while the live run's primary, DB and proxy target stay untouched.
 *
 *   - Universe: the first `fork` of a run discovers the run's own lab DBs (`kovo_lab` scope, `dev.kovo.run` label,
 *     each Postgres server expanded to its sibling databases; a listing gap is `db_sibling_discovery_gap`), selects
 *     them ({@link selectForkDbConnections}: every Postgres database, or the one SQLite file) and starts its warm pool
 *     over that tuple (`LabUniversePort.start`), so `S_0` is frozen after boot AND after any seed adoption. No DB, a
 *     mixed candidate set, or an unforkable engine (`mysql` / `mariadb`) is a typed `unavailable` outcome.
 *   - DB redirection fails closed ({@link rewriteForkDbEnv}). Postgres: the env stays verbatim and every live server
 *     is answered by a per-fork wire proxy rewriting the `StartupMessage` database to its fork (`lab-fork-pg-route.ts`;
 *     every attested name of the server and its `kovo-db-tap` front pinned with `--add-host`); an env value carrying
 *     a live server IPv4 is `db_env_unrewritable`. A volume-backed SQLite primary keeps its env verbatim and mounts its
 *     own clone of the data volume with `S_0` installed over the live file path (`lab-fork-volume-clone.ts`); any
 *     other SQLite placement is `sqlite_tmpfs_unshareable`.
 *   - Container: the primary's own launch input (already-built image, non-root `--user`, `--cap-drop ALL`,
 *     `no-new-privileges`, `--read-only`, the run's `--internal` network) under a fresh name with NO live service
 *     alias, labelled `dev.kovo.role=fork`, named in the run's write-ahead record before `docker run`.
 *   - Routing: the host writes `fork-<forkId>.target` (`<container>:<port>`) into the run's proxy dir and binds a
 *     loopback forwarder that prefixes every connection with `FORK <forkId>\n`; the proxy's `fork.sock` resolves the
 *     id only from that file. N forks run concurrently; no engine port is ever published.
 *   - Teardown (a fork's `dispose`, `disposeRun`, `disposeAll`, and every failed launch) closes the forwarder, removes
 *     the target file, reaps the container, then its wire proxies, removes its cloned volume and drops the DB fork
 *     tuple, rejecting with every failure.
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
import { discoverKovoLabDbConnections } from './lab-db-scope-kovo.ts'
import type { KovoLabDbScope } from './lab-db-scope-kovo.ts'
import { expandPostgresSiblingDatabases } from './lab-db-postgres-siblings.ts'
import {
  pgForkServers,
  planPgForkRoutes,
  startPgForkProxies,
  stopPgForkProxies,
} from './lab-fork-pg-route.ts'
import type { PgForkRoute, PgForkServer, PgServerFronts } from './lab-fork-pg-route.ts'
import type { PgWireProxyImage } from './lab-fork-pg-wire-proxy.ts'
import {
  forkVolumeMountArgs,
  installForkSqliteSnapshot,
  removeForkVolume,
} from './lab-fork-volume-clone.ts'
import { buildLabContainerRunArgs } from './lab-proxy-container-args.ts'
import type { LabContainerRunArgsInput } from './lab-proxy-container-args.ts'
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
  /** A Postgres server's sibling databases could not all be listed: an unlisted DB could still be reached live. */
  | 'db_sibling_discovery_gap'
  /** The run was disposed while this fork was starting; anything it launched is already torn down. */
  | 'run_disposed'
  /** Attach mode: the primary joins several networks and none is the ONE it shares with the live DB. */
  | 'attach_network_ambiguous'
  /** Attach mode: the primary runs as root, so its SQLite file is unshareable with a non-root fork. */
  | 'sqlite_root_owned'

/** One live fork universe: its own primary container, DB fork and host loopback origin. */
export interface LabForkUniverse {
  readonly forkId: string
  readonly backend: LabUniverseForkBackend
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
   * Postgres: the env stays verbatim; each live server (one entry per server container) is answered by a per-fork wire
   * proxy that rewrites the `StartupMessage` database to its fork (`lab-fork-pg-route.ts`).
   */
  | {
      readonly kind: 'pg_wire_proxy'
      readonly env: Record<string, string>
      readonly extraEnv: Record<string, string>
      readonly servers: readonly [PgForkServer, ...PgForkServer[]]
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
 * DB. Postgres: the env stays verbatim and the pairs group per live server into `pg_wire_proxy` maps
 * ({@link pgForkServers}; the launch routes each server's wire through its own proxy). SQLite (exactly one pair): a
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
      const servers = pgForkServers(input.pairs)
      if (servers === null) return REFUSED_UNREWRITABLE
      const { env, extraEnv } = input
      return { kind: 'pg_wire_proxy', env: { ...env }, extraEnv: { ...extraEnv }, servers }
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

/** Index-aligned `(live_i, fork_i)` pairs of one universe tuple, or null when the tuple shapes differ. */
export function forkDbPairs(
  live: LabUniverseMembers,
  forks: LabUniverseMembers,
): readonly [LabForkDbPair, ...LabForkDbPair[]] | null {
  if (live.length !== forks.length) return null
  const [liveHead, ...liveRest] = live
  const [forkHead, ...forkRest] = forks
  const rest: LabForkDbPair[] = []
  for (const [at, conn] of liveRest.entries()) {
    const fork = forkRest[at]
    if (fork === undefined) return null
    rest.push({ live: conn, fork })
  }
  return [{ live: liveHead, fork: forkHead }, ...rest]
}

export type LabForkDbSelection =
  | { readonly kind: 'selected'; readonly live: LabUniverseMembers }
  | { readonly kind: 'unavailable'; readonly reason: 'no_lab_db' | 'db_connections_ambiguous' }

/**
 * The live DBs a fork redirects: a single discovered DB, else every discovered DB when all are Postgres (each server's
 * wire proxy routes whichever database a client names to its fork, so no env value is ever read to choose). A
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
 * The env and mounts one fork primary launches with (the live mounts, or the per-fork volume swapped in), and its
 * `<alias>:<ipv4>` `/etc/hosts` pins (each live Postgres name -> its per-fork wire proxy).
 */
export interface LabForkRunInput {
  readonly env: Record<string, string>
  readonly extraEnv: Record<string, string>
  readonly mountArgs: readonly string[]
  readonly addHosts: readonly string[]
}

/**
 * The fork primary's `docker run` argv: the live launch under `containerName`, unaliased, labelled `role=fork`, with
 * every `--add-host` pin.
 */
export function buildLabForkRunArgs(
  template: Pick<LabForkTemplate, 'runArgs'>,
  containerName: string,
  launch: LabForkRunInput,
): string[] {
  const argv = buildLabContainerRunArgs({
    ...template.runArgs,
    containerName,
    env: launch.env,
    extraEnv: launch.extraEnv,
    mountArgs: [...launch.mountArgs],
    networkAliases: [],
    networkIdentity: { kind: 'fork_unaliased' },
  })
  const [verb, detach, ...rest] = argv
  const pins = launch.addHosts.flatMap(entry => ['--add-host', entry])
  return [verb, detach, '--label', `${LAB_LABELS.role}=fork`, ...pins, ...rest]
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

/** The run's candidate live DBs, or the sibling-listing gaps that make the candidate set unattestable. */
export type LabForkLiveDbDiscovery =
  | { readonly kind: 'discovered'; readonly conns: readonly DbConnection[] }
  | { readonly kind: 'gaps'; readonly gaps: readonly string[] }

/**
 * A fork's candidate live DBs in `scope`: a booted run's own lab DBs (`kovo_lab`: every container stamped
 * `dev.kovo.run=<runId>`) or an attached stack's (`attach_origin`), each Postgres server expanded to its sibling
 * databases (`expandPostgresSiblingDatabases`); any listing gap fails closed.
 */
export async function discoverLabForkLiveDbs(
  exec: DbPlantExecutor,
  scope: KovoLabDbScope,
  signal: AbortSignal,
): Promise<LabForkLiveDbDiscovery> {
  const conns = await discoverKovoLabDbConnections(exec, scope, signal)
  const expanded = await expandPostgresSiblingDatabases(conns, exec, signal)
  return expanded.gaps.length > 0
    ? { kind: 'gaps', gaps: expanded.gaps }
    : { kind: 'discovered', conns: expanded.conns }
}

type UniverseStart =
  | { readonly kind: 'ready'; readonly live: LabUniverseMembers }
  | { readonly kind: 'unavailable'; readonly reason: LabForkUnavailableReason }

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

/** `promise`, or `signal`'s reason as soon as the caller aborts (the shared work itself keeps running). */
export function untilAborted<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(signal.reason as unknown)
  return new Promise<T>((resolve, reject) => {
    const onAbort = (): void => reject(signal.reason as unknown)
    signal.addEventListener('abort', onAbort, { once: true })
    promise.then(
      value => {
        signal.removeEventListener('abort', onAbort)
        resolve(value)
      },
      (error: unknown) => {
        signal.removeEventListener('abort', onAbort)
        reject(error as Error)
      },
    )
  })
}

export interface LabForkRouterDeps {
  readonly docker: DockerRunner
  readonly exec: DbPlantExecutor
  /** The run's candidate live DBs (live: {@link discoverLabForkLiveDbs}). */
  readonly discover: (runId: string, signal: AbortSignal) => Promise<LabForkLiveDbDiscovery>
  /** Clones the primary's data volume for a volume-backed SQLite fork (live: `LabRunner.primaryVolumes`). */
  readonly volumes: Pick<LabPrimaryVolumePort, 'clone'>
  readonly supervisor: ContainerSupervisor
  readonly universe: Pick<LabUniversePort, 'start' | 'checkout'>
  readonly templateFor: (runId: string) => LabForkTemplate | undefined
  /** The run's host-known fronts of a live Postgres server (its `kovo-db-tap`), by the server's attested names. */
  readonly dbFronts: (runId: string) => PgServerFronts
  /** The per-fork Postgres wire proxy sidecar's image. */
  readonly pgProxyImage: PgWireProxyImage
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
    throwAll(
      settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : [])),
      `lab fork teardown of run ${runId} failed`,
    )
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

  async #startUniverse(runId: string, signal: AbortSignal): Promise<UniverseStart> {
    const { exec, universe } = this.#deps
    const discovery = await this.#deps.discover(runId, signal)
    if (discovery.kind === 'gaps')
      return { kind: 'unavailable', reason: 'db_sibling_discovery_gap' }
    if (this.#deps.templateFor(runId) === undefined)
      return { kind: 'unavailable', reason: 'no_lab_target' }
    const selected = selectForkDbConnections(discovery.conns)
    if (selected.kind === 'unavailable') return selected
    const { live } = selected
    const outcome = await universe.start(runId, live, exec, signal)
    return outcome.kind === 'warm'
      ? { kind: 'ready', live }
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
    const checkout = this.#deps.universe.checkout(runId)
    if (checkout.kind === 'unsupported') return { kind: 'unavailable', reason: checkout.reason }
    const pairs = forkDbPairs(started.live, checkout.handle.connections)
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
    // A booted lab primary is never host-staged, so `exact_file_mount` cannot arise here: refuse it all the same.
    if (rewrite.kind === 'refused' || rewrite.kind === 'exact_file_mount') {
      await checkout.handle.dispose()
      return {
        kind: 'unavailable',
        reason: rewrite.kind === 'refused' ? rewrite.reason : 'db_env_unrewritable',
      }
    }
    const launchSignal = AbortSignal.any([signal, run.lifetime.signal])
    const planned = await planPgForkRoutes({
      rewrite,
      exec: this.#deps.exec,
      networkName: template.runArgs.networkName,
      fronts: this.#deps.dbFronts(runId),
      signal: launchSignal,
      drop: () => checkout.handle.dispose(),
    })
    if (planned.kind === 'refused') return { kind: 'unavailable', reason: planned.reason }
    const launch = { rewrite, routes: planned.routes }
    const fork = await this.#launch(runId, run, template, checkout.handle, launch, launchSignal)
    if (this.#runs.get(runId) !== run) {
      await fork.dispose()
      return { kind: 'unavailable', reason: 'run_disposed' }
    }
    run.forks.set(fork.forkId, fork)
    return { kind: 'forked', fork }
  }

  async #launch(
    runId: string,
    run: ForkRun,
    template: LabForkTemplate,
    handle: LabUniverseForkHandle,
    launch: {
      readonly rewrite: Exclude<LabForkDbEnvLaunch, { kind: 'exact_file_mount' }>
      readonly routes: readonly PgForkRoute[]
    },
    signal: AbortSignal,
  ): Promise<LabForkUniverse> {
    const { docker, supervisor, volumes } = this.#deps
    const { rewrite } = launch
    const { forkId } = handle
    const containerName = `kovo-lab-fork-${randomBytes(6).toString('hex')}`
    let named = false
    /** Started wire proxy sidecars (each named write-ahead by its start; reaped once the fork container is gone). */
    const proxies: string[] = []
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
        let containerGone = !named
        if (named)
          await step(async () => {
            await reapLabLaunchContainers(supervisor, undefined, runId, [containerName])
            containerGone = true
          })
        // A wire proxy is reaped only once its fork is gone; a retained one stays named for `recoverAll`.
        if (containerGone) await step(() => stopPgForkProxies(supervisor, runId, proxies))
        if (forkVolume) {
          const volume = forkVolume
          await step(() => removeForkVolume(docker, volume, TEARDOWN_SIGNAL))
        }
        await step(() => handle.dispose())
        run.forks.delete(forkId)
        throwAll(failures, `lab fork ${forkId} teardown failed`)
      })())
    try {
      let mountArgs: readonly string[] = template.runArgs.mountArgs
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
      const addHosts = await startPgForkProxies(
        docker,
        supervisor,
        {
          runId,
          forkContainerName: containerName,
          networkName: template.runArgs.networkName,
          routes: launch.routes,
          proxyImage: this.#deps.pgProxyImage,
          signal,
        },
        proxies,
      )
      const argv = buildLabForkRunArgs(template, containerName, { ...rewrite, mountArgs, addHosts })
      writeAheadForkContainer(supervisor, runId, containerName)
      named = true
      await docker(argv, signal)
      writeLabForkTarget(template.proxyDir, forkId, containerName, template.internalPort)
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
        backend: handle.backend,
        origin,
        containerName,
        connections: handle.connections,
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
