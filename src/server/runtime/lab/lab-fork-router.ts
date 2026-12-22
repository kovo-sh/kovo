/**
 * Live fork-universe router (`layer: runtime`, sandbox-lab only): an isolated copy of a booted lab's primary,
 * running against one checked-out DB universe fork (`lab-universe-pool.ts`) and reachable over its own host loopback
 * origin, while the live run's primary, DB and proxy target stay untouched.
 *
 *   - Universe: the first `fork` of a run discovers the run's own lab DB (`kovo_lab` scope, `dev.kovo.run` label) and
 *     starts its warm pool (`LabUniversePort.start`), so `S_0` is frozen after boot AND after any seed adoption. No
 *     DB, several candidate DBs, or an unforkable engine (`mysql` / `mariadb`) is a typed `unavailable` outcome.
 *   - DB redirection fails closed: the fork primary's env is rewritten from the live DB to the fork
 *     ({@link rewriteForkDbEnv}); an env that never names the live DB is `db_env_unrewritable`, and a SQLite file
 *     outside a named-volume data dir of the primary itself is `sqlite_tmpfs_unshareable`.
 *   - Container: the primary's own launch input (already-built image, non-root `--user`, `--cap-drop ALL`,
 *     `no-new-privileges`, `--read-only`, the run's `--internal` network) under a fresh name with NO live service
 *     alias, labelled `dev.kovo.role=fork`, named in the run's write-ahead record before `docker run`.
 *   - Routing: the host writes `fork-<forkId>.target` (`<container>:<port>`) into the run's proxy dir and binds a
 *     loopback forwarder that prefixes every connection with `FORK <forkId>\n`; the proxy's `fork.sock` resolves the
 *     id only from that file. N forks run concurrently; no engine port is ever published.
 *   - Teardown (a fork's `dispose`, `disposeRun`, `disposeAll`, and every failed launch) closes the forwarder, removes
 *     the target file, reaps the container and drops the DB fork, rejecting with every failure.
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
import type { LabPrimaryData } from './lab-runner-base.ts'
import { reapLabLaunchContainers } from './lab-runner-launch.ts'
import type {
  LabUniverseForkBackend,
  LabUniverseForkHandle,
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
  readonly connection: DbConnection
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
  | { readonly kind: 'refused'; readonly reason: LabForkDbEnvRefusal }

/** A rewrite the fork can launch with. */
export type LabForkDbEnvLaunch = Exclude<LabForkDbEnvRewrite, { readonly kind: 'refused' }>

/** One libpq conninfo `keyword=value` pair; `[start, end)` is the raw (possibly quoted) value span. */
interface LibpqPair {
  readonly key: string
  readonly value: string
  readonly start: number
  readonly end: number
}

const isConninfoSpace = (c: string | undefined): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f' || c === '\v'

/**
 * A libpq key-value conninfo (`host=db dbname='app' user=app`: whitespace-separated, single-quoted values with `\`
 * escapes), or null when `text` is not one or names neither the libpq `dbname` nor `user` keyword.
 */
function parseLibpqConninfo(text: string): LibpqPair[] | null {
  const pairs: LibpqPair[] = []
  let i = 0
  for (;;) {
    while (isConninfoSpace(text[i])) i++
    if (i >= text.length) break
    let key = ''
    while (i < text.length && text[i] !== '=' && !isConninfoSpace(text[i])) key += text[i++]
    while (isConninfoSpace(text[i])) i++
    if (key === '' || text[i] !== '=') return null
    i++
    while (isConninfoSpace(text[i])) i++
    const start = i
    let value = ''
    const quoted = text[i] === "'"
    if (quoted) i++
    for (;;) {
      const c = text[i]
      if (c === undefined) {
        if (quoted) return null
        break
      }
      if (quoted ? c === "'" : isConninfoSpace(c)) {
        if (quoted) i++
        break
      }
      if (c === '\\') {
        const escaped = text[i + 1]
        if (escaped === undefined) return null
        value += escaped
        i += 2
      } else {
        value += c
        i++
      }
    }
    pairs.push({ key, value, start, end: i })
  }
  return pairs.some(p => p.key === 'dbname' || p.key === 'user') ? pairs : null
}

const quoteConninfo = (value: string): string =>
  value !== '' && ![...value].some(c => c === "'" || c === '\\' || isConninfoSpace(c))
    ? value
    : `'${value.replaceAll('\\', '\\\\').replaceAll("'", "\\'")}'`

const decodeOrNull = (text: string): string | null => {
  try {
    return decodeURIComponent(text)
  } catch {
    return null // a malformed `%` escape: the component cannot be attested, so it fails closed below
  }
}

/** A `postgres:` / `postgresql:` URL, optionally JDBC-prefixed (`jdbc:postgresql://db:5432/app`). */
function parsePostgresUrl(value: string): { readonly prefix: string; readonly url: URL } | null {
  const prefix = value.startsWith('jdbc:') ? 'jdbc:' : ''
  const rest = value.slice(prefix.length)
  if (!URL.canParse(rest)) return null
  const url = new URL(rest)
  return url.protocol === 'postgres:' || url.protocol === 'postgresql:' ? { prefix, url } : null
}

/**
 * Every database a postgres URL can select: the path (hierarchical `/app` or JDBC opaque `app`), the libpq `dbname`
 * query parameter, and, when both are absent, the libpq default: the user name, from the authority or a libpq `user`
 * query parameter (either may win, so both are candidates). `null` = undecodable.
 */
function postgresUrlDatabases(url: URL): readonly (string | null)[] {
  const path = decodeOrNull(url.pathname.startsWith('/') ? url.pathname.slice(1) : url.pathname)
  const params = url.searchParams.getAll('dbname')
  if (path !== '' || params.length > 0) return [path, ...params]
  return [decodeOrNull(url.username), ...url.searchParams.getAll('user')]
}

/** The libpq conninfo's selected databases: every `dbname`, or the libpq default (`user`) without one. */
function conninfoDatabases(pairs: readonly LibpqPair[]): readonly string[] {
  const named = pairs.filter(p => p.key === 'dbname').map(p => p.value)
  return named.length > 0 ? named : pairs.filter(p => p.key === 'user').map(p => p.value)
}

/** Separators of URL / DSN syntax: a token between two of them is one connection component. */
const DSN_SEPARATORS = '/;=&?:@,\'" \t\n\r'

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

/**
 * Env slots whose meaning is fixed by spec: the libpq env vars (`PGDATABASE` / `PGUSER` / `PGPASSWORD`) and the
 * official postgres image's init vars (`POSTGRES_DB` / `POSTGRES_USER` / `POSTGRES_PASSWORD`).
 */
const POSTGRES_ENV_SLOTS: ReadonlyMap<string, 'database' | 'credential'> = new Map([
  ['PGDATABASE', 'database'],
  ['POSTGRES_DB', 'database'],
  ['PGUSER', 'credential'],
  ['PGPASSWORD', 'credential'],
  ['POSTGRES_USER', 'credential'],
  ['POSTGRES_PASSWORD', 'credential'],
])

type PostgresEnvValue =
  | { readonly kind: 'unchanged' }
  | { readonly kind: 'rewritten'; readonly value: string }
  | { readonly kind: 'refused' }

/**
 * One env value against the live postgres database: postgres / JDBC URLs and libpq conninfo strings are rewritten
 * component-exactly (credentials untouched); a bare value equal to the live name is rewritten only when it cannot
 * also be the live user / password (spec-exact env slots disambiguate: see {@link POSTGRES_ENV_SLOTS}), else refused;
 * any other value still carrying the live name as a URL / DSN component (an unrecognized DSN scheme) is refused.
 */
function rewritePostgresEnvValue(
  key: string,
  value: string,
  live: Pick<Extract<DbConnection, { readonly user: string }>, 'database' | 'user' | 'auth'>,
  target: string,
): PostgresEnvValue {
  const db = live.database
  const parsedUrl = parsePostgresUrl(value)
  if (parsedUrl !== null) {
    const { prefix, url } = parsedUrl
    const databases = postgresUrlDatabases(url)
    if (databases.includes(null)) return { kind: 'refused' }
    if (!databases.includes(db)) return { kind: 'unchanged' }
    const params = url.searchParams.getAll('dbname')
    if (params.includes(db)) {
      url.searchParams.delete('dbname')
      for (const param of params) url.searchParams.append('dbname', param === db ? target : param)
    }
    // JDBC's opaque `jdbc:postgresql:app` has no settable path: it is rebuilt around the fork name.
    const base =
      url.host !== '' || url.pathname.startsWith('/')
        ? ((url.pathname = `/${encodeURIComponent(target)}`), url.toString())
        : `${url.protocol}${encodeURIComponent(target)}${url.search}${url.hash}`
    const next = `${prefix}${base}`
    const reparsed = parsePostgresUrl(next)
    return reparsed !== null && !postgresUrlDatabases(reparsed.url).includes(db)
      ? { kind: 'rewritten', value: next }
      : { kind: 'refused' }
  }
  const pairs = parseLibpqConninfo(value)
  if (pairs !== null) {
    if (!conninfoDatabases(pairs).includes(db)) return { kind: 'unchanged' }
    const named = pairs.filter(p => p.key === 'dbname')
    let next = value
    if (named.length === 0) next = `${value.trimEnd()} dbname=${quoteConninfo(target)}`
    for (const pair of named.toReversed())
      if (pair.value === db)
        next = `${next.slice(0, pair.start)}${quoteConninfo(target)}${next.slice(pair.end)}`
    const reparsed = parseLibpqConninfo(next)
    return reparsed !== null && !conninfoDatabases(reparsed).includes(db)
      ? { kind: 'rewritten', value: next }
      : { kind: 'refused' }
  }
  if (value === db) {
    switch (POSTGRES_ENV_SLOTS.get(key)) {
      case 'database':
        return { kind: 'rewritten', value: target }
      case 'credential':
        return { kind: 'unchanged' }
      case undefined:
        break
    }
    const credential = live.auth.kind === 'password_env' ? live.auth.password : null
    return db === live.user || db === credential
      ? { kind: 'refused' }
      : { kind: 'rewritten', value: target }
  }
  return carriesComponent(value, db) ? { kind: 'refused' } : { kind: 'unchanged' }
}

/**
 * Redirect the primary's env from the `live` DB to its `fork`, failing closed whenever any env value could still
 * reach the live DB. Postgres: see {@link rewritePostgresEnvValue}. SQLite: the fork file is only reachable when the
 * live file lives in the primary itself on a named-volume data dir the fork container mounts too (or, attach mode, its
 * snapshot was streamed to a host dir the fork bind-mounts: {@link LabForkSqliteHostStaged}); every occurrence of
 * the live file path names the fork file, and a value still naming the live file (e.g. a relative path) is refused.
 * Zero rewrites: refused.
 */
export function rewriteForkDbEnv(input: {
  readonly env: Readonly<Record<string, string>>
  readonly extraEnv: Readonly<Record<string, string>>
  readonly live: DbConnection
  readonly fork: DbConnection
  readonly primaryData: LabPrimaryData | LabForkSqliteHostStaged
  readonly primaryContainer: { readonly name: string; readonly id: string }
}): LabForkDbEnvRewrite {
  const { live, fork } = input
  let rewrite: (key: string, value: string) => PostgresEnvValue
  switch (live.engine) {
    case 'mysql':
    case 'mariadb':
      return { kind: 'refused', reason: 'db_env_unrewritable' }
    case 'postgres': {
      if (fork.engine !== 'postgres') return { kind: 'refused', reason: 'db_env_unrewritable' }
      rewrite = (key, value) => rewritePostgresEnvValue(key, value, live, fork.database)
      break
    }
    case 'sqlite': {
      if (fork.engine !== 'sqlite') return { kind: 'refused', reason: 'db_env_unrewritable' }
      const { name, id } = input.primaryContainer
      const data = input.primaryData
      const inPrimary = live.container === name || live.container === id
      const forkDir = posix.dirname(fork.file)
      const shared =
        (data.kind === 'volume' && forkDir === posix.normalize(data.dataDir)) ||
        (data.kind === 'host_staged' && forkDir === data.mountDir)
      if (!inPrimary || !shared) return { kind: 'refused', reason: 'sqlite_tmpfs_unshareable' }
      const liveName = posix.basename(live.file)
      rewrite = (_key, value) => {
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
        const next = rewrite(key, value)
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
  if (refused) return { kind: 'refused', reason: 'db_env_unrewritable' }
  if (keys.length > 0) return { kind: 'rewritten', env, extraEnv, keys }
  // No env value names the live DB: only a host-staged SQLite file whose directory is the fork's own can still be
  // redirected (bind-mounted at the exact live path); anything else could leave the fork on the live DB.
  const data = input.primaryData
  if (
    live.engine === 'sqlite' &&
    data.kind === 'host_staged' &&
    data.liveDir === 'fork_private' &&
    posix.isAbsolute(live.file) &&
    posix.normalize(live.file) === live.file &&
    posix.dirname(live.file) !== live.file &&
    // One `--mount` CSV field: a `,` or `"` in the target cannot ride it verbatim.
    !live.file.includes(',') &&
    !live.file.includes('"')
  )
    return { kind: 'exact_file_mount', env, extraEnv, targetFile: live.file }
  return { kind: 'refused', reason: 'db_env_unrewritable' }
}

/** Whether `env` names `conn` at all: any value the rewrite would touch (or refuse) reaches that live DB. */
function envReachesPostgres(
  env: Readonly<Record<string, string>>,
  conn: Exclude<DbConnection, { readonly engine: 'sqlite' }>,
): boolean {
  // A synthetic target no env value can carry: only whether a value is touched matters, never the rewritten text.
  const target = `${conn.database}_kovo_fork_dry_run`
  return Object.entries(env).some(
    ([key, value]) => rewritePostgresEnvValue(key, value, conn, target).kind !== 'unchanged',
  )
}

export type LabPrimaryDbSelection =
  | { readonly kind: 'selected'; readonly live: DbConnection }
  | { readonly kind: 'unavailable'; readonly reason: 'no_lab_db' | 'db_connections_ambiguous' }

/**
 * The ONE live DB a fork redirects. A single discovered DB is it. Several are narrowed only when every one is
 * Postgres and exactly one is reached by the primary's env (dry-running the env rewrite per DB, by its spec-exact
 * URL / conninfo / env-slot database components): the others are then provably unnamed by the env, so redirecting
 * the selected one leaves no env value reaching any other discovered live DB. Zero or several reached, or any
 * non-Postgres DB among several (a code-configured SQLite file is reachable without any env value): ambiguous.
 */
export function selectPrimaryDbConnection(
  conns: readonly DbConnection[],
  env: Readonly<Record<string, string>>,
  extraEnv: Readonly<Record<string, string>>,
): LabPrimaryDbSelection {
  const [first] = conns
  if (first === undefined) return { kind: 'unavailable', reason: 'no_lab_db' }
  if (conns.length === 1) return { kind: 'selected', live: first }
  const reached: DbConnection[] = []
  for (const conn of conns) {
    if (conn.engine !== 'postgres')
      return { kind: 'unavailable', reason: 'db_connections_ambiguous' }
    if (envReachesPostgres(env, conn) || envReachesPostgres(extraEnv, conn)) reached.push(conn)
  }
  const [only] = reached
  return reached.length === 1 && only !== undefined
    ? { kind: 'selected', live: only }
    : { kind: 'unavailable', reason: 'db_connections_ambiguous' }
}

/** The fork primary's `docker run` argv: the live launch under `containerName`, unaliased, labelled `role=fork`. */
export function buildLabForkRunArgs(
  template: Pick<LabForkTemplate, 'runArgs'>,
  containerName: string,
  rewrite: Extract<LabForkDbEnvLaunch, { kind: 'rewritten' }>,
): string[] {
  const argv = buildLabContainerRunArgs({
    ...template.runArgs,
    containerName,
    env: rewrite.env,
    extraEnv: rewrite.extraEnv,
    networkAliases: [],
    networkIdentity: { kind: 'fork_unaliased' },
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

/** The run's own lab DBs: every container stamped `dev.kovo.run=<runId>` (`kovo_lab` discovery scope). */
export function discoverLabForkLiveDbs(
  exec: DbPlantExecutor,
  runId: string,
  signal: AbortSignal,
): Promise<readonly DbConnection[]> {
  return discoverKovoLabDbConnections(exec, { kind: 'kovo_lab', runId }, signal)
}

type UniverseStart =
  | {
      readonly kind: 'ready'
      readonly live: DbConnection
      /** Every discovered live DB: each fork re-selects `live` against the (possibly patch-swapped) template env. */
      readonly conns: readonly DbConnection[]
    }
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
  readonly discover: (runId: string, signal: AbortSignal) => Promise<readonly DbConnection[]>
  readonly supervisor: ContainerSupervisor
  readonly universe: Pick<LabUniversePort, 'start' | 'checkout'>
  readonly templateFor: (runId: string) => LabForkTemplate | undefined
}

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
    const conns = await this.#deps.discover(runId, signal)
    const template = this.#deps.templateFor(runId)
    if (template === undefined) return { kind: 'unavailable', reason: 'no_lab_target' }
    const selected = selectPrimaryDbConnection(
      conns,
      template.runArgs.env,
      template.runArgs.extraEnv,
    )
    if (selected.kind === 'unavailable') return selected
    const { live } = selected
    const outcome = await universe.start(runId, live, exec, signal)
    return outcome.kind === 'warm'
      ? { kind: 'ready', live, conns }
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
    const { env, extraEnv } = template.runArgs
    const reselected = selectPrimaryDbConnection(started.conns, env, extraEnv)
    if (reselected.kind === 'unavailable') return reselected
    if (reselected.live !== started.live)
      return { kind: 'unavailable', reason: 'db_connections_ambiguous' }
    const checkout = this.#deps.universe.checkout(runId)
    if (checkout.kind === 'unsupported') return { kind: 'unavailable', reason: checkout.reason }
    const rewrite = rewriteForkDbEnv({
      env: template.runArgs.env,
      extraEnv: template.runArgs.extraEnv,
      live: started.live,
      fork: checkout.handle.connection,
      primaryData: template.primaryData,
      primaryContainer: template.primaryContainer,
    })
    // A booted lab primary is never host-staged, so `exact_file_mount` cannot arise here: refuse it all the same.
    if (rewrite.kind !== 'rewritten') {
      await checkout.handle.dispose()
      return {
        kind: 'unavailable',
        reason: rewrite.kind === 'refused' ? rewrite.reason : 'db_env_unrewritable',
      }
    }
    const launchSignal = AbortSignal.any([signal, run.lifetime.signal])
    const fork = await this.#launch(runId, run, template, checkout.handle, rewrite, launchSignal)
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
    rewrite: Extract<LabForkDbEnvLaunch, { kind: 'rewritten' }>,
    signal: AbortSignal,
  ): Promise<LabForkUniverse> {
    const { docker, supervisor } = this.#deps
    const { forkId } = handle
    const containerName = `kovo-lab-fork-${randomBytes(6).toString('hex')}`
    let named = false
    let forwarder: TcpServer | undefined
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
        if (named)
          await step(() => reapLabLaunchContainers(supervisor, undefined, runId, [containerName]))
        await step(() => handle.dispose())
        run.forks.delete(forkId)
        throwAll(failures, `lab fork ${forkId} teardown failed`)
      })())
    try {
      const argv = buildLabForkRunArgs(template, containerName, rewrite)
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
        connection: handle.connection,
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
