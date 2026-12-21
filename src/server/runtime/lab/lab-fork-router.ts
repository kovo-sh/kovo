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

export type LabForkUnavailableReason =
  | LabUniverseUnsupportedReason
  | LabForkDbEnvRefusal
  | 'no_lab_target'
  | 'no_lab_db'
  | 'db_connections_ambiguous'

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
  | { readonly kind: 'refused'; readonly reason: LabForkDbEnvRefusal }

/**
 * Redirect the primary's env from the `live` DB to its `fork`. Postgres: every `postgres:` / `postgresql:` URL whose
 * database is the live one, and every value that IS the live database name, now names the fork database. SQLite: the
 * fork file is only reachable when the live file lives in the primary itself on a named-volume data dir the fork
 * container mounts too; every occurrence of the live file path names the fork file. Zero rewrites: refused.
 */
export function rewriteForkDbEnv(input: {
  readonly env: Readonly<Record<string, string>>
  readonly extraEnv: Readonly<Record<string, string>>
  readonly live: DbConnection
  readonly fork: DbConnection
  readonly primaryData: LabPrimaryData
  readonly primaryContainer: { readonly name: string; readonly id: string }
}): LabForkDbEnvRewrite {
  const { live, fork } = input
  let rewrite: (value: string) => string
  switch (live.engine) {
    case 'mysql':
    case 'mariadb':
      return { kind: 'refused', reason: 'db_env_unrewritable' }
    case 'postgres': {
      if (fork.engine !== 'postgres') return { kind: 'refused', reason: 'db_env_unrewritable' }
      const target = fork.database
      rewrite = value => {
        if (value === live.database) return target
        if (!URL.canParse(value)) return value
        const url = new URL(value)
        if (url.protocol !== 'postgres:' && url.protocol !== 'postgresql:') return value
        if (decodeURIComponent(url.pathname.slice(1)) !== live.database) return value
        url.pathname = `/${encodeURIComponent(target)}`
        return url.toString()
      }
      break
    }
    case 'sqlite': {
      if (fork.engine !== 'sqlite') return { kind: 'refused', reason: 'db_env_unrewritable' }
      const { name, id } = input.primaryContainer
      const data = input.primaryData
      const inPrimary = live.container === name || live.container === id
      const shared =
        data.kind === 'volume' && posix.dirname(fork.file) === posix.normalize(data.dataDir)
      if (!inPrimary || !shared) return { kind: 'refused', reason: 'sqlite_tmpfs_unshareable' }
      rewrite = value => value.replaceAll(live.file, fork.file)
      break
    }
    default:
      return assertNever(live)
  }
  const keys: string[] = []
  const apply = (map: Readonly<Record<string, string>>): Record<string, string> =>
    Object.fromEntries(
      Object.entries(map).map(([key, value]) => {
        const next = rewrite(value)
        if (next !== value) keys.push(key)
        return [key, next]
      }),
    )
  const env = apply(input.env)
  const extraEnv = apply(input.extraEnv)
  if (keys.length === 0) return { kind: 'refused', reason: 'db_env_unrewritable' }
  return { kind: 'rewritten', env, extraEnv, keys }
}

/** The fork primary's `docker run` argv: the live launch under `containerName`, unaliased, labelled `role=fork`. */
export function buildLabForkRunArgs(
  template: Pick<LabForkTemplate, 'runArgs'>,
  containerName: string,
  rewrite: Extract<LabForkDbEnvRewrite, { kind: 'rewritten' }>,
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
  | { readonly kind: 'ready'; readonly live: DbConnection }
  | { readonly kind: 'unavailable'; readonly reason: LabForkUnavailableReason }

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
  readonly #starts = new Map<string, Promise<UniverseStart>>()
  readonly #forks = new Map<string, Map<string, LabForkUniverse>>()

  constructor(deps: LabForkRouterDeps) {
    this.#deps = deps
  }

  portFor(runId: string): LabForkPort {
    return { fork: signal => this.#fork(runId, signal) }
  }

  async disposeRun(runId: string): Promise<void> {
    const forks = [...(this.#forks.get(runId)?.values() ?? [])]
    this.#starts.delete(runId)
    const settled = await Promise.allSettled(forks.map(fork => fork.dispose()))
    this.#forks.delete(runId)
    throwAll(
      settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : [])),
      `lab fork teardown of run ${runId} failed`,
    )
  }

  async disposeAll(): Promise<void> {
    const runIds = new Set([...this.#forks.keys(), ...this.#starts.keys()])
    const settled = await Promise.allSettled([...runIds].map(runId => this.disposeRun(runId)))
    throwAll(
      settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : [])),
      'lab fork disposeAll failed',
    )
  }

  #ensureStarted(runId: string, signal: AbortSignal): Promise<UniverseStart> {
    let started = this.#starts.get(runId)
    if (started === undefined) {
      started = this.#startUniverse(runId, signal)
      this.#starts.set(runId, started)
      started.catch(() => {
        if (this.#starts.get(runId) === started) this.#starts.delete(runId)
      })
    }
    return started
  }

  async #startUniverse(runId: string, signal: AbortSignal): Promise<UniverseStart> {
    const { exec, universe } = this.#deps
    const conns = await this.#deps.discover(runId, signal)
    const [live] = conns
    if (live === undefined) return { kind: 'unavailable', reason: 'no_lab_db' }
    if (conns.length > 1) return { kind: 'unavailable', reason: 'db_connections_ambiguous' }
    const outcome = await universe.start(runId, live, exec, signal)
    return outcome.kind === 'warm'
      ? { kind: 'ready', live }
      : { kind: 'unavailable', reason: outcome.reason }
  }

  async #fork(runId: string, signal: AbortSignal): Promise<LabForkOutcome> {
    if (this.#deps.templateFor(runId) === undefined)
      return { kind: 'unavailable', reason: 'no_lab_target' }
    const started = await this.#ensureStarted(runId, signal)
    if (started.kind === 'unavailable') return started
    // Read after the (possibly long) universe start: a patch swap meanwhile retargets the template.
    const template = this.#deps.templateFor(runId)
    if (template === undefined) return { kind: 'unavailable', reason: 'no_lab_target' }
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
    if (rewrite.kind === 'refused') {
      await checkout.handle.dispose()
      return { kind: 'unavailable', reason: rewrite.reason }
    }
    const fork = await this.#launch(runId, template, checkout.handle, rewrite, signal)
    const forks = this.#forks.get(runId) ?? new Map<string, LabForkUniverse>()
    forks.set(fork.forkId, fork)
    this.#forks.set(runId, forks)
    return { kind: 'forked', fork }
  }

  async #launch(
    runId: string,
    template: LabForkTemplate,
    handle: LabUniverseForkHandle,
    rewrite: Extract<LabForkDbEnvRewrite, { kind: 'rewritten' }>,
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
        this.#forks.get(runId)?.delete(forkId)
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
