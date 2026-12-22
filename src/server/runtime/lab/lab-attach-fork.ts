/**
 * Fork universes for an ATTACHED target (`--local-lab --origin <url>`, `layer: runtime`, sandbox-lab only): the run
 * never booted the stack, so there is no lab proxy, launch profile or supervised run to clone. The fork template is
 * read from the running stack itself instead, through the SAME attach discovery the DB snapshot and the target log
 * reader use (`resolveAttachContainersByOrigin`, `discoverKovoLabDbConnections({ kind: 'attach_origin' })`).
 *
 *   - Template: one `inspect` of the container publishing the origin's port: image id, env, entrypoint / cmd, workdir,
 *     volume / bind mounts, compose networks and the container port behind the origin. The primary's user is resolved
 *     to a numeric `uid:gid` (`Config.User`, else `exec id -u` / `id -g`); a root primary forks as the unprivileged
 *     lab user, which cannot share a root-owned SQLite file (`sqlite_root_owned`).
 *   - DB: the attached stack's ONE live DB freezes into the shared universe pool (`LabUniversePort`): Postgres forks
 *     `CREATE DATABASE ... TEMPLATE` on the attached DB container, SQLite `VACUUM INTO` a sibling file on the primary's
 *     named data volume, or (a tmpfs / bind / rootfs data dir of the primary itself) a sibling snapshot streamed out
 *     over `exec base64` into a private `<stateDir>/attach-sqlite-forks/<forkId>` host dir the fork bind-mounts at
 *     `/kovo-sqlite-fork` (`lab-attach-sqlite-stage.ts`); a foreign SQLite container stays `sqlite_tmpfs_unshareable`.
 *     MySQL / MariaDB are `engine_unforkable` (never a live-DB fallback). Only the DB env is
 *     rewritten ({@link rewriteForkDbEnv}), failing closed on any value that could still reach the live DB.
 *   - Container: `--cap-drop ALL`, `no-new-privileges`, a non-root numeric `--user`, the stack's own compose network
 *     (never `host`; no live alias), `--publish 127.0.0.1:0:<port>` (an ephemeral loopback host port), zero compose
 *     labels, every argv admitted by `assertSandboxRuleArgv` (a primary's `docker.sock` bind is refused, never copied).
 *     Each fork container is named in a supervisor write-ahead record (network `''`: the operator network is never
 *     removed) before `docker run`, so `ContainerSupervisor.recoverAll` reaps it after a crash.
 *   - Teardown (a fork's `dispose`, `disposeRun`, `disposeAll`, a failed launch) reaps the container through the
 *     supervisor, drops the DB fork, and `disposeRun` drops the run's universe (`S_0` + standby) too.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { waitForHealthCheck, DEFAULT_UNPRIVILEGED_LAB_USER } from '../../lab-proxy.ts'
import {
  readLabRunRecord,
  removeLabRunRecord,
  writeLabRunRecord,
} from '../sandbox/container-supervisor.ts'
import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { discoverKovoLabDbConnections } from './lab-db-scope-kovo.ts'
import { rewriteForkDbEnv, selectForkDbConnections, untilAborted } from './lab-fork-router.ts'
import type {
  LabForkDbEnvLaunch,
  LabForkOutcome,
  LabForkPort,
  LabForkUnavailableReason,
  LabForkUniverse,
} from './lab-fork-router.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import type { LabPrimaryData } from './lab-runner-base.ts'
import type { LabUniverseForkHandle, LabUniversePort } from './lab-runner-types.ts'
import {
  ATTACH_SQLITE_FORK_MOUNT,
  attachSqliteForkDir,
  attachSqliteForkFile,
  removeAttachSqliteFork,
  stageAttachSqliteFork,
} from './lab-attach-sqlite-stage.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { isAttachableOrigin, resolveAttachContainersByOrigin } from './target-log-reader.ts'

/** The env launches an attach fork admits (it never clones a booted primary's data volume). */
type AttachForkDbEnvLaunch = Exclude<LabForkDbEnvLaunch, { readonly kind: 'exact_volume_clone' }>

/**
 * Which stack a run's fork / physical-sensor bindings target: the lab this runner booted or adopted for it (`lab`), or
 * a running loopback target attached by `--origin` (`attach_origin`). A booted lab always wins over an origin.
 */
export type LabRunAttachScope =
  | { readonly kind: 'lab' }
  | { readonly kind: 'attach_origin'; readonly origin: string }

/** `attach_origin` iff the run booted no lab and `origin` is an attachable loopback origin (the DB snapshot's rule). */
export function labRunAttachScope(booted: boolean, origin: string): LabRunAttachScope {
  return !booted && isAttachableOrigin(origin) ? { kind: 'attach_origin', origin } : { kind: 'lab' }
}

/**
 * The run's physical-sensor target containers: the booted lab's live ids, else (attach mode, none booted) the ONE
 * container publishing the attached origin's port. An unresolvable origin is `[]` (the eBPF sensor then reports
 * `cgroup_unmapped`, never a partial watch); an engine failure rejects.
 */
export async function labSensorContainers(
  exec: DbPlantExecutor,
  scope: LabRunAttachScope,
  booted: readonly string[],
  signal: AbortSignal,
): Promise<readonly string[]> {
  if (booted.length > 0) return booted
  switch (scope.kind) {
    case 'lab':
      return booted
    case 'attach_origin': {
      const resolved = await resolveAttachContainersByOrigin(exec, scope.origin, signal)
      return resolved.kind === 'resolved' ? [resolved.server] : []
    }
    default:
      return assertNever(scope)
  }
}

type AttachMount =
  | {
      readonly kind: 'volume'
      readonly name: string
      readonly target: string
      readonly readOnly: boolean
    }
  | {
      readonly kind: 'bind'
      readonly source: string
      readonly target: string
      readonly readOnly: boolean
    }

type PrimaryUser = { readonly kind: 'non_root'; readonly user: string } | { readonly kind: 'root' }

/** Where the fork's SQLite file lives: in place (shared volume / Postgres) or streamed to a private host dir. */
type AttachDbPlacement =
  | { readonly kind: 'in_place' }
  | { readonly kind: 'host_staged'; readonly snapshotFile: string; readonly hostDir: string }

/** Everything one attach fork launch needs, read once from the running primary. */
interface AttachForkTemplate {
  readonly image: string
  readonly primaryContainer: { readonly name: string; readonly id: string }
  readonly env: Readonly<Record<string, string>>
  readonly entrypoint: readonly string[]
  readonly cmd: readonly string[]
  readonly workdir: string
  readonly user: PrimaryUser
  readonly mounts: readonly AttachMount[]
  readonly networks: readonly string[]
  readonly internalPort: number
}

type AttachStart =
  | {
      readonly kind: 'ready'
      readonly live: DbConnection
      readonly template: AttachForkTemplate
      readonly network: string
      readonly forkUser: string
      readonly primaryData: LabPrimaryData
    }
  | { readonly kind: 'unavailable'; readonly reason: LabForkUnavailableReason }

interface AttachRun {
  readonly origin: string
  readonly lifetime: AbortController
  readonly started: Promise<AttachStart>
  readonly forks: Map<string, LabForkUniverse>
  readonly inflight: Set<Promise<LabForkOutcome>>
}

/** The attached stack's candidate live DBs (the DB snapshot's `attach_origin` discovery). */
export function discoverAttachLiveDbs(
  exec: DbPlantExecutor,
  origin: string,
  signal: AbortSignal,
): Promise<readonly DbConnection[]> {
  return discoverKovoLabDbConnections(exec, { kind: 'attach_origin', origin }, signal)
}

export interface LabAttachForkDeps {
  readonly exec: DbPlantExecutor
  /** The attached stack's candidate live DBs (live: {@link discoverAttachLiveDbs}). */
  readonly discover: (origin: string, signal: AbortSignal) => Promise<readonly DbConnection[]>
  readonly supervisor: Pick<
    ContainerSupervisor,
    'stateDir' | 'ownerPid' | 'ownerExtraLabels' | 'removeContainerOutcome'
  >
  readonly universe: Pick<LabUniversePort, 'start' | 'checkout' | 'disposeRun'>
  readonly healthTimeoutMs: number
}

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const asStrings = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : []
const asString = (value: unknown): string => (typeof value === 'string' ? value : '')

/** A numeric `uid:gid` string, or null (names, a bare uid, or anything else). */
function numericUidGid(value: string): { uid: number; gid: number } | null {
  const parts = value.split(':')
  if (parts.length !== 2 || parts.some(p => p === '' || [...p].some(c => c < '0' || c > '9')))
    return null
  const [uid, gid] = parts.map(Number) as [number, number]
  return Number.isSafeInteger(uid) && Number.isSafeInteger(gid) ? { uid, gid } : null
}

const throwAll = (failures: readonly unknown[], message: string): void => {
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1) throw new AggregateError(failures, message)
}

/** Run-scoped attach fork universes over the runner's DB universe pool; disposed on stop / stopAll / session close. */
export class LabAttachForkRouter {
  readonly #deps: LabAttachForkDeps
  readonly #runs = new Map<string, AttachRun>()

  constructor(deps: LabAttachForkDeps) {
    this.#deps = deps
  }

  portFor(runId: string, origin: string): LabForkPort {
    return { fork: signal => this.#fork(runId, origin, signal) }
  }

  async disposeRun(runId: string): Promise<void> {
    const run = this.#runs.get(runId)
    if (run === undefined) return
    this.#runs.delete(runId)
    run.lifetime.abort(new Error(`lab attach fork run ${runId} disposed`))
    await Promise.allSettled(run.inflight)
    const settled = await Promise.allSettled([
      ...[...run.forks.values()].map(fork => fork.dispose()),
    ])
    run.forks.clear()
    const failures = settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : []))
    try {
      await this.#deps.universe.disposeRun(runId)
    } catch (error) {
      failures.push(error)
    }
    throwAll(failures, `lab attach fork teardown of run ${runId} failed`)
  }

  async disposeAll(): Promise<void> {
    const settled = await Promise.allSettled([...this.#runs.keys()].map(id => this.disposeRun(id)))
    throwAll(
      settled.flatMap(s => (s.status === 'rejected' ? [s.reason as unknown] : [])),
      'lab attach fork disposeAll failed',
    )
  }

  async #fork(runId: string, origin: string, signal: AbortSignal): Promise<LabForkOutcome> {
    let run = this.#runs.get(runId)
    if (run !== undefined && run.origin !== origin)
      throw new Error(`lab attach fork: run ${runId} is already attached to another origin`)
    if (run === undefined) {
      const lifetime = new AbortController()
      const fresh: AttachRun = {
        origin,
        lifetime,
        started: this.#start(runId, origin, lifetime.signal),
        forks: new Map(),
        inflight: new Set(),
      }
      this.#runs.set(runId, fresh)
      // A failed start launched nothing: the next fork retries it (each caller sees the rejection itself).
      fresh.started.catch(() => {
        if (this.#runs.get(runId) === fresh && fresh.forks.size === 0) this.#runs.delete(runId)
      })
      run = fresh
    }
    const pending = this.#forkIn(runId, run, signal)
    run.inflight.add(pending)
    try {
      return await pending
    } finally {
      run.inflight.delete(pending)
    }
  }

  async #start(runId: string, origin: string, signal: AbortSignal): Promise<AttachStart> {
    const { exec, universe } = this.#deps
    const resolved = await resolveAttachContainersByOrigin(exec, origin, signal)
    if (resolved.kind === 'unresolved') return { kind: 'unavailable', reason: 'no_lab_target' }
    const template = await this.#inspectPrimary(resolved.server, origin, signal)
    const conns = await this.#deps.discover(origin, signal)
    const selected = selectForkDbConnections(conns, template.env, {})
    if (selected.kind === 'unavailable') return selected
    // Attach forks redirect exactly one live DB (no per-fork multi-DB launch here).
    if (selected.live.length !== 1)
      return { kind: 'unavailable', reason: 'db_connections_ambiguous' }
    const [live] = selected.live
    const network = await this.#forkNetwork(template, live, signal)
    if (network === null) return { kind: 'unavailable', reason: 'attach_network_ambiguous' }
    const primaryData = attachPrimaryData(template, live)
    if (live.engine === 'sqlite' && template.user.kind === 'root')
      return { kind: 'unavailable', reason: 'sqlite_root_owned' }
    const outcome = await universe.start(runId, [live], exec, signal)
    if (outcome.kind !== 'warm') return { kind: 'unavailable', reason: outcome.reason }
    const forkUser =
      template.user.kind === 'non_root' ? template.user.user : DEFAULT_UNPRIVILEGED_LAB_USER
    return { kind: 'ready', live, template, network, forkUser, primaryData }
  }

  #run(argv: string[], signal: AbortSignal): Promise<string> {
    assertSandboxRuleArgv(argv, 'lab')
    return this.#deps.exec.run(argv, signal)
  }

  async #inspectPrimary(
    id: string,
    origin: string,
    signal: AbortSignal,
  ): Promise<AttachForkTemplate> {
    const raw = await this.#run(['inspect', '--format', '{{json .}}', id], signal)
    const doc = asRecord(JSON.parse(raw.trim()) as unknown)
    const config = asRecord(doc.Config)
    const settings = asRecord(doc.NetworkSettings)
    const url = new URL(origin)
    const hostPort = url.port || (url.protocol === 'https:' ? '443' : '80')
    let internalPort: number | undefined
    for (const [key, bindings] of Object.entries(asRecord(settings.Ports))) {
      if (!Array.isArray(bindings)) continue
      if (!bindings.some(b => asString(asRecord(b).HostPort) === hostPort)) continue
      const [port, proto] = key.split('/')
      if (proto === 'tcp' && port !== undefined) internalPort = Number(port)
    }
    if (internalPort === undefined || !Number.isInteger(internalPort) || internalPort <= 0)
      throw new Error(
        `lab attach fork: ${id} publishes no tcp container port behind host port ${hostPort}`,
      )
    const envEntries = new Map<string, string>()
    for (const entry of asStrings(config.Env)) {
      const eq = entry.indexOf('=')
      if (eq > 0) envEntries.set(entry.slice(0, eq), entry.slice(eq + 1))
    }
    const env = Object.fromEntries(envEntries)
    const mounts: AttachMount[] = []
    for (const m of Array.isArray(doc.Mounts) ? doc.Mounts : []) {
      const mount = asRecord(m)
      const target = asString(mount.Destination)
      const readOnly = mount.RW === false
      if (mount.Type === 'volume')
        mounts.push({ kind: 'volume', name: asString(mount.Name), target, readOnly })
      else if (mount.Type === 'bind')
        mounts.push({ kind: 'bind', source: asString(mount.Source), target, readOnly })
    }
    const fullId = asString(doc.Id)
    const name = asString(doc.Name)
    return {
      image: asString(doc.Image),
      primaryContainer: { name: name.startsWith('/') ? name.slice(1) : name, id: fullId },
      env,
      entrypoint: asStrings(config.Entrypoint),
      cmd: asStrings(config.Cmd),
      workdir: asString(config.WorkingDir),
      user: await this.#primaryUser(fullId, asString(config.User), signal),
      mounts,
      networks: Object.keys(asRecord(settings.Networks)),
      internalPort,
    }
  }

  async #primaryUser(id: string, configured: string, signal: AbortSignal): Promise<PrimaryUser> {
    let ids = numericUidGid(configured)
    if (ids === null) {
      const uid = (await this.#run(['exec', id, 'id', '-u'], signal)).trim()
      const gid = (await this.#run(['exec', id, 'id', '-g'], signal)).trim()
      ids = numericUidGid(`${uid}:${gid}`)
      if (ids === null) throw new Error(`lab attach fork: ${id} reported a non-numeric uid:gid`)
    }
    return ids.uid === 0 || ids.gid === 0
      ? { kind: 'root' }
      : { kind: 'non_root', user: `${ids.uid}:${ids.gid}` }
  }

  /** The primary's one network, else the one it shares with the live DB container; null when still ambiguous. */
  async #forkNetwork(
    t: AttachForkTemplate,
    live: DbConnection,
    signal: AbortSignal,
  ): Promise<string | null> {
    if (t.networks.length === 1) return t.networks[0]!
    const inPrimary =
      live.container === t.primaryContainer.id || live.container === t.primaryContainer.name
    if (inPrimary) return null
    const raw = await this.#run(
      ['inspect', '--format', '{{json .NetworkSettings.Networks}}', live.container],
      signal,
    )
    const dbNetworks = new Set(Object.keys(asRecord(JSON.parse(raw.trim()) as unknown)))
    const shared = t.networks.filter(n => dbNetworks.has(n))
    return shared.length === 1 ? shared[0]! : null
  }

  async #forkIn(runId: string, run: AttachRun, signal: AbortSignal): Promise<LabForkOutcome> {
    const started = await untilAborted(run.started, signal)
    if (started.kind === 'unavailable') return started
    if (this.#runs.get(runId) !== run) return { kind: 'unavailable', reason: 'run_disposed' }
    const checkout = this.#deps.universe.checkout(runId)
    if (checkout.kind === 'unsupported') return { kind: 'unavailable', reason: checkout.reason }
    const { template } = started
    const [forkConn] = checkout.handle.connections
    const placement = attachDbPlacement(
      started,
      forkConn,
      this.#deps.supervisor.stateDir,
      checkout.handle.forkId,
    )
    const staged = placement.kind === 'host_staged' && forkConn.engine === 'sqlite'
    const rewrite = rewriteForkDbEnv({
      env: template.env,
      extraEnv: {},
      pairs: [
        {
          live: started.live,
          fork: staged ? { ...forkConn, file: attachSqliteForkFile(forkConn.file) } : forkConn,
        },
      ],
      primaryData: staged
        ? {
            kind: 'host_staged',
            mountDir: ATTACH_SQLITE_FORK_MOUNT,
            liveDir: liveDirOf(template, started.live),
          }
        : started.primaryData,
      primaryContainer: template.primaryContainer,
    })
    // An attach primary is never a booted volume clone, so `exact_volume_clone` cannot arise: refuse it all the same.
    if (rewrite.kind === 'refused' || rewrite.kind === 'exact_volume_clone') {
      await checkout.handle.dispose()
      return {
        kind: 'unavailable',
        reason: rewrite.kind === 'refused' ? rewrite.reason : 'db_env_unrewritable',
      }
    }
    const fork = await this.#launch(
      runId,
      run,
      started,
      checkout.handle,
      rewrite,
      placement,
      AbortSignal.any([signal, run.lifetime.signal]),
    )
    if (this.#runs.get(runId) !== run) {
      await fork.dispose()
      return { kind: 'unavailable', reason: 'run_disposed' }
    }
    run.forks.set(fork.forkId, fork)
    return { kind: 'forked', fork }
  }

  async #launch(
    runId: string,
    run: AttachRun,
    started: Extract<AttachStart, { kind: 'ready' }>,
    handle: LabUniverseForkHandle,
    rewrite: AttachForkDbEnvLaunch,
    placement: AttachDbPlacement,
    signal: AbortSignal,
  ): Promise<LabForkUniverse> {
    const { supervisor } = this.#deps
    const { forkId } = handle
    const containerName = `kovo-lab-fork-${randomBytes(6).toString('hex')}`
    let named = false
    let teardown: Promise<void> | null = null
    const dispose = (): Promise<void> =>
      (teardown ??= (async () => {
        const failures: unknown[] = []
        if (named) {
          try {
            const removed = await supervisor.removeContainerOutcome(undefined, runId, containerName)
            if (removed === 'retained')
              throw new Error(`lab attach fork: container ${containerName} was not removed`)
            forgetForkContainer(supervisor, runId, containerName)
          } catch (error) {
            failures.push(error)
          }
        }
        try {
          if (placement.kind === 'host_staged') removeAttachSqliteFork(placement.hostDir)
        } catch (error) {
          failures.push(error)
        }
        try {
          await handle.dispose()
        } catch (error) {
          failures.push(error)
        }
        run.forks.delete(forkId)
        throwAll(failures, `lab attach fork ${forkId} teardown failed`)
      })())
    try {
      let [connection] = handle.connections
      let staged: StagedForkMount = { kind: 'none' }
      if (placement.kind === 'host_staged') {
        const hostFile = await stageAttachSqliteFork({
          exec: this.#deps.exec,
          primaryId: started.template.primaryContainer.id,
          snapshotFile: placement.snapshotFile,
          hostDir: placement.hostDir,
          signal,
        })
        // The fork's DB is the staged copy inside the fork container, never the primary's sibling snapshot: the
        // staged dir at `/kovo-sqlite-fork` (env rewritten to it), or the staged file at the exact live path.
        staged =
          rewrite.kind === 'exact_file_mount'
            ? { kind: 'file', hostFile, targetFile: rewrite.targetFile }
            : { kind: 'dir', hostDir: placement.hostDir }
        connection = {
          engine: 'sqlite',
          container: containerName,
          file:
            rewrite.kind === 'exact_file_mount'
              ? rewrite.targetFile
              : attachSqliteForkFile(placement.snapshotFile),
        }
      } else if (rewrite.kind === 'exact_file_mount') {
        throw new Error(`lab attach fork: ${forkId} has an exact-file DB mount but no staged file`)
      }
      const argv = buildAttachForkRunArgs({
        ...started,
        runId,
        containerName,
        rewrite,
        staged,
        owner: supervisor.ownerExtraLabels(),
      })
      assertSandboxRuleArgv(argv, 'lab')
      writeAheadAttachFork(supervisor, runId, containerName)
      named = true
      await this.#deps.exec.run(argv, signal)
      const port = await this.#publishedPort(containerName, started.template.internalPort, signal)
      const origin = `http://127.0.0.1:${port}`
      await waitForHealthCheck(origin, '/', this.#deps.healthTimeoutMs, Date.now(), signal)
      return {
        forkId,
        backend: handle.backend,
        origin,
        containerName,
        connections: [connection],
        dispose,
      }
    } catch (err) {
      await dispose().catch((teardownErr: unknown) => {
        throw new AggregateError(
          [err, teardownErr],
          `lab attach fork ${forkId} launch and teardown both failed`,
        )
      })
      throw err
    }
  }

  /** The ephemeral loopback host port the engine bound for the fork's `internalPort` (fail closed: exactly one). */
  async #publishedPort(
    container: string,
    internalPort: number,
    signal: AbortSignal,
  ): Promise<number> {
    const raw = await this.#run(
      ['inspect', '--format', '{{json .NetworkSettings.Ports}}', container],
      signal,
    )
    const bindings = asRecord(JSON.parse(raw.trim()) as unknown)[`${internalPort}/tcp`]
    const ports = (Array.isArray(bindings) ? bindings : [])
      .map(b => asRecord(b))
      .filter(b => asString(b.HostIp) === '127.0.0.1')
      .map(b => Number(asString(b.HostPort)))
    const [port] = ports
    if (ports.length !== 1 || port === undefined || !Number.isInteger(port) || port <= 0)
      throw new Error(
        `lab attach fork: ${container} has no single loopback binding for ${internalPort}/tcp`,
      )
    return port
  }
}

/**
 * The SQLite live file's data dir as shared primary data: only a named volume of the primary mounted exactly at the
 * file's directory is shareable in place (a bind mount, tmpfs or rootfs file is `none` -> host-staged).
 */
function attachPrimaryData(t: AttachForkTemplate, live: DbConnection): LabPrimaryData {
  if (live.engine !== 'sqlite' || t.user.kind !== 'non_root') return { kind: 'none' }
  const dataDir = posix.dirname(live.file)
  const volume = t.mounts.find(
    m => m.kind === 'volume' && !m.readOnly && posix.normalize(m.target) === dataDir,
  )
  if (volume?.kind !== 'volume') return { kind: 'none' }
  return {
    kind: 'volume',
    volumeName: volume.name,
    volumeNonce: '',
    dataDir,
    baselineVolume: null,
    user: t.user.user,
  }
}

/** Whether mount target `target` covers absolute path `path` (the path itself or anything beneath it). */
const mountCovers = (target: string, path: string): boolean => {
  const t = posix.normalize(target)
  return t === '/' || path === t || path.startsWith(`${t}/`)
}

/**
 * Whether the live SQLite file's directory (and the file itself) is the fork's own: no primary mount (volume or bind,
 * read-only included: stricter than writable-only, since mounting a file inside a host bind would create its
 * mountpoint in the shared source) covers it, so a fork bind-mounting its staged file at the exact live path keeps
 * every `-wal` / `-shm` / `-journal` sibling in its own rootfs, never beside the live primary's file.
 */
function liveDirOf(t: AttachForkTemplate, live: DbConnection): 'fork_private' | 'shared_mount' {
  if (live.engine !== 'sqlite' || !posix.isAbsolute(live.file)) return 'shared_mount'
  const file = posix.normalize(live.file)
  const dir = posix.dirname(file)
  return t.mounts.some(m => mountCovers(m.target, dir) || mountCovers(m.target, file))
    ? 'shared_mount'
    : 'fork_private'
}

/** The staged SQLite fork the fork container mounts: none, the staged dir, or the staged file at the live path. */
type StagedForkMount =
  | { readonly kind: 'none' }
  | { readonly kind: 'dir'; readonly hostDir: string }
  | { readonly kind: 'file'; readonly hostFile: string; readonly targetFile: string }

/**
 * A SQLite fork whose primary data dir is unshareable (no named volume at the file's dir) is host-staged when the live
 * file is the primary's own; a foreign SQLite container (or any other engine) stays in place, so its env rewrite still
 * refuses `sqlite_tmpfs_unshareable`.
 */
function attachDbPlacement(
  started: Extract<AttachStart, { kind: 'ready' }>,
  fork: DbConnection,
  stateDir: string,
  forkId: string,
): AttachDbPlacement {
  const { live, template, primaryData } = started
  const { id, name } = template.primaryContainer
  if (live.engine !== 'sqlite' || fork.engine !== 'sqlite' || primaryData.kind !== 'none')
    return { kind: 'in_place' }
  if (template.user.kind !== 'non_root') return { kind: 'in_place' }
  if (live.container !== id && live.container !== name) return { kind: 'in_place' }
  if (fork.container !== live.container) return { kind: 'in_place' }
  return {
    kind: 'host_staged',
    snapshotFile: fork.file,
    hostDir: attachSqliteForkDir(stateDir, forkId),
  }
}

/** The fork's hardened `docker run` argv (every value from the inspected primary rides as one argv element). */
function buildAttachForkRunArgs(input: {
  readonly runId: string
  readonly containerName: string
  readonly template: AttachForkTemplate
  readonly network: string
  readonly forkUser: string
  readonly rewrite: AttachForkDbEnvLaunch
  /** The streamed SQLite fork snapshot's mount (its private host dir at `/kovo-sqlite-fork`, or its file). */
  readonly staged: StagedForkMount
  readonly owner: Record<string, string>
}): string[] {
  const { template: t } = input
  const labels = {
    [LAB_LABELS.lab]: '1',
    [LAB_LABELS.run]: input.runId,
    [LAB_LABELS.role]: 'fork',
    ...input.owner,
  }
  const argv = ['run', '--detach', '--name', input.containerName]
  for (const [key, value] of Object.entries(labels)) argv.push('--label', `${key}=${value}`)
  argv.push(
    '--cap-drop',
    'ALL',
    '--security-opt',
    'no-new-privileges:true',
    '--user',
    input.forkUser,
    '--network',
    input.network,
    '--publish',
    `127.0.0.1:0:${t.internalPort}`,
    '--pull',
    'never',
  )
  for (const m of t.mounts) {
    const source =
      m.kind === 'volume' ? `type=volume,source=${m.name}` : `type=bind,source=${m.source}`
    argv.push('--mount', `${source},target=${m.target}${m.readOnly ? ',readonly' : ''}`)
  }
  const { staged } = input
  switch (staged.kind) {
    case 'none':
      break
    case 'dir':
      argv.push('--mount', `type=bind,source=${staged.hostDir},target=${ATTACH_SQLITE_FORK_MOUNT}`)
      break
    case 'file':
      argv.push('--mount', `type=bind,source=${staged.hostFile},target=${staged.targetFile}`)
      break
    default:
      return assertNever(staged)
  }
  for (const [key, value] of Object.entries(input.rewrite.env))
    argv.push('--env', `${key}=${value}`)
  if (t.workdir !== '') argv.push('--workdir', t.workdir)
  const [entrypoint, ...entryArgs] = t.entrypoint
  if (entrypoint !== undefined) argv.push('--entrypoint', entrypoint)
  argv.push(t.image, ...entryArgs, ...t.cmd)
  return argv
}

/** Name the fork container in the run's write-ahead record (created owner-only; network `''` is never removed). */
function writeAheadAttachFork(
  supervisor: Pick<ContainerSupervisor, 'stateDir' | 'ownerPid'>,
  runId: string,
  containerName: string,
): void {
  const record = readLabRunRecord(supervisor.stateDir, runId)
  if (record !== null && record.pid !== supervisor.ownerPid)
    throw new Error(
      `lab attach fork: run ${runId} write-ahead record is owned by pid ${record.pid}`,
    )
  const now = Date.now()
  writeLabRunRecord(supervisor.stateDir, {
    ...(record ?? {
      version: 1,
      runId,
      networkName: '',
      containerIds: [],
      volumes: [],
      startedAt: now,
    }),
    containerNames: [...(record?.containerNames ?? []), containerName],
    pid: supervisor.ownerPid,
    updatedAt: now,
  })
}

/** Drop a reaped fork container from the record; an attach-only record left with nothing to reap is removed. */
function forgetForkContainer(
  supervisor: Pick<ContainerSupervisor, 'stateDir' | 'ownerPid'>,
  runId: string,
  containerName: string,
): void {
  const record = readLabRunRecord(supervisor.stateDir, runId)
  if (record === null || record.pid !== supervisor.ownerPid) return
  const containerNames = record.containerNames.filter(n => n !== containerName)
  const empty =
    containerNames.length === 0 && record.volumes.length === 0 && record.networkName === ''
  if (empty && (record.images ?? []).length === 0 && record.proxyDir === undefined) {
    removeLabRunRecord(supervisor.stateDir, runId)
    return
  }
  writeLabRunRecord(supervisor.stateDir, { ...record, containerNames, updatedAt: Date.now() })
}
