/**
 * Fork universes for an ATTACHED target (`--local-lab --origin <url>`, `layer: runtime`, sandbox-lab only): the run
 * never booted the stack, so there is no lab proxy, launch profile or supervised run to clone. The fork template is
 * read from the running stack itself instead, through the SAME attach discovery the DB snapshot and the target log
 * reader use (`resolveAttachContainersByOrigin`, `discoverKovoLabDbConnections({ kind: 'attach_origin' })`).
 *
 *   - Template: one `inspect` of the container publishing the origin's port: image id, env, entrypoint / cmd, workdir,
 *     volume / bind mounts, compose networks and the container port behind the origin. The primary's user is resolved
 *     to a numeric `uid:gid` (`Config.User`, else `exec id -u` / `id -g`); a non-root uid in group 0
 *     keeps its uid with an unprivileged gid; a root (uid 0) primary forks as the unprivileged lab user, which cannot share a root-owned SQLite file (`sqlite_root_owned`).
 *   - DB: the attached stack's live DBs (each server expanded to its sibling databases; a discovery gap is
 *     `db_discovery_incomplete`, a listing gap `db_sibling_discovery_gap`) are selected ({@link selectForkDbConnections}: every server database, or the one
 *     SQLite file), with ONE `S_0` per engine. A server engine (never the pool): each live server is frozen once per run into
 *     an `S_0` volume and every fork runs ONLY on its own `--internal` bridge with a clone of each server answering its
 *     names (`lab-fork-pg-route.ts`: env verbatim; a primary sharing a socket dir or mount source with a live server is
 *     `db_env_unrewritable`; the bridge carries only this run's host-stamped relays, so any live compose sibling the
 *     primary could dial is `fork_peers_unreachable`; one of another run is `fork_peers_unattested`). SQLite
 *     freezes into the shared universe pool (`LabUniversePort`, `VACUUM INTO` a sibling file). A SQLite file
 *     on a writable named volume of the primary (at any depth beneath its target) forks into a per-fork clone of that volume with `S_0` moved over the live file
 *     path (`lab-fork-volume-clone.ts`; the env rides verbatim); a tmpfs / bind / rootfs data dir of the primary
 *     itself streams its sibling snapshot out over `exec base64` into a private
 *     `<stateDir>/attach-sqlite-forks/<forkId>` host dir the fork bind-mounts at `/kovo-sqlite-fork`
 *     (`lab-attach-sqlite-stage.ts`); a foreign SQLite container stays `sqlite_tmpfs_unshareable`.
 *     Only a SQLite DB env is rewritten ({@link rewriteForkDbEnv}), failing closed on any value that could still
 *     reach a live DB.
 *   - Isolation, ONE path for every engine (`admitIsolatedFork`; a SQLite / pool fork clones no server): a primary
 *     sharing a socket dir (by target or host source) or a writable mount source with a live server or any other
 *     container is `db_env_unrewritable`, a live peer on any of its networks its bridge can never carry
 *     `fork_peers_unreachable` and one the engine could not attest `fork_peers_unattested`; asked again right before
 *     `docker run` and before a standby is handed over (a changed peer set is `fork_peers_unattested`).
 *   - Container: `--cap-drop ALL`, `no-new-privileges`, a non-root numeric `--user`, ONLY its own `--internal` bridge
 *     (never the stack's network or `host`; no live alias) behind a one-way ingress relay on the stack's network that
 *     publishes `127.0.0.1:0:<port>` (`[::1]` for an `[::1]` origin; an ephemeral loopback host port), every primary mount (named or
 *     anonymous volume, host bind) its own per-fork clone, `readonly` where the primary's is (a read-only volume
 *     with no writer is shared as is, `lab-fork-app-mounts.ts`), the run's FS
 *     sentinel write bind its own private dir, every tmpfs its own, zero compose labels, every argv admitted by
 *     `assertSandboxRuleArgv` (a primary's `docker.sock` bind is `fork_volume_clone_failed`: no copy helper may mount it).
 *     A fork whose container stops while its health check runs fails at once (`waitForForkHealthOrExit`).
 *     Each fork container is named in a supervisor write-ahead record (network `''`: the operator network is never
 *     removed) before `docker run`, so `ContainerSupervisor.recoverAll` reaps it after a crash.
 *   - Teardown (a fork's `dispose`, `disposeRun`, `disposeAll`, a failed launch) reaps the container through the
 *     supervisor, then its isolation (relay, cloned servers, bridge) and cloned volumes (each named write-ahead too),
 *     drops the DB fork, and `disposeRun` drops the run's universe (`S_0` + standby) and frozen server `S_0`s too.
 */
import { randomBytes } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import { DEFAULT_UNPRIVILEGED_LAB_USER } from '../../lab-proxy.ts'
import { originBootFactsOf } from '../../boundary/transport/origin-recovery-probe.ts'
import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import {
  attachPrimaryData,
  attachTmpfsMounts,
  buildAttachForkRunArgs,
  cloneAttachForkVolume,
  forgetAttachForkArtifact,
  isClonedLiveVolume,
  liveDirOf,
  waitForForkHealthOrExit,
  writeAheadAttachFork,
} from './lab-attach-fork-launch.ts'
import type {
  AttachForkTemplate,
  AttachForkVolumeClone,
  AttachForkVolumeMount,
  AttachMount,
  PrimaryUser,
  StagedForkMount,
} from './lab-attach-fork-launch.ts'
import {
  pgClonedServerLaunch,
  rewriteForkDbEnv,
  selectForkDbConnections,
} from './lab-fork-db-env.ts'
import type { LabForkDbEnvLaunch } from './lab-fork-db-env.ts'
import type { LabForkPort, LabForkUnavailableReason, LabForkUniverse } from './lab-fork-router.ts'
import type { PgForkBridgePeer } from './lab-fork-pg-peers.ts'
import {
  admitIsolatedFork,
  dropClonedForkServers,
  freezeClonedForkServers,
  readmitIsolatedFork,
} from './lab-fork-pg-route.ts'
import type { ForkReadmission, IsolatedForkInput, PgForkRunServers } from './lab-fork-pg-route.ts'
import { startForkPgIsolation, stopForkPgIsolation } from './lab-fork-pg-server.ts'
import type { ForkPgLedger, LabForkRelayImage } from './lab-fork-pg-server.ts'
import { cloneForkAppMounts, reapForkClones } from './lab-fork-app-mounts.ts'
import {
  admissionMounts,
  forkFsSentinelOf,
  mintForkSentinelWriteDir,
  removeForkSentinelWriteDir,
} from './lab-fork-shared-mounts.ts'
import type { ForkSentinelWriteDir } from './lab-fork-shared-mounts.ts'
import { relayImageOf, startForkIngressRelay } from './lab-fork-cloned-server.ts'
import type { ClonedServerS0 } from './lab-fork-cloned-server.ts'
import { LabForkRunState, TEARDOWN_SIGNAL, throwAll } from './lab-fork-run-state.ts'
import type { LabForkLaunchOutcome } from './lab-fork-run-state.ts'
import { discoverLabForkLiveDbs, forkDbPairs } from './lab-fork-universe-discovery.ts'
import type { LabForkLiveDbDiscovery } from './lab-fork-universe-discovery.ts'
import { forkOriginAt, forkOriginBase, type LoopbackBind } from './lab-fork-origin.ts'
import { installForkSqliteSnapshot } from './lab-fork-volume-clone.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import type { LabPrimaryData, LabPrimaryVolume } from './lab-runner-base.ts'
import type {
  LabFsSentinelMount,
  LabUniverseForkHandle,
  LabUniverseMembers,
  LabUniversePort,
} from './lab-runner-types.ts'
import {
  ATTACH_SQLITE_FORK_MOUNT,
  attachDbPlacement,
  attachSqliteForkFile,
  removeAttachSqliteFork,
  stageAttachSqliteFork,
} from './lab-attach-sqlite-stage.ts'
import type { AttachDbPlacement } from './lab-attach-sqlite-stage.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { resolveAttachForkNetwork } from './lab-attach-fork-network.ts'
import { isAttachableOrigin, resolveAttachContainersByOrigin } from './target-log-reader.ts'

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

type AttachStart =
  | {
      readonly kind: 'ready'
      readonly live: LabUniverseMembers
      readonly template: AttachForkTemplate
      readonly network: string
      readonly forkUser: string
      readonly primaryData: LabPrimaryData
      /** Every fork's health probe path, resolved once per run ({@link attachForkHealthPath}). */
      readonly healthPath: string
      readonly pg: PgForkRunServers
    }
  | { readonly kind: 'unavailable'; readonly reason: LabForkUnavailableReason }
type AttachReady = Extract<AttachStart, { kind: 'ready' }>

/** An attach run's standby key: the origin its stack was attached by (one per run). */
interface OriginKey {
  readonly id: string
}

/**
 * The path a fork of the attached `origin` is health-probed on: the one the lab health check saw the origin answer on
 * (`originBootFactsOf`), or the origin root when no check recorded one (a stack booted outside kovo, or its facts
 * evicted). Resolved once per run, so every fork of a run is probed on one path whatever the process-wide boot-facts
 * map evicts later.
 */
function attachForkHealthPath(origin: string): string {
  const facts = originBootFactsOf(origin)
  return facts === null ? '/' : facts.healthPath
}

/**
 * One attach fork's DB (a warm-pool checkout, SQLite; or whole clones of every frozen live server) and the live peers
 * its own bridge carries under their live names (`attestPgForkPeers`: this run's relays, attested sidecars).
 */
type AttachForkDb = {
  readonly peers: readonly PgForkBridgePeer[]
  readonly readmit: (signal: AbortSignal) => Promise<ForkReadmission>
} & (
  | {
      readonly kind: 'pool'
      readonly handle: LabUniverseForkHandle
      readonly rewrite: LabForkDbEnvLaunch
      readonly placement: AttachDbPlacement
    }
  | {
      readonly kind: 'cloned_server'
      readonly forkId: string
      readonly servers: readonly [ClonedServerS0, ...ClonedServerS0[]]
    }
)

/**
 * The attached stack's candidate live DBs (the DB snapshot's `attach_origin` discovery), each server expanded
 * to its sibling databases; any discovery or listing gap makes the candidate set unattestable (refuse the fork).
 */
export function discoverAttachLiveDbs(
  exec: DbPlantExecutor,
  origin: string,
  signal: AbortSignal,
  bridgePeerIds: ReadonlySet<string>,
): Promise<LabForkLiveDbDiscovery> {
  return discoverLabForkLiveDbs(exec, { kind: 'attach_origin', origin }, signal, bridgePeerIds)
}

export interface LabAttachForkDeps {
  readonly exec: DbPlantExecutor
  /** The attached stack's candidate live DBs, its attested sidecars excluded (live: {@link discoverAttachLiveDbs}). */
  readonly discover: (
    origin: string,
    signal: AbortSignal,
    bridgePeerIds: ReadonlySet<string>,
  ) => Promise<LabForkLiveDbDiscovery>
  readonly supervisor: Pick<
    ContainerSupervisor,
    'stateDir' | 'ownerPid' | 'ownerExtraLabels' | 'removeContainerOutcome'
  >
  readonly universe: Pick<LabUniversePort, 'start' | 'checkout' | 'disposeRun'>
  /** Fork container health wait; the live binding is the cold-boot ceiling (`LAB_COLD_BOOT_DISCOVERY_MAX_MS`). */
  readonly healthTimeoutMs: number
  /** The image of a server-DB fork's one-way ingress relay. */
  readonly relayImage: LabForkRelayImage
  /** The run's armed FS sentinel (live: `LabRunner.fsSentinelMountFor`): a fork swaps its write bind for its own. */
  readonly fsSentinelFor: (runId: string) => LabFsSentinelMount | undefined
  /** Operator env: the `KOVO_LAB_MAX_*` ceilings every fork's memory / CPU / PIDs limits clamp to. */
  readonly env: NodeJS.ProcessEnv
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

/** The unprivileged group a fork runs in when its non-root primary runs in group 0 (the sandbox rule refuses gid 0). */
const NON_ROOT_GID = 65532

/** Run-scoped attach fork universes over the runner's DB universe pool; disposed on stop / stopAll / session close. */
export class LabAttachForkRouter {
  readonly #deps: LabAttachForkDeps
  /** Run lifetime, single-flight start, standby and teardown order (`lab-fork-run-state.ts`). */
  readonly #state: LabForkRunState<AttachReady, OriginKey>
  /** Each live run's attached origin (one per run); dropped with the run. */
  readonly #origins = new Map<string, string>()
  /** Each run's host-attested external bridge sidecar ids (`KOVO_LAB_SENSORS_FILE`); dropped with the run. */
  readonly #bridgePeers = new Map<string, ReadonlySet<string>>()

  constructor(deps: LabAttachForkDeps) {
    this.#deps = deps
    this.#state = new LabForkRunState<AttachReady, OriginKey>({
      label: 'lab attach fork',
      now: () => performance.now(),
      start: (runId, signal) => this.#startRun(runId, signal),
      keyOf: runId => {
        const origin = this.#origins.get(runId)
        return origin === undefined ? undefined : { id: origin }
      },
      launch: (runId, started, _key, signal) => this.#forkIn(runId, started, signal),
      dropStarted: (runId, started) => this.#dropStarted(runId, started),
    })
  }

  portFor(runId: string, origin: string): LabForkPort {
    return {
      fork: async signal => this.#state.fork(this.#pin(runId, origin), signal),
      prewarm: async signal => this.#state.prewarm(this.#pin(runId, origin), signal),
    }
  }

  /** Record the run's host-attested external bridge sidecars (the sensors descriptor's `bridgePeers`; once per run). */
  attestBridgePeers(runId: string, ids: ReadonlySet<string>): void {
    if (this.#bridgePeers.has(runId))
      throw new Error(`lab attach fork: run ${runId} already has attested bridge peers`)
    this.#bridgePeers.set(runId, new Set(ids))
  }

  async disposeRun(runId: string): Promise<void> {
    try {
      await this.#state.disposeRun(runId)
    } finally {
      if (!this.#state.isLive(runId)) this.#forget(runId)
    }
  }

  disposeAll(): Promise<void> {
    return this.#state.disposeAll().finally(() => {
      for (const runId of new Set([...this.#origins.keys(), ...this.#bridgePeers.keys()]))
        if (!this.#state.isLive(runId)) this.#forget(runId)
    })
  }

  #forget(runId: string): void {
    this.#origins.delete(runId)
    this.#bridgePeers.delete(runId)
  }

  /** Pin the run to `origin` (its first caller's): a live run attached to another origin throws. */
  #pin(runId: string, origin: string): string {
    const pinned = this.#origins.get(runId)
    if (this.#state.isLive(runId) && pinned !== undefined && pinned !== origin)
      throw new Error(`lab attach fork: run ${runId} is already attached to another origin`)
    this.#origins.set(runId, origin)
    return runId
  }

  /** The run's universe (`S_0` + standby) and frozen server `S_0`s; both are idempotent. */
  async #dropStarted(runId: string, started: AttachReady | null): Promise<void> {
    const failures: unknown[] = []
    await this.#deps.universe.disposeRun(runId).catch((e: unknown) => void failures.push(e))
    if (started !== null)
      await dropClonedForkServers(this.#io, runId, started.pg).catch((e: unknown) =>
        failures.push(e),
      )
    throwAll(failures, `lab attach fork drop of run ${runId} failed`)
  }

  async #startRun(runId: string, signal: AbortSignal): Promise<AttachStart> {
    const origin = this.#origins.get(runId)
    if (origin === undefined)
      throw new Error(`lab attach fork: run ${runId} has no attached origin`)
    return this.#start(runId, origin, signal)
  }

  async #start(runId: string, origin: string, signal: AbortSignal): Promise<AttachStart> {
    const { exec, universe } = this.#deps
    const resolved = await resolveAttachContainersByOrigin(exec, origin, signal)
    if (resolved.kind === 'unresolved') return { kind: 'unavailable', reason: 'no_lab_target' }
    const template = await this.#inspectPrimary(resolved.server, origin, signal)
    const bridgePeerIds = this.#bridgePeers.get(runId) ?? new Set<string>()
    const discovery = await this.#deps.discover(origin, signal, bridgePeerIds)
    if (discovery.kind === 'gaps') return { kind: 'unavailable', reason: discovery.reason }
    const selected = selectForkDbConnections(discovery.conns)
    if (selected.kind === 'unavailable') return selected
    const { live } = selected
    const network = await resolveAttachForkNetwork(exec, { template, live, bridgePeerIds, signal })
    if (network === null) return { kind: 'unavailable', reason: 'attach_network_ambiguous' }
    // Several selected DBs are all server engines (`selectForkDbConnections`): only a lone SQLite DB has primary data.
    const primaryData = attachPrimaryData(template, live[0])
    if (live.some(conn => conn.engine === 'sqlite') && template.user.kind === 'root')
      return { kind: 'unavailable', reason: 'sqlite_root_owned' }
    // An attached stack runs no kovo-db-tap: its servers answer their own names.
    const freeze = { runId, live, networkName: network, fronts: () => [], signal }
    // ONE `S_0` per universe: the frozen servers, else the warm pool (never both).
    const pg = await freezeClonedForkServers(this.#io, freeze)
    if (pg.kind === 'none') {
      const outcome = await universe.start(runId, live, exec, signal)
      if (outcome.kind !== 'warm') return { kind: 'unavailable', reason: outcome.reason }
    }
    const forkUser =
      template.user.kind === 'non_root' ? template.user.user : DEFAULT_UNPRIVILEGED_LAB_USER
    const healthPath = attachForkHealthPath(origin)
    return { kind: 'ready', live, template, network, forkUser, primaryData, healthPath, pg }
  }

  /** The engine, DB executor and run ledger every isolation step runs through. */
  get #io() {
    return { docker: this.#docker, exec: this.#deps.exec, supervisor: this.#deps.supervisor }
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
    const raw = await this.#run(
      ['inspect', '--type', 'container', '--format', '{{json .}}', id],
      signal,
    )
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
    const tmpfs = attachTmpfsMounts(doc.Mounts, asRecord(doc.HostConfig).Tmpfs)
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
      tmpfs,
      networks: Object.keys(asRecord(settings.Networks)),
      internalPort,
      originBase: forkOriginBase(origin),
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
    if (ids.uid === 0) return { kind: 'root' }
    // A non-root uid in group 0 keeps its owner uid (and so its file access); only the root group is replaced.
    return { kind: 'non_root', user: `${ids.uid}:${ids.gid === 0 ? NON_ROOT_GID : ids.gid}` }
  }

  async #forkIn(
    runId: string,
    started: AttachReady,
    signal: AbortSignal,
  ): Promise<LabForkLaunchOutcome> {
    const { template, pg } = started
    if (pg.kind === 'frozen') {
      const { servers } = pg
      const admission = await this.#admit(runId, started, servers, null, signal)
      if (admission.kind === 'unavailable') return admission
      const forkId = `kovo-pgfork-${randomBytes(8).toString('hex')}`
      const { peers, readmit } = admission
      const db = { kind: 'cloned_server', forkId, servers, peers, readmit } as const
      return this.#launch(runId, started, db, signal)
    }
    const checkout = this.#deps.universe.checkout(runId)
    if (checkout.kind === 'unsupported') return { kind: 'unavailable', reason: checkout.reason }
    const pairs = forkDbPairs(started.live, checkout.handle.connections)
    if (pairs === null) {
      await checkout.handle.dispose()
      return { kind: 'unavailable', reason: 'db_env_unrewritable' }
    }
    const placement = attachDbPlacement(
      started,
      pairs,
      this.#deps.supervisor.stateDir,
      checkout.handle.forkId,
    )
    const [head] = pairs
    const staged =
      placement.kind === 'host_staged' &&
      pairs.length === 1 &&
      head.live.engine === 'sqlite' &&
      head.fork.engine === 'sqlite'
    const { primaryData } = started
    const rewrite = rewriteForkDbEnv({
      env: template.env,
      extraEnv: {},
      pairs:
        staged && head.fork.engine === 'sqlite'
          ? [
              {
                live: head.live,
                fork: { ...head.fork, file: attachSqliteForkFile(head.fork.file) },
              },
            ]
          : pairs,
      primaryData: staged
        ? {
            kind: 'host_staged',
            mountDir: ATTACH_SQLITE_FORK_MOUNT,
            liveDir: liveDirOf(template, head.live),
          }
        : primaryData.kind === 'volume'
          ? { kind: 'volume_clone', volume: primaryData }
          : primaryData,
      primaryContainer: template.primaryContainer,
    })
    // The pool never forks a server (a server universe forks its cloned servers above): refuse it all the same.
    if (rewrite.kind === 'refused' || rewrite.kind === 'cloned_server') {
      await checkout.handle.dispose()
      const reason = rewrite.kind === 'refused' ? rewrite.reason : 'db_env_unrewritable'
      return { kind: 'unavailable', reason }
    }
    const cloned = rewrite.kind === 'exact_volume_clone' ? rewrite.volume : null
    const admission = await this.#admit(runId, started, [], cloned, signal).catch(
      async (err: unknown) => {
        await checkout.handle.dispose()
        throw err
      },
    )
    if (admission.kind === 'unavailable') {
      await checkout.handle.dispose()
      return admission
    }
    const { handle } = checkout
    const { peers, readmit } = admission
    const db = { kind: 'pool', handle, rewrite, placement, peers, readmit } as const
    return this.#launch(runId, started, db, signal)
  }

  /** The ONE fork admission, any engine, over the live primary's mounts and networks, with its re-admission. */
  async #admit(
    runId: string,
    started: AttachReady,
    servers: readonly ClonedServerS0[],
    cloned: LabPrimaryVolume | null,
    signal: AbortSignal,
  ): Promise<
    | Extract<ForkReadmission, { kind: 'unavailable' }>
    | ({ readonly kind: 'admitted' } & Pick<AttachForkDb, 'peers' | 'readmit'>)
  > {
    const { template, network: networkName } = started
    const sentinel = this.#deps.fsSentinelFor(runId)
    const input: Omit<IsolatedForkInput, 'signal'> = {
      runId,
      networkName,
      otherNetworks: template.networks.filter(n => n !== networkName),
      primary: template.primaryContainer,
      ...admissionMounts(template.mounts, { cloned, sentinel }),
      servers,
      externalBridgePeerIds: this.#bridgePeers.get(runId) ?? new Set<string>(), // unattested: only this run's own relays
    }
    const admission = await admitIsolatedFork(this.#io, { ...input, signal })
    if (admission.kind === 'unavailable') return admission
    const { peers } = admission
    const readmit = (s: AbortSignal): Promise<ForkReadmission> =>
      readmitIsolatedFork(this.#io, { ...input, signal: s }, peers)
    return { kind: 'admitted', peers, readmit }
  }

  async #launch(
    runId: string,
    started: AttachReady,
    db: AttachForkDb,
    signal: AbortSignal,
  ): Promise<LabForkLaunchOutcome> {
    const { supervisor } = this.#deps
    const forkId = db.kind === 'pool' ? db.handle.forkId : db.forkId
    const placement: AttachDbPlacement = db.kind === 'pool' ? db.placement : { kind: 'in_place' }
    const containerName = `kovo-lab-fork-${randomBytes(6).toString('hex')}`
    let named = false
    /** Isolation resources (bridge, cloned servers, relay): reaped once the fork container is gone. */
    const ledger: ForkPgLedger = { runId, created: [] }
    /** Every per-fork clone volume (the SQLite data volume's and each app mount's), named write-ahead. */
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
        let containerGone = !named
        if (named)
          await step(async () => {
            const removed = await supervisor.removeContainerOutcome(undefined, runId, containerName)
            if (removed === 'retained')
              throw new Error(`lab attach fork: container ${containerName} was not removed`)
            forgetAttachForkArtifact(supervisor, runId, { kind: 'container', name: containerName })
            containerGone = true
          })
        // Isolation and the clone go only once their container is gone; retained ones stay named for `recoverAll`.
        if (containerGone) await step(() => stopForkPgIsolation(this.#io, ledger))
        if (containerGone) {
          await reapForkClones(this.#io, runId, clones, step, TEARDOWN_SIGNAL)
          const dir = sentinelDir
          if (dir !== null) await step(() => removeForkSentinelWriteDir(dir))
        }
        if (placement.kind === 'host_staged')
          await step(() => removeAttachSqliteFork(placement.hostDir))
        if (db.kind === 'pool') await step(() => db.handle.dispose())
        throwAll(failures, `lab attach fork ${forkId} teardown failed`)
      })())
    try {
      const readyTimeoutMs = this.#deps.healthTimeoutMs
      let rewrite: LabForkDbEnvLaunch
      let connections: LabUniverseMembers | null = null
      // Every fork, whatever its engine, runs only on its own `--internal` bridge (a pool fork's holds no clone). An
      // attached stack has no run sinkhole: the fork keeps the engine resolver, as its live primary does.
      const servers = db.kind === 'cloned_server' ? db.servers : []
      const resolver = { kind: 'engine_internal' } as const
      const isolate = { runId, servers, peers: db.peers, resolver, readyTimeoutMs, signal }
      const isolation = await startForkPgIsolation(this.#io, isolate, ledger)
      if (db.kind === 'cloned_server') {
        const { env, primaryContainer } = started.template
        const launch = { env, extraEnv: {}, primaryContainer, live: started.live, isolation }
        ;({ rewrite, connections } = pgClonedServerLaunch(launch))
      } else rewrite = db.rewrite
      let stagedConnection: DbConnection | null = null
      let staged: StagedForkMount = { kind: 'none' }
      let volume: AttachForkVolumeMount = { kind: 'live_mounts' }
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
        stagedConnection = {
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
      if (rewrite.kind === 'exact_volume_clone') {
        // The fork mounts its own clone of the live data volume with `S_0` moved over the live file path.
        const { volume: live, liveFile, forkFile } = rewrite
        const into: LabPrimaryVolume = {
          ...live,
          volumeName: labDataVolumeName(runId, 'fork', randomBytes(4).toString('hex')),
        }
        const imageName = started.template.image
        const copy = { runId, imageName, fromVolume: live.volumeName, into, liveFile }
        await cloneAttachForkVolume(this.#io, copy, clones, signal)
        const install = { runId, forkVolume: into, imageName, liveFile, forkFile }
        await installForkSqliteSnapshot(this.#docker, install, signal)
        volume = { kind: 'clone', live, cloneName: into.volumeName }
      }
      const { forkUser, template } = started
      const sentinel = this.#deps.fsSentinelFor(runId)
      sentinelDir = mintForkSentinelWriteDir(sentinel, template.mounts)
      const { primaryMounts } = admissionMounts(template.mounts, { cloned: null, sentinel })
      const app = {
        runId,
        mounts: primaryMounts.filter(m => !isClonedLiveVolume(m, volume)),
        forkUser,
        primary: template.primaryContainer,
        bindImage: relayImageOf(this.#deps.relayImage),
      }
      const ownMounts = await cloneForkAppMounts(this.#io, app, clones, signal)
      if (sentinelDir !== null) ownMounts.push(...sentinelDir.own)
      const argv = buildAttachForkRunArgs({
        ...started,
        runId,
        containerName,
        rewrite,
        staged,
        volume,
        ownMounts,
        forkNetwork: { kind: 'isolated', name: isolation.network },
        owner: supervisor.ownerExtraLabels(),
        env: this.#deps.env,
      })
      assertSandboxRuleArgv(argv, 'lab')
      const readmission = await db.readmit(signal)
      if (readmission.kind === 'unavailable') {
        await dispose()
        return readmission
      }
      writeAheadAttachFork(supervisor, runId, { kind: 'container', name: containerName })
      named = true
      await this.#deps.exec.run(argv, signal)
      const { internalPort, originBase } = started.template
      const relay = {
        runId,
        liveNetwork: started.network,
        forkNetwork: isolation.network,
        target: containerName,
        port: internalPort,
        exposure: { kind: 'loopback_publish', bind: originBase.bind },
        image: this.#deps.relayImage,
        readyTimeoutMs,
        signal,
      } as const
      const published = (await startForkIngressRelay(this.#io, relay, ledger)).container
      if (connections === null) {
        if (db.kind !== 'pool') throw new Error(`lab attach fork ${forkId}: no clone connections`)
        connections = stagedConnection === null ? db.handle.connections : [stagedConnection]
      }
      const port = await this.#publishedPort(published, internalPort, originBase.bind, signal)
      const origin = forkOriginAt(originBase, port)
      const { healthPath } = started
      const health = { origin, healthPath, timeoutMs: this.#deps.healthTimeoutMs, containerName }
      await waitForForkHealthOrExit(this.#docker, health, signal)
      const fork: LabForkUniverse = {
        forkId,
        backend: db.kind === 'pool' ? db.handle.backend : 'cloned_server',
        origin,
        containerName,
        connections,
        fsSentinel: forkFsSentinelOf(sentinelDir),
        dispose,
      }
      return { kind: 'forked', fork, readmit: db.readmit }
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

  /** The attach executor as a `DockerRunner` (every argv admitted by the sandbox rule under its own role). */
  readonly #docker: DockerRunner = (argv, signal, role) => {
    assertSandboxRuleArgv(argv, role ?? 'lab')
    return this.#deps.exec.run(argv, signal ?? TEARDOWN_SIGNAL)
  }

  /** The ephemeral loopback host port the engine bound for the fork's `internalPort` (fail closed: exactly one). */
  async #publishedPort(
    container: string,
    internalPort: number,
    bind: LoopbackBind,
    signal: AbortSignal,
  ): Promise<number> {
    const raw = await this.#run(
      ['inspect', '--type', 'container', '--format', '{{json .NetworkSettings.Ports}}', container],
      signal,
    )
    const bindings = asRecord(JSON.parse(raw.trim()) as unknown)[`${internalPort}/tcp`]
    const ports = (Array.isArray(bindings) ? bindings : [])
      .map(b => asRecord(b))
      .filter(b => asString(b.HostIp) === bind)
      .map(b => Number(asString(b.HostPort)))
    const [port] = ports
    if (ports.length !== 1 || port === undefined || !Number.isInteger(port) || port <= 0)
      throw new Error(
        `lab attach fork: ${container} has no single loopback binding for ${internalPort}/tcp`,
      )
    return port
  }
}
