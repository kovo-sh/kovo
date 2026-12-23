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
 *   - DB: the attached stack's live DBs (each Postgres server expanded to its sibling databases; a discovery gap is
 *     `db_discovery_incomplete`, a listing gap `db_sibling_discovery_gap`) are selected ({@link selectForkDbConnections}: every Postgres database, or the one
 *     SQLite file), with ONE `S_0` per engine. Postgres (never the pool): each live server is frozen once per run into
 *     an `S_0` volume and every fork runs ONLY on its own `--internal` bridge with a clone of each server answering its
 *     names (`lab-fork-pg-route.ts`: env verbatim; a primary sharing a socket dir or mount source with a live server is
 *     `db_env_unrewritable`; the bridge carries only this run's host-stamped relays, so any live compose sibling the
 *     primary could dial, or another run's container, is `fork_peers_unreachable`). SQLite
 *     freezes into the shared universe pool (`LabUniversePort`, `VACUUM INTO` a sibling file). A SQLite file
 *     on a writable named volume of the primary (at any depth beneath its target) forks into a per-fork clone of that volume with `S_0` moved over the live file
 *     path (`lab-fork-volume-clone.ts`; the env rides verbatim); a tmpfs / bind / rootfs data dir of the primary
 *     itself streams its sibling snapshot out over `exec base64` into a private
 *     `<stateDir>/attach-sqlite-forks/<forkId>` host dir the fork bind-mounts at `/kovo-sqlite-fork`
 *     (`lab-attach-sqlite-stage.ts`); a foreign SQLite container stays `sqlite_tmpfs_unshareable`.
 *     MySQL / MariaDB are `engine_unforkable` (never a live-DB fallback). Only a SQLite DB env is
 *     rewritten ({@link rewriteForkDbEnv}), failing closed on any value that could still reach a live DB.
 *   - Container: `--cap-drop ALL`, `no-new-privileges`, a non-root numeric `--user`, the stack's own compose network
 *     (never `host`; no live alias) with `--publish 127.0.0.1:0:<port>` (an ephemeral loopback host port), or for a
 *     Postgres fork its own bridge behind a one-way ingress relay that publishes that port instead, zero compose
 *     labels, every argv admitted by `assertSandboxRuleArgv` (a primary's `docker.sock` bind is refused, never copied).
 *     Each fork container is named in a supervisor write-ahead record (network `''`: the operator network is never
 *     removed) before `docker run`, so `ContainerSupervisor.recoverAll` reaps it after a crash.
 *   - Teardown (a fork's `dispose`, `disposeRun`, `disposeAll`, a failed launch) reaps the container through the
 *     supervisor, then its isolation (relay, cloned servers, bridge) and cloned volume (each named write-ahead too),
 *     drops the DB fork, and `disposeRun` drops the run's universe (`S_0` + standby) and frozen server `S_0`s too.
 */
import { randomBytes } from 'node:crypto'
import { posix } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { waitForHealthCheck, DEFAULT_UNPRIVILEGED_LAB_USER } from '../../lab-proxy.ts'
import { originBootFactsOf } from '../../boundary/transport/origin-recovery-probe.ts'
import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import {
  attachPrimaryData,
  buildAttachForkRunArgs,
  forgetAttachForkArtifact,
  liveDirOf,
  writeAheadAttachFork,
} from './lab-attach-fork-launch.ts'
import type {
  AttachForkTemplate,
  AttachForkVolumeMount,
  AttachMount,
  PrimaryUser,
  StagedForkMount,
} from './lab-attach-fork-launch.ts'
import {
  pgClonedServerLaunch,
  rewriteForkDbEnv,
  selectForkDbConnections,
} from './lab-fork-router.ts'
import type {
  LabForkDbEnvLaunch,
  LabForkDbPair,
  LabForkOutcome,
  LabForkPort,
  LabForkUnavailableReason,
  LabForkUniverse,
} from './lab-fork-router.ts'
import type { PgForkBridgePeer } from './lab-fork-pg-peers.ts'
import { admitPgFork, dropClonedForkServers, freezeClonedForkServers } from './lab-fork-pg-route.ts'
import type { PgForkRunServers } from './lab-fork-pg-route.ts'
import { startForkPgIsolation, stopForkPgIsolation } from './lab-fork-pg-server.ts'
import type { ForkPgIsolation, ForkPgLedger, LabForkRelayImage } from './lab-fork-pg-server.ts'
import { startForkIngressRelay } from './lab-fork-cloned-server.ts'
import type { ClonedServerS0 } from './lab-fork-cloned-server.ts'
import { LabForkRunState, TEARDOWN_SIGNAL, throwAll } from './lab-fork-run-state.ts'
import { discoverLabForkLiveDbs, forkDbPairs } from './lab-fork-universe-discovery.ts'
import type { LabForkLiveDbDiscovery } from './lab-fork-universe-discovery.ts'
import {
  copyIntoLabVolumeClone,
  createLabVolumeClone,
  installForkSqliteSnapshot,
  labVolumeCloneLabels,
  removeForkVolume,
} from './lab-fork-volume-clone.ts'
import { labDataVolumeName } from './lab-proxy-container-args.ts'
import { LAB_LABELS } from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import type { LabPrimaryData, LabPrimaryVolume } from './lab-runner-base.ts'
import type {
  LabUniverseForkHandle,
  LabUniverseMembers,
  LabUniversePort,
} from './lab-runner-types.ts'
import {
  ATTACH_SQLITE_FORK_MOUNT,
  attachSqliteForkDir,
  attachSqliteForkFile,
  removeAttachSqliteFork,
  stageAttachSqliteFork,
} from './lab-attach-sqlite-stage.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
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

/** Where the fork's SQLite file lives: in place (shared volume / Postgres) or streamed to a private host dir. */
type AttachDbPlacement =
  | { readonly kind: 'in_place' }
  | { readonly kind: 'host_staged'; readonly snapshotFile: string; readonly hostDir: string }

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

/** One attach fork's DB: a warm-pool checkout (SQLite), or whole clones of every frozen live Postgres server. */
type AttachForkDb =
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
      /** This run's own relays the fork bridge carries under their live names (`attestPgForkPeers`). */
      readonly peers: readonly PgForkBridgePeer[]
    }

/**
 * The attached stack's candidate live DBs (the DB snapshot's `attach_origin` discovery), each Postgres server expanded
 * to its sibling databases; any discovery or listing gap makes the candidate set unattestable (refuse the fork).
 */
export function discoverAttachLiveDbs(
  exec: DbPlantExecutor,
  origin: string,
  signal: AbortSignal,
): Promise<LabForkLiveDbDiscovery> {
  return discoverLabForkLiveDbs(exec, { kind: 'attach_origin', origin }, signal)
}

export interface LabAttachForkDeps {
  readonly exec: DbPlantExecutor
  /** The attached stack's candidate live DBs (live: {@link discoverAttachLiveDbs}). */
  readonly discover: (origin: string, signal: AbortSignal) => Promise<LabForkLiveDbDiscovery>
  readonly supervisor: Pick<
    ContainerSupervisor,
    'stateDir' | 'ownerPid' | 'ownerExtraLabels' | 'removeContainerOutcome'
  >
  readonly universe: Pick<LabUniversePort, 'start' | 'checkout' | 'disposeRun'>
  /** Fork container health wait; the live binding is the cold-boot ceiling (`LAB_COLD_BOOT_DISCOVERY_MAX_MS`). */
  readonly healthTimeoutMs: number
  /** The image of a Postgres fork's one-way ingress relay. */
  readonly relayImage: LabForkRelayImage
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

  /** The run's universe (`S_0` + standby) and frozen Postgres server `S_0`s; both are idempotent. */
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
    const discovery = await this.#deps.discover(origin, signal)
    if (discovery.kind === 'gaps') return { kind: 'unavailable', reason: discovery.reason }
    const selected = selectForkDbConnections(discovery.conns)
    if (selected.kind === 'unavailable') return selected
    const { live } = selected
    const network = await this.#forkNetwork(template, live, signal)
    if (network === null) return { kind: 'unavailable', reason: 'attach_network_ambiguous' }
    // Several selected DBs are all Postgres (`selectForkDbConnections`): only a lone SQLite DB has primary data.
    const primaryData = attachPrimaryData(template, live[0])
    if (live.some(conn => conn.engine === 'sqlite') && template.user.kind === 'root')
      return { kind: 'unavailable', reason: 'sqlite_root_owned' }
    // An attached stack runs no kovo-db-tap: its servers answer their own names.
    const freeze = { runId, live, networkName: network, fronts: () => [], signal }
    // ONE `S_0` per universe: the frozen Postgres servers, else the warm pool (never both).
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

  /**
   * The primary's one network, else the ONE network it shares with every live DB container (each DB container shares
   * exactly one network with the primary, and it is the same one for all); null when still ambiguous.
   */
  async #forkNetwork(
    t: AttachForkTemplate,
    live: LabUniverseMembers,
    signal: AbortSignal,
  ): Promise<string | null> {
    if (t.networks.length === 1) return t.networks[0]!
    let network: string | null = null
    for (const container of new Set(live.map(conn => conn.container))) {
      if (container === t.primaryContainer.id || container === t.primaryContainer.name) return null
      const raw = await this.#run(
        ['inspect', '--format', '{{json .NetworkSettings.Networks}}', container],
        signal,
      )
      const dbNetworks = new Set(Object.keys(asRecord(JSON.parse(raw.trim()) as unknown)))
      const shared = t.networks.filter(n => dbNetworks.has(n))
      if (shared.length !== 1 || (network !== null && network !== shared[0])) return null
      network = shared[0]!
    }
    return network
  }

  async #forkIn(runId: string, started: AttachReady, signal: AbortSignal): Promise<LabForkOutcome> {
    const { template, pg } = started
    if (pg.kind === 'frozen') {
      const { servers } = pg
      const { network: networkName } = started
      const { primaryContainer: primary, mounts: primaryMounts } = template
      const peerIds = this.#bridgePeers.get(runId) ?? new Set<string>() // unattested: only this run's own relays
      const admit = { runId, networkName, primary, primaryMounts, servers, signal }
      const admission = await admitPgFork(this.#io, { ...admit, externalBridgePeerIds: peerIds })
      if (admission.kind === 'unavailable') return admission
      const forkId = `kovo-pgfork-${randomBytes(8).toString('hex')}`
      const db = { kind: 'cloned_server', forkId, servers, peers: admission.peers } as const
      return { kind: 'forked', fork: await this.#launch(runId, started, db, signal) }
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
    // The pool never forks Postgres (a Postgres universe forks its cloned servers above): refuse it all the same.
    if (rewrite.kind === 'refused' || rewrite.kind === 'cloned_server') {
      await checkout.handle.dispose()
      const reason = rewrite.kind === 'refused' ? rewrite.reason : 'db_env_unrewritable'
      return { kind: 'unavailable', reason }
    }
    const db = { kind: 'pool', handle: checkout.handle, rewrite, placement } as const
    return { kind: 'forked', fork: await this.#launch(runId, started, db, signal) }
  }

  async #launch(
    runId: string,
    started: AttachReady,
    db: AttachForkDb,
    signal: AbortSignal,
  ): Promise<LabForkUniverse> {
    const { supervisor } = this.#deps
    const forkId = db.kind === 'pool' ? db.handle.forkId : db.forkId
    const placement: AttachDbPlacement = db.kind === 'pool' ? db.placement : { kind: 'in_place' }
    const containerName = `kovo-lab-fork-${randomBytes(6).toString('hex')}`
    let named = false
    /** Isolation resources (bridge, cloned servers, relay): reaped once the fork container is gone. */
    const ledger: ForkPgLedger = { runId, created: [] }
    /** The cloned data volume: named write-ahead before `volume create`, `created` once the engine made it. */
    let clone: { readonly volume: LabPrimaryVolume; created: boolean } | undefined
    let teardown: Promise<void> | null = null
    const dispose = (): Promise<void> =>
      (teardown ??= (async () => {
        const failures: unknown[] = []
        let containerGone = !named
        if (named) {
          try {
            const removed = await supervisor.removeContainerOutcome(undefined, runId, containerName)
            if (removed === 'retained')
              throw new Error(`lab attach fork: container ${containerName} was not removed`)
            forgetAttachForkArtifact(supervisor, runId, { kind: 'container', name: containerName })
            containerGone = true
          } catch (error) {
            failures.push(error)
          }
        }
        // Isolation and the clone go only once their container is gone; retained ones stay named for `recoverAll`.
        if (containerGone)
          try {
            await stopForkPgIsolation(this.#io, ledger)
          } catch (error) {
            failures.push(error)
          }
        if (clone !== undefined && containerGone) {
          const { volume, created } = clone
          try {
            if (created) await removeForkVolume(this.#docker, volume, TEARDOWN_SIGNAL)
            forgetAttachForkArtifact(supervisor, runId, { kind: 'volume', name: volume.volumeName })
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
          if (db.kind === 'pool') await db.handle.dispose()
        } catch (error) {
          failures.push(error)
        }
        throwAll(failures, `lab attach fork ${forkId} teardown failed`)
      })())
    try {
      const readyTimeoutMs = this.#deps.healthTimeoutMs
      let rewrite: LabForkDbEnvLaunch
      let isolation: ForkPgIsolation | null = null
      let connections: LabUniverseMembers | null = null
      if (db.kind === 'cloned_server') {
        // An attached stack has no run sinkhole: the fork keeps the engine resolver, as its live primary does.
        const { servers, peers } = db
        const resolver = { kind: 'engine_internal' } as const
        const isolate = { runId, servers, peers, resolver, readyTimeoutMs, signal }
        isolation = await startForkPgIsolation(this.#io, isolate, ledger)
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
        const live = rewrite.volume
        const into: LabPrimaryVolume = {
          ...live,
          volumeName: labDataVolumeName(runId, 'fork', randomBytes(4).toString('hex')),
        }
        clone = { volume: into, created: false }
        await this.#cloneVolume(runId, started.template.image, live, clone, rewrite, signal)
        volume = { kind: 'clone', live, cloneName: into.volumeName }
      }
      const argv = buildAttachForkRunArgs({
        ...started,
        runId,
        containerName,
        rewrite,
        staged,
        volume,
        forkNetwork:
          isolation === null
            ? { kind: 'live_published', name: started.network }
            : { kind: 'isolated', name: isolation.network },
        owner: supervisor.ownerExtraLabels(),
        env: this.#deps.env,
      })
      assertSandboxRuleArgv(argv, 'lab')
      writeAheadAttachFork(supervisor, runId, { kind: 'container', name: containerName })
      named = true
      await this.#deps.exec.run(argv, signal)
      const { internalPort } = started.template
      const published =
        isolation === null
          ? containerName
          : (
              await startForkIngressRelay(
                this.#io,
                {
                  runId,
                  liveNetwork: started.network,
                  forkNetwork: isolation.network,
                  target: containerName,
                  port: internalPort,
                  exposure: { kind: 'loopback_publish' },
                  image: this.#deps.relayImage,
                  readyTimeoutMs,
                  signal,
                },
                ledger,
              )
            ).container
      if (connections === null) {
        if (db.kind !== 'pool') throw new Error(`lab attach fork ${forkId}: no clone connections`)
        connections = stagedConnection === null ? db.handle.connections : [stagedConnection]
      }
      const port = await this.#publishedPort(published, internalPort, signal)
      const origin = `http://127.0.0.1:${port}`
      await waitForHealthCheck(
        origin,
        started.healthPath,
        this.#deps.healthTimeoutMs,
        Date.now(),
        signal,
      )
      return {
        forkId,
        backend: db.kind === 'pool' ? db.handle.backend : 'cloned_server',
        origin,
        containerName,
        connections,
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

  /** The attach executor as a `DockerRunner` (every argv admitted by the sandbox rule under its own role). */
  readonly #docker: DockerRunner = (argv, signal, role) => {
    assertSandboxRuleArgv(argv, role ?? 'lab')
    return this.#deps.exec.run(argv, signal ?? TEARDOWN_SIGNAL)
  }

  /**
   * Names `clone` write-ahead, creates it labelled `role=fork`, copies the live volume into it and installs the fork's
   * `S_0` file over the live file path (its live journals removed); `clone.created` lets teardown remove it.
   */
  async #cloneVolume(
    runId: string,
    imageName: string,
    live: LabPrimaryVolume,
    clone: { readonly volume: LabPrimaryVolume; created: boolean },
    rewrite: Extract<LabForkDbEnvLaunch, { kind: 'exact_volume_clone' }>,
    signal: AbortSignal,
  ): Promise<void> {
    const { supervisor } = this.#deps
    const into = clone.volume
    const labels = labVolumeCloneLabels(runId, {
      [LAB_LABELS.role]: 'fork',
      ...supervisor.ownerExtraLabels(),
    })
    writeAheadAttachFork(supervisor, runId, { kind: 'volume', name: into.volumeName })
    await createLabVolumeClone(this.#docker, { volumeName: into.volumeName, labels }, signal)
    clone.created = true
    const context = 'lab attach fork volume clone'
    const copy = { into, fromVolume: live.volumeName, imageName, labels, context }
    await copyIntoLabVolumeClone(this.#docker, copy, signal)
    const { liveFile, forkFile } = rewrite
    const install = { runId, forkVolume: into, imageName, liveFile, forkFile }
    await installForkSqliteSnapshot(this.#docker, install, signal)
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
 * A SQLite fork whose primary data dir is unshareable (no named volume at the file's dir) is host-staged when the live
 * file is the primary's own; a foreign SQLite container (or any other engine) stays in place, so its env rewrite still
 * refuses `sqlite_tmpfs_unshareable`.
 */
function attachDbPlacement(
  started: Extract<AttachStart, { kind: 'ready' }>,
  pairs: readonly [LabForkDbPair, ...LabForkDbPair[]],
  stateDir: string,
  forkId: string,
): AttachDbPlacement {
  const { template, primaryData } = started
  const { id, name } = template.primaryContainer
  const [{ live, fork }] = pairs
  if (pairs.length !== 1) return { kind: 'in_place' }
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
