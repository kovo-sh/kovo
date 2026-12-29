/**
 * Engine-agnostic per-fork cloned database servers on per-fork `--internal` networks (`layer: runtime`, shared by
 * `lab-fork-coordinator.ts` through `lab-fork-pg-route.ts`). A fork never shares a network, a
 * server, a role or a socket with a live database server: it runs on its own bridge, where its own server answers every
 * name the live one answers, so no DNS spelling, IP format, config file or role change can reach the live one. Each
 * engine plugs in one {@link ClonedServerAdapter} (`lab-fork-pg-server.ts`: PostgreSQL) for what only it knows: its
 * own attested settings, its `S_0` dump + restore, its server command and its readiness probe.
 *
 *   - {@link inspectClonedServerSpec}: the live server as the engine and the server attest it: image, its mounts and
 *     image `VOLUME`s, the data directory owner (`uid:gid`, never root), and every DNS name it (and each host-known
 *     front of it, a booted lab's `kovo-db-tap`) answers on the live network; the adapter adds the server's own facts.
 *   - {@link freezeServerS0}: once per live server per run, the adapter's staged dump restored into a labelled `S_0`
 *     data volume by a `--rm --network none` init container on the server's own image.
 *   - {@link startForkIsolation}: a fresh `kovo-lab-forknet-<hex>` `--internal` bridge (`inhibit_ipv4`: no gateway
 *     address, so no host service answers on it) and, per server, a volume clone of `S_0` served by a hardened
 *     container ONLY on that bridge (non-root, `--cap-drop ALL`, `no-new-privileges`, `--read-only`) answering every
 *     attested live name with `--network-alias`; a booted lab's fork gets its own `kovo-net-sinkhole` there, and every
 *     attested bridgeable live peer (never a live server or a front of one) is dual-homed onto it
 *     (`lab-fork-pg-bridge.ts`).
 *   - Every container and volume is named in the run's write-ahead record before it is created; the bridge carries the
 *     run's `dev.kovo.lab` / `dev.kovo.run` labels from its atomic creation (`ContainerSupervisor.recover` reaps it by
 *     label). {@link stopForkIsolation} reaps every resource the ledger holds, whatever step failed.
 */
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { join, posix } from 'node:path'
import type { EngineEndpoint, HostEngineEndpoint } from '../../core/ports/engine-endpoint.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { LAB_PROXY_IMAGE_DEFAULT } from '../../lab-proxy.ts'
import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import {
  connectForkBridgePeers,
  disconnectForkBridgePeer,
  removeForkBridge,
  startForkSinkhole,
} from './lab-fork-pg-bridge.ts'
import type { ForkPgResolverPlan } from './lab-fork-pg-bridge.ts'
import type { PgForkBridgePeer } from './lab-fork-pg-peers.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import { startOpaqueSiblingClones } from './lab-fork-opaque-clone.ts'
import type { OpaqueSiblingClone } from './lab-fork-opaque-clone.ts'
import type { OpaqueSiblingS0 } from './lab-fork-opaque-sibling.ts'
import { readyOrExit } from './lab-fork-ready.ts'
import { shortId } from './lab-db-anchor.ts'
import { engineItems, readEngineList, readEngineStrings } from './lab-engine-list.ts'
import {
  LAB_MOUNT_CLONE_SUBPATH,
  copyIntoLabVolumeClone,
  copyMountIntoLabVolumeClone,
  createLabVolumeClone,
  dataCloneMount,
  labVolumeCloneLabels,
  removeForkVolume,
  settleForkSteps,
} from './lab-fork-volume-clone.ts'
import type { LabDataCloneLayout } from './lab-fork-volume-clone.ts'
import { createLabNetworkOnSubnetSlot, labOwnerLabelArgs } from './lab-proxy-container-args.ts'
import type { LabContainerResolver } from './lab-proxy-container-args.ts'
import {
  LAB_LABELS,
  assertSafeLabImageReference,
  assertValidNonRootNumericUser,
} from './lab-proxy-spec.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import { sha256OfParts } from './lab-s0-universe.ts'
import type { Sha256Hex } from './lab-s0-universe.ts'
import { isPlainHostAlias } from './sandbox-rule-add-host.ts'
import { LOGGED, UNLOGGED } from './sandbox-rule-log-driver.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { sha256OfFile } from './vm/vm-template-store.ts'

/** A live server-backed connection (the server's admitted client identity): every engine but SQLite. */
export type ClonedServerLive = Extract<DbConnection, { engine: 'postgres' | 'mysql' | 'mariadb' }>

/** Whether a connection's engine runs as a server a fork can clone (narrows it to {@link ClonedServerLive}). */
export function isClonedServerEngine(conn: DbConnection): conn is ClonedServerLive {
  switch (conn.engine) {
    case 'postgres':
    case 'mysql':
    case 'mariadb':
      return true
    case 'sqlite':
      return false
    default:
      return assertNever(conn)
  }
}

/** What the cloned-server choreography needs from the run's supervisor: its write-ahead ledger, labels and reaper. */
export type ForkSupervisor = Pick<
  ContainerSupervisor,
  'stateDir' | 'claimArtifact' | 'releaseArtifact' | 'ownerExtraLabels' | 'removeContainerOutcome'
>

/**
 * The engines and run handles every step runs through: the live target is read on `live`, and everything a fork is made
 * of is started, copied and removed on `pod`. A container id of one names nothing on the other unless both are the host's.
 */
export interface ForkIo {
  readonly live: { readonly endpoint: HostEngineEndpoint; readonly exec: DbPlantExecutor }
  readonly pod: { readonly endpoint: EngineEndpoint; readonly docker: DockerRunner }
  readonly supervisor: ForkSupervisor
}

/** A fork's {@link ForkIo} beside its live target, on the host's own engine. */
export const hostForkIo = (host: {
  readonly docker: DockerRunner
  readonly exec: DbPlantExecutor
  readonly supervisor: ForkSupervisor
}): ForkIo => ({
  live: { endpoint: { kind: 'host' }, exec: host.exec },
  pod: { endpoint: { kind: 'host' }, docker: host.docker },
  supervisor: host.supervisor,
})

/** What a step that copies a volume or a file of the fork runs through: the pod's engine, and the live one it reads. */
export const forkVolumeIo = ({ live, pod, supervisor }: ForkIo) => ({
  ...{ docker: pod.docker, exec: live.exec, supervisor },
})

/** One live server as the container engine attests it (the adapter's engine facts join it in {@link ClonedServerSpec}). */
export interface ClonedServerBase {
  readonly live: ClonedServerLive
  /** The live container's full 64-hex engine id (`inspect` `Id`): a fork's mount check never skips it as vanished. */
  readonly liveId: string
  /** The live container's image id: the clone runs the same server binary and extensions. */
  readonly image: string
  readonly port: number
  /** The data directory owner's numeric `uid:gid` (never root): the clone runs as it. */
  readonly user: string
  readonly dataDirectory: string
  /** The deepest live mount or image `VOLUME` covering the data directory (the data directory itself when none does). */
  readonly dataMount: string
  /** Absolute socket directories the server listens on. */
  readonly socketDirs: readonly string[]
  readonly mounts: readonly AttachMount[]
  /** Every DNS name the server and its fronts answer on the live network (sorted, plain host aliases). */
  readonly aliases: readonly string[]
}

/** One live server's full spec: the engine-agnostic base, its engine's own connection type and attested facts `X`. */
export type ClonedServerSpec<
  L extends ClonedServerLive = ClonedServerLive,
  X extends object = object,
> = ClonedServerBase & { readonly live: L } & X

/** The server's own answers to {@link ClonedServerAdapter.inspectEngine}. */
export interface ClonedServerEngineFacts<X extends object> {
  readonly port: number
  readonly dataDirectory: string
  readonly socketDirs: readonly string[]
  readonly facts: X
}

/** What the `S_0` init container restores: its `--env` entries, bind-mounted staged files and `sh -c` script. */
export interface ClonedServerS0Restore {
  readonly env: readonly string[]
  readonly files: readonly { readonly source: string; readonly target: string }[]
  readonly script: string
}

/** The engine-specific half of a cloned-server fork; every value is byte-stable per engine (names, labels, argv). */
export interface ClonedServerAdapter<
  L extends ClonedServerLive = ClonedServerLive,
  X extends object = object,
> {
  readonly engine: L['engine']
  /** Socket directories the engine's packaged images listen on (a primary mounting one is refused). */
  readonly packagedSocketDirs: readonly string[]
  /** Resource name prefixes and role labels: `S_0` volume / init container / staging dir, clone volume / container. */
  readonly names: {
    readonly s0Volume: string
    readonly s0Init: string
    readonly s0Staging: string
    readonly s0Role: string
    readonly cloneVolume: string
    readonly clone: string
    readonly cloneRole: string
  }
  /** The connection as this engine's own type (the caller already matched `engine`). */
  liveOf(conn: ClonedServerLive): L
  /** The server's own facts through `run` (every argv admitted), plus whatever the adapter's freeze needs later. */
  inspectEngine(input: {
    readonly exec: DbPlantExecutor
    readonly live: L
    readonly run: (argv: string[]) => Promise<string>
    readonly signal: AbortSignal
  }): Promise<ClonedServerEngineFacts<X>>
  /** Dump the live server into private files under `stagingDir` (mode `0644` for the init uid) and say how to restore. */
  stageS0(
    io: ForkIo,
    input: {
      readonly spec: ClonedServerSpec<L, X>
      readonly identities: readonly L[]
      readonly stagingDir: string
      readonly signal: AbortSignal
    },
  ): Promise<ClonedServerS0Restore>
  /** The clone's `--entrypoint` and its arguments after the image (listening on every address of the fork bridge). */
  serverCommand(spec: ClonedServerSpec<L, X>): {
    readonly entrypoint: string
    readonly args: string[]
  }
  /** The `docker exec` readiness probe argv of a started clone. */
  readinessProbe(container: string, spec: ClonedServerSpec<L, X>): string[]
}

/** A live server's frozen `S_0` data volume and the adapter that froze (and clones) it. */
export interface ClonedServerS0<
  L extends ClonedServerLive = ClonedServerLive,
  X extends object = object,
> {
  readonly spec: ClonedServerSpec<L, X>
  readonly volume: string
  /** Where `volume` holds what belongs at the spec's `dataMount`; every clone of it is laid out the same. */
  readonly layout: LabDataCloneLayout
  /** Over the image, the staged dump and the script that restored the volume from it. */
  readonly digest: Sha256Hex
  readonly adapter: ClonedServerAdapter<L, X>
}

/** The registered adapter for a connection's engine, or `none` (SQLite, or a server engine nothing registers yet). */
export function clonedServerAdapterFor(
  adapters: readonly ClonedServerAdapter[],
  conn: DbConnection,
):
  | {
      readonly kind: 'adapter'
      readonly adapter: ClonedServerAdapter
      readonly live: ClonedServerLive
    }
  | { readonly kind: 'none' } {
  if (!isClonedServerEngine(conn)) return { kind: 'none' }
  const adapter = adapters.find(a => a.engine === conn.engine)
  return adapter === undefined ? { kind: 'none' } : { kind: 'adapter', adapter, live: conn }
}

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
const asString = (value: unknown): string => (typeof value === 'string' ? value : '')

const hex = (): string => randomBytes(6).toString('hex')

/** Absolute, normalized and safe inside one `--mount` / `--tmpfs` / `--env` value. */
export function assertPlainPath(path: string, what: string): string {
  const plain =
    posix.isAbsolute(path) &&
    posix.normalize(path) === path &&
    ![',', '"', ':', '\n', '\r', '\u0000'].some(ch => path.includes(ch))
  if (!plain)
    throw new Error(`lab fork server: ${what} ${JSON.stringify(path)} is not a plain path`)
  return path
}

async function runAdmitted(
  exec: DbPlantExecutor,
  argv: string[],
  signal: AbortSignal,
): Promise<string> {
  assertSandboxRuleArgv(argv, 'lab')
  return exec.run(argv, signal)
}

async function inspectDoc(
  exec: DbPlantExecutor,
  container: string,
  signal: AbortSignal,
): Promise<Record<string, unknown>> {
  const raw = await runAdmitted(
    exec,
    ['inspect', '--type', 'container', '--format', '{{json .}}', container],
    signal,
  )
  return asRecord(JSON.parse(raw.trim()) as unknown)
}

/** The ONE endpoint on `networkName` (by name or id) of a networks map; anything else throws. */
export function endpointOn(
  networks: unknown,
  networkName: string,
  who: string,
): Record<string, unknown> {
  const matches = Object.entries(asRecord(networks))
    .filter(([key, ep]) => key === networkName || asRecord(ep).NetworkID === networkName)
    .map(([, ep]) => asRecord(ep))
  const [ep] = matches
  if (matches.length !== 1 || ep === undefined)
    throw new Error(`lab fork server: ${who} has ${matches.length} endpoints on ${networkName}`)
  return ep
}

/** Every DNS name the engine answers for an inspected container on `networkName` (plain aliases, else throws). */
export function attestedNames(
  doc: Record<string, unknown>,
  networkName: string,
  who: string,
): string[] {
  const id = asString(doc.Id)
  const name = asString(doc.Name)
  if (id.length < 12 || name === '')
    throw new Error(`lab fork server: ${who} has no container id / name`)
  const ep = endpointOn(asRecord(doc.NetworkSettings).Networks, networkName, who)
  const names = [
    ...engineItems(readEngineStrings(ep.Aliases, 'Aliases')),
    ...engineItems(readEngineStrings(ep.DNSNames, 'DNSNames')),
    name.startsWith('/') ? name.slice(1) : name,
    shortId(id),
  ]
  const unplain = names.filter(alias => !isPlainHostAlias(alias))
  if (unplain.length > 0)
    throw new Error(`lab fork server: ${who} answers names ${unplain.join(', ')} no fork can alias`)
  return names
}

/** The live server's volume and bind mounts; a `.Mounts` that is no list throws (it would hide them all). */
function mountsOf(doc: Record<string, unknown>): AttachMount[] {
  const mounts: AttachMount[] = []
  for (const raw of engineItems(readEngineList(doc.Mounts, '.Mounts'))) {
    const m = asRecord(raw)
    const target = asString(m.Destination)
    const readOnly = m.RW === false
    if (m.Type === 'volume')
      mounts.push({ kind: 'volume', name: asString(m.Name), target, readOnly })
    else if (m.Type === 'bind')
      mounts.push({ kind: 'bind', source: asString(m.Source), target, readOnly })
  }
  return mounts
}

/** Whether absolute path `outer` is `inner` or one of its ancestors. */
const covers = (outer: string, inner: string): boolean => {
  const o = posix.normalize(outer)
  return o === '/' || inner === o || inner.startsWith(`${o}/`)
}

/**
 * The clone volume's target: the deepest live mount target or image `VOLUME` (`Config.Volumes`) covering the data
 * directory, else the data directory itself, so an anonymous image volume (`/var/lib/<engine>`) never shadows it.
 */
function dataMountOf(
  doc: Record<string, unknown>,
  mounts: readonly AttachMount[],
  dataDir: string,
): string {
  const volumes = Object.keys(asRecord(asRecord(doc.Config).Volumes))
  let covering: string | null = null
  for (const target of [...mounts.map(m => m.target), ...volumes]) {
    const t = posix.normalize(target)
    if (covers(t, dataDir) && (covering === null || t.length > covering.length)) covering = t
  }
  return assertPlainPath(covering ?? dataDir, 'data mount')
}

/**
 * Inspect one live server on `networkName`: its container (image, mounts, image volumes, names), each of its `fronts`
 * (their names on the same network fold into the aliases), the adapter's engine facts and the data directory owner.
 * Any unattestable fact throws.
 */
export async function inspectClonedServerSpec<L extends ClonedServerLive, X extends object>(
  adapter: ClonedServerAdapter<L, X>,
  exec: DbPlantExecutor,
  input: {
    readonly live: L
    readonly networkName: string
    readonly fronts: (serverNames: readonly string[]) => readonly string[]
    readonly signal: AbortSignal
  },
): Promise<ClonedServerSpec<L, X>> {
  const { live, networkName, signal } = input
  const doc = await inspectDoc(exec, live.container, signal)
  const image = assertSafeLabImageReference(
    asString(doc.Image),
    `lab fork ${adapter.engine} server image`,
  )
  const serverNames = attestedNames(
    doc,
    networkName,
    `${adapter.engine} container ${live.container}`,
  )
  const aliases = new Set(serverNames)
  for (const front of input.fronts(serverNames)) {
    const frontDoc = await inspectDoc(exec, front, signal)
    for (const alias of attestedNames(frontDoc, networkName, `${adapter.engine} front ${front}`))
      aliases.add(alias)
  }
  const run = (argv: string[]): Promise<string> => runAdmitted(exec, argv, signal)
  const engine = await adapter.inspectEngine({ exec, live, run, signal })
  const dataDirectory = assertPlainPath(engine.dataDirectory, 'data directory')
  const socketDirs = engine.socketDirs.map(dir => assertPlainPath(dir, 'socket directory'))
  const owner = (await run(['exec', live.container, 'stat', '-c', '%u:%g', dataDirectory])).trim()
  const user = assertValidNonRootNumericUser(
    owner,
    `lab fork ${adapter.engine} data directory owner`,
  )
  const liveId = asString(doc.Id)
  // @syntactic-regex: wire-grammar (the engine's full container `Id`)
  if (!/^[0-9a-f]{64}$/.test(liveId))
    throw new Error(
      `lab fork server: ${adapter.engine} container ${live.container} has no full engine id`,
    )
  const mounts = mountsOf(doc)
  const base = {
    live,
    liveId,
    image,
    port: engine.port,
    user,
    dataDirectory,
    dataMount: dataMountOf(doc, mounts, dataDirectory),
    socketDirs,
    mounts,
    aliases: [...aliases].sort(),
  }
  return { ...engine.facts, ...base }
}

function labelArgs(io: ForkIo, runId: string, role: string): string[] {
  return labVolumeCloneLabels(runId, {
    [LAB_LABELS.role]: role,
    ...io.supervisor.ownerExtraLabels(),
  })
}

async function removeContainer(io: ForkIo, runId: string, name: string): Promise<void> {
  const removed = await io.supervisor.removeContainerOutcome(undefined, runId, name)
  if (removed === 'retained') throw new Error(`lab fork server: container ${name} was not removed`)
  io.supervisor.releaseArtifact(runId, { kind: 'container', name, scope: 'fork' }, removed)
}

async function removeVolume(io: ForkIo, runId: string, name: string): Promise<void> {
  await removeForkVolume(io.pod.docker, { volumeName: name }, new AbortController().signal)
  io.supervisor.releaseArtifact(runId, { kind: 'volume', name, scope: 'fork' }, 'removed')
}

const throwAll = (failures: readonly unknown[], message: string): void => {
  if (failures.length === 1) throw failures[0]
  if (failures.length > 1) throw new AggregateError(failures, message)
}

/**
 * Freeze one live server's `S_0`: the adapter stages its dump in a private staging dir under the run state dir, then a
 * fresh labelled volume is restored inside a `--rm --network none` init container on the server's image (as the data
 * directory owner), and the staging dir is removed in `finally`. Any failure reaps the init container and the volume.
 */
export async function freezeServerS0<L extends ClonedServerLive, X extends object>(
  adapter: ClonedServerAdapter<L, X>,
  io: ForkIo,
  input: {
    readonly runId: string
    readonly spec: ClonedServerSpec<L, X>
    /** Every attested client identity of this server (the spec's own included). */
    readonly identities: readonly L[]
    readonly signal: AbortSignal
  },
): Promise<ClonedServerS0<L, X>> {
  const { runId, spec, signal } = input
  const { names } = adapter
  const stagingDir = mkdtempSync(join(io.supervisor.stateDir, names.s0Staging))
  const volume = `${names.s0Volume}${hex()}`
  const init = `${names.s0Init}${hex()}`
  let initNamed = false
  let volumeNamed = false
  try {
    const restore = await adapter.stageS0(io, {
      spec,
      identities: input.identities,
      stagingDir,
      signal,
    })
    const staged: string[] = []
    for (const { source } of restore.files) staged.push(await sha256OfFile(source, signal))
    const digest = sha256OfParts([spec.image, restore.script, staged])
    const labels = labelArgs(io, runId, names.s0Role)
    io.supervisor.claimArtifact(runId, { kind: 'volume', name: volume, scope: 'fork' })
    volumeNamed = true
    await createLabVolumeClone(io.pod.docker, { volumeName: volume, labels }, signal)
    const binds = restore.files.flatMap(({ source, target }) => [
      '--mount',
      `type=bind,source=${assertPlainPath(source, 'S_0 staged file')},target=${target},readonly`,
    ])
    const argv = [
      ...['run', '--rm', '--pull=never', '--name', init, '--network', 'none', '--user', spec.user],
      ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only'],
      ...['--tmpfs', '/tmp', ...labels, ...UNLOGGED],
      ...restore.env.flatMap(entry => ['--env', entry]),
      ...['--mount', `type=volume,source=${volume},target=${spec.dataMount}`, ...binds],
      ...['--entrypoint', 'sh', '--', spec.image, '-c', restore.script],
    ]
    assertSandboxRuleArgv(argv, 'lab')
    io.supervisor.claimArtifact(runId, { kind: 'container', name: init, scope: 'fork' })
    initNamed = true
    await io.pod.docker(argv, signal)
    io.supervisor.releaseArtifact(
      runId,
      { kind: 'container', name: init, scope: 'fork' },
      'removed',
    )
    return { spec, volume, layout: 'volume_root', digest, adapter }
  } catch (err) {
    const failures: unknown[] = [err]
    if (initNamed) await removeContainer(io, runId, init).catch((e: unknown) => failures.push(e))
    // Also when `volume create` itself rejected: an abort can land after the engine made it.
    if (volumeNamed) await removeVolume(io, runId, volume).catch((e: unknown) => failures.push(e))
    const who = spec.live.container
    throwAll(failures, `lab fork server: freezing S_0 of ${who} and its cleanup failed`)
    throw err
  } finally {
    rmSync(stagingDir, { recursive: true, force: true })
  }
}

/** Remove a frozen `S_0` volume (after every fork cloned from it is gone). */
export async function dropServerS0(io: ForkIo, runId: string, s0: ClonedServerS0): Promise<void> {
  await removeVolume(io, runId, s0.volume)
}

/**
 * One resource a fork's isolation created, in creation order: an engine object, a live peer's or the run proxy's endpoint
 * on the fork bridge (`attachment`, named before it connects), or the fork sinkhole's private sensor dir and host stream.
 */
type ForkResource =
  | { readonly kind: 'network'; readonly name: string }
  | { readonly kind: 'container'; readonly name: string }
  | { readonly kind: 'volume'; readonly name: string }
  | { readonly kind: 'attachment'; readonly network: string; readonly container: string }
  | { readonly kind: 'sensor_dir'; readonly path: string }
  | { readonly kind: 'host_stream'; readonly close: () => Promise<void> }

/** A fork's isolation resources: every step records what it created, {@link stopForkIsolation} reaps them all. */
export interface ForkLedger {
  readonly runId: string
  readonly created: ForkResource[]
}

/**
 * A started fork isolation: its bridge, per frozen live server the clone answering its names there, and the resolver
 * the fork primary launches with (the bridge's own sinkhole, or the engine's).
 */
export interface ForkIsolation {
  readonly network: string
  readonly clones: readonly { readonly live: ClonedServerLive; readonly container: string }[]
  /** Per frozen sibling the clone answering its names there. */
  readonly siblings: readonly OpaqueSiblingClone[]
  readonly resolver: LabContainerResolver
}

/** An isolation as it starts: the siblings in the primary's network namespace are still to join the fork's app. */
export interface StartedForkIsolation extends ForkIsolation {
  /** Once the fork app `container` runs and before it is waited for: the isolation with every sibling clone serving. */
  readonly joinPrimary: (container: string) => Promise<ForkIsolation>
}

/** {@link readyOrExit} on one fixed probe; a clone that never answers is fatal to the fork. */
async function requireReady(
  io: ForkIo,
  input: { readonly containerName: string; readonly argv: string[]; readonly timeoutMs: number },
  signal: AbortSignal,
): Promise<void> {
  const { containerName, timeoutMs } = input
  const outcome = await readyOrExit(io.pod.docker, {
    containerName,
    probeArgv: async () => input.argv,
    timeoutMs,
    attemptTimeoutMs: timeoutMs,
    signal,
  })
  if (outcome.kind === 'timed_out')
    throw new Error(`lab fork server: ${containerName} not ready after ${timeoutMs}ms`, {
      cause: outcome.lastError,
    })
}

/**
 * The hardened `docker run` argv of one cloned server, only on `network`, answering every live name. `/tmp` and every
 * socket dir outside the data mount are tmpfs (one inside it already lives on the clone volume: a second mount at or
 * under it would collide).
 */
function clonedServerRunArgs(
  io: ForkIo,
  input: { runId: string; name: string; network: string; volume: string; s0: ClonedServerS0 },
): string[] {
  const { spec, adapter, layout } = input.s0
  const ownDirs = spec.socketDirs.filter(dir => dir !== '/tmp' && !covers(spec.dataMount, dir))
  const tmpfs = ['/tmp', ...ownDirs].flatMap(dir => ['--tmpfs', dir])
  const { entrypoint, args } = adapter.serverCommand(spec)
  return [
    ...['run', '-d', '--pull=never', '--name', input.name, '--network', input.network],
    ...spec.aliases.flatMap(alias => ['--network-alias', alias]),
    ...['--user', spec.user, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
    ...['--read-only', ...tmpfs, ...labelArgs(io, input.runId, adapter.names.cloneRole)],
    ...LOGGED,
    ...['--mount', dataCloneMount(input.volume, spec.dataMount, layout)],
    ...['--entrypoint', entrypoint, '--', spec.image, ...args],
  ]
}

/** Copy a server's `S_0` into the fresh `volume`, laid out as `S_0` is and owned by the server's own user. */
async function cloneServerS0(
  { pod: { docker } }: ForkIo,
  input: {
    readonly s0: ClonedServerS0
    readonly volume: string
    readonly labels: readonly string[]
    readonly context: string
    readonly helperImage: string
  },
  signal: AbortSignal,
): Promise<void> {
  const { s0, volume: volumeName, labels, context, helperImage } = input
  const { image, user, dataMount: dataDir } = s0.spec
  switch (s0.layout) {
    case 'volume_root': {
      const into = {
        kind: 'volume',
        ...{ volumeName, volumeNonce: '', baselineVolume: null, dataDir, user },
      } as const
      const content = { kind: 'whole' } as const
      const copy = { into, fromVolume: s0.volume, imageName: image, labels, context, content }
      return copyIntoLabVolumeClone(docker, copy, signal)
    }
    case 'clone_subpath': {
      const source = `type=volume,source=${s0.volume},volume-subpath=${LAB_MOUNT_CLONE_SUBPATH}`
      const copy = { volumeName, user, source, imageName: helperImage, labels, context }
      return copyMountIntoLabVolumeClone(docker, copy, signal)
    }
    default:
      return assertNever(s0.layout)
  }
}

/**
 * Create the fork's `--internal` bridge, start its own sinkhole first when the plan names one, and, for every frozen
 * server at once, clone its `S_0` volume, serve the clone ONLY on that bridge and wait until it is ready; then
 * dual-home every attested bridgeable live peer onto it (`lab-fork-pg-bridge.ts`), and start a clone of every frozen
 * sibling, which may dial any of them as it starts (`lab-fork-opaque-sibling.ts`). One that lives in the primary's network
 * namespace starts only with {@link StartedForkIsolation.joinPrimary}. Every resource lands in `ledger`
 * (the caller reaps it with {@link stopForkIsolation} whatever fails).
 */
export async function startForkIsolation(
  io: ForkIo,
  input: {
    readonly runId: string
    readonly servers: readonly ClonedServerS0[]
    /** Frozen siblings, each image by its ref on the pod's engine. */
    readonly siblings: readonly OpaqueSiblingS0[]
    /** The relay image on the pod's engine: it copies `clone_subpath` volumes and probes the siblings' ports. */
    readonly helperImage: string
    readonly env: NodeJS.ProcessEnv
    /** Live peers the bridge carries (`attestPgForkPeers`); never a live server or a front of one. */
    readonly peers: readonly PgForkBridgePeer[]
    readonly resolver: ForkPgResolverPlan
    readonly readyTimeoutMs: number
    readonly signal: AbortSignal
  },
  ledger: ForkLedger,
): Promise<StartedForkIsolation> {
  const { runId, signal } = input
  const network = `kovo-lab-forknet-${hex()}`
  // The one lab-bridge path: an allocator-pinned `10.220.0.0/18` block, `inhibit_ipv4` (no host gateway address).
  // The bridge holds the fork app, one clone per server and sibling, and each bridged peer (run proxy + sinkhole ride the infra headroom).
  const owner = labOwnerLabelArgs(io.supervisor.ownerExtraLabels())
  // Claimed and ledgered before it is created: an aborted `network create` may still leave the bridge to remove.
  io.supervisor.claimArtifact(runId, { kind: 'fork_network', name: network, scope: 'fork' })
  ledger.created.push({ kind: 'network', name: network })
  const { subnet } = await createLabNetworkOnSubnetSlot({
    docker: io.pod.docker,
    runId,
    networkName: network,
    serviceCount: 1 + input.servers.length + input.siblings.length + input.peers.length,
    extraLabelArgs: ['--label', `${LAB_LABELS.role}=fork`, ...owner],
    signal,
  })
  let resolver: LabContainerResolver
  switch (input.resolver.kind) {
    case 'engine_internal':
      resolver = { kind: 'engine_internal', reason: 'sinkhole_not_bound' }
      break
    case 'fork_sinkhole': {
      const { spec } = input.resolver
      resolver = await startForkSinkhole(io, { runId, network, subnet, spec, signal }, ledger)
      break
    }
    default:
      resolver = assertNever(input.resolver)
  }
  const serve = async (s0: ClonedServerS0): Promise<ForkIsolation['clones'][number]> => {
    const { spec, adapter } = s0
    const volume = `${adapter.names.cloneVolume}${hex()}`
    const labels = labelArgs(io, runId, adapter.names.cloneRole)
    io.supervisor.claimArtifact(runId, { kind: 'volume', name: volume, scope: 'fork' })
    ledger.created.push({ kind: 'volume', name: volume })
    await createLabVolumeClone(io.pod.docker, { volumeName: volume, labels }, signal)
    const context = `lab fork ${adapter.engine} S_0 clone`
    await cloneServerS0(io, { s0, volume, labels, context, helperImage: input.helperImage }, signal)
    const name = `${adapter.names.clone}${hex()}`
    const argv = clonedServerRunArgs(io, { runId, name, network, volume, s0 })
    assertSandboxRuleArgv(argv, 'lab')
    io.supervisor.claimArtifact(runId, { kind: 'container', name, scope: 'fork' })
    ledger.created.push({ kind: 'container', name })
    await io.pod.docker(argv, signal)
    const probe = adapter.readinessProbe(name, spec)
    const wait = { containerName: name, argv: probe, timeoutMs: input.readyTimeoutMs }
    await requireReady(io, wait, signal)
    return { live: spec.live, container: name }
  }
  const clones = await settleForkSteps(input.servers.map(serve), 'lab fork server clones', signal)
  await connectForkBridgePeers(io, { network, peers: input.peers, signal }, ledger)
  const { helperImage, env, readyTimeoutMs } = input
  const beside = { siblings: input.siblings, network, helperImage, env, readyTimeoutMs, signal }
  const started = await startOpaqueSiblingClones(io, beside, ledger)
  const isolation = { network, clones, siblings: started.clones, resolver }
  const joinPrimary = async (container: string): Promise<ForkIsolation> => {
    const joined = await started.joinPrimary(container)
    return { ...isolation, siblings: [...isolation.siblings, ...joined] }
  }
  return { ...isolation, joinPrimary }
}

/** The image of an attach run's proxy and of the mount copy helper: the lab proxy's own, or an operator override. */
export type LabForkRelayImage =
  | { readonly kind: 'lab_proxy_default' }
  | { readonly kind: 'override'; readonly image: string }

export function relayImageOf(image: LabForkRelayImage): string {
  switch (image.kind) {
    case 'lab_proxy_default':
      return LAB_PROXY_IMAGE_DEFAULT
    case 'override':
      return image.image
    default:
      return assertNever(image)
  }
}

/** The reap order by kind: servers clone side by side, so the ledger's own order says nothing across kinds. */
const REAP_PHASE: Readonly<Record<ForkResource['kind'], number>> = {
  host_stream: 0,
  attachment: 1,
  container: 2,
  volume: 3,
  sensor_dir: 3,
  network: 4,
}

const REAP_PHASES: readonly number[] = [...new Set(Object.values(REAP_PHASE))].sort((a, b) => a - b)

/**
 * Reap every resource `ledger` holds, phase by phase ({@link REAP_PHASE}), those of one phase side by side: the sinkhole's
 * host stream closed, bridged peers and the run's proxy detached, containers through the supervisor, then volumes and the
 * sensor dir, then the bridge, which every endpoint has left by then. A phase starts once the one before it settled whole.
 * Each resource leaves the ledger and the run record once gone; rejects with every failure (idempotent). A bridge whose
 * peer failed to detach stays ledgered for a retry or recovery.
 */
export async function stopForkIsolation(io: ForkIo, ledger: ForkLedger): Promise<void> {
  const failures: unknown[] = []
  const pinned = new Set<string>()
  for (const phase of REAP_PHASES) {
    const due = ledger.created.filter(resource => REAP_PHASE[resource.kind] === phase)
    const settled = await Promise.allSettled(
      due.map(async resource => {
        await reapForkResource(io, ledger.runId, resource, pinned)
        ledger.created.splice(ledger.created.indexOf(resource), 1)
      }),
    )
    for (const step of settled) if (step.status === 'rejected') failures.push(step.reason)
  }
  throwAll(failures, `lab fork server: reaping the isolation of a run ${ledger.runId} fork failed`)
}

/** Remove one resource; a peer that failed to detach pins its bridge, which is then never removed in this pass. */
async function reapForkResource(
  io: ForkIo,
  runId: string,
  resource: ForkResource,
  pinned: Set<string>,
): Promise<void> {
  switch (resource.kind) {
    case 'container':
      return removeContainer(io, runId, resource.name)
    case 'volume':
      return removeVolume(io, runId, resource.name)
    case 'network':
      if (pinned.has(resource.name))
        throw new Error(`network rm ${resource.name} skipped: a bridged peer failed to detach`)
      return removeForkBridge(io, runId, resource.name)
    case 'attachment': {
      const { network, container } = resource
      try {
        return await disconnectForkBridgePeer(io, network, container, new AbortController().signal)
      } catch (err) {
        pinned.add(network)
        throw err
      }
    }
    case 'sensor_dir':
      rmSync(resource.path, { recursive: true, force: true })
      return
    case 'host_stream':
      return resource.close()
    default:
      return assertNever(resource)
  }
}
