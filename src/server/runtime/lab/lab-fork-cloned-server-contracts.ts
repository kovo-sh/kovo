/**
 * The shared contracts of a fork's cloned database servers (`lab-fork-cloned-server.ts`): the engines and run handles
 * every step runs through, one live server's attested spec, its frozen `S_0`, and the adapter each engine plugs in.
 */
import type { EngineEndpoint, HostEngineEndpoint } from '../../core/ports/engine-endpoint.ts'
import type { ForkStatementJournalSpec } from '../../core/ports/guest-witness-ports.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import type { AttachMount } from './lab-attach-fork-launch.ts'
import type { LabDataCloneLayout } from './lab-fork-volume-clone.ts'
import type { DockerRunner } from './lab-proxy-spec.ts'
import type { Sha256Hex } from './lab-s0-universe.ts'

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

/** The names one live server answers on one of its live networks, and there alone. */
export interface ClonedServerNetwork {
  readonly networkName: string
  /** Every DNS name the server and its fronts answer on this network (sorted, plain host aliases). */
  readonly aliases: readonly string[]
}

/** The fork's own `--internal` bridge in place of each live network, by the live network's name. */
export type MirroredBridges = ReadonlyMap<string, string>

/** Pair live networks with fork bridges, one to one: two networks on one bridge would reach what they cannot live. */
export function mirroredBridges(
  pairs: readonly { readonly networkName: string; readonly bridge: string }[],
): MirroredBridges {
  const bridges = new Map(pairs.map(({ networkName, bridge }) => [networkName, bridge]))
  if (bridges.size !== pairs.length || new Set(bridges.values()).size !== pairs.length) {
    const paired = pairs.map(({ networkName, bridge }) => `${networkName} -> ${bridge}`)
    throw new Error(`lab fork: live networks and bridges are not one to one: ${paired.join(', ')}`)
  }
  return bridges
}

/** The fork bridge in place of `networkName`; throws when nothing mirrors it. */
export function bridgeMirroring(bridges: MirroredBridges, networkName: string): string {
  const bridge = bridges.get(networkName)
  if (bridge === undefined) throw new Error(`lab fork: no bridge mirrors network ${networkName}`)
  return bridge
}

/** Where a clone of a server on `networks` belongs: each mirrored bridge, with the names it answers on that one. */
export const forkEndpointsOf = (
  networks: readonly ClonedServerNetwork[],
  bridges: MirroredBridges,
): readonly { readonly bridge: string; readonly aliases: readonly string[] }[] =>
  networks.map(({ networkName, aliases }) => ({
    bridge: bridgeMirroring(bridges, networkName),
    aliases,
  }))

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
  /** Every network of the live stack that the server or a front of it is on (at least one). */
  readonly networks: readonly ClonedServerNetwork[]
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
  /** The statement journal the clone `container` keeps, from what the live server attested (never the live container's). */
  statementJournal(container: string, spec: ClonedServerSpec<L, X>): ForkStatementJournalSpec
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
