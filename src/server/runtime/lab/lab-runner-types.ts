import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import type { LabContainerStore } from '../sandbox/container-supervisor.ts'
import type { DockerRunner, LabConfig, LabServiceSpec } from '../../lab-proxy.ts'
import type { Store } from '../../store.ts'
import type { LabDatabaseKind } from './lab-proxy-container-args.ts'
import type { PersonaAuthKind, PersonaPrivilege } from '../../../domain.ts'
import type { FsSentinelSnapshot } from './fs-sentinel-snapshot.ts'
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'

/**
 * One persona a lab seed command provisioned. `tenantRef` / `privilege` are attested by the seed recipe; `null` means
 * the recipe did not attest them (the persona is then counted as unattributed, never assigned a synthetic tenant).
 */
export interface SeededPersonaSummary {
  handle: string
  roleLabel: string
  authKind: PersonaAuthKind
  tenantRef: string | null
  privilege: PersonaPrivilege | null
  headerName?: string
  personaId?: string
}

/**
 * Per-run out-of-root filesystem sentinels mounted into the primary container (never under `/app`): a read-only file
 * at `readPath` holding a 256-bit hex `readSecret`, and a writable directory at `writeDir`. `hostDir` is the host
 * directory backing both (`<hostDir>/read` + `<hostDir>/write/`), owned and removed by the caller.
 */
export type LabFsSentinelMountLocation = {
  readonly readPath: string
  readonly hostDir: string
  readonly writeDir: string
} & ({ readonly readOnly: true } | { readonly readOnly?: false })

export type LabFsSentinelMount = LabFsSentinelMountLocation & { readonly readSecret: string }

type LabFsSentinelWritable = {
  readonly access: 'read_write'
  readonly writeDir: string
  readonly readOnly?: never
}

type LabFsSentinelPrePlanted = {
  readonly access: 'pre_planted_read_only'
  readonly writeDir: ''
  /** Compatibility with the proof port until it switches to `access`. */
  readonly readOnly: true
}

/** One entry of the out-of-root write sentinel directory (name + sha256 of its content; never the content itself). */
export interface LabFsSentinelDirEntry {
  readonly name: string
  readonly contentSha256: string
}

/** Host-side view of a run's FS sentinels handed to `ctx.prove.fileBoundary` (read secret + write-dir snapshots). */
export type LabFsSentinelHostView = Pick<LabFsSentinelMount, 'readPath' | 'readSecret'> & {
  /** Served / upload root of the primary container (sentinels always live outside it). */
  readonly webRoot: string
} & ((LabFsSentinelWritable & { snapshotWriteDir(): FsSentinelSnapshot }) | LabFsSentinelPrePlanted)

export interface StartLabTargetParams {
  runId: string
  environment: 'public' | 'local-lab'
  repoDir: string
  labConfig?: LabConfig
  signal?: AbortSignal
  storage?: Store
  projectId?: string
  fsSentinelMount?: LabFsSentinelMount
}

export interface LabTargetHandle {
  targetId: string
  runId: string
  networkName: string
  containerName: string
  containerNames: string[]
  containerIp: string
  imageName: string
  origin: string
  baseUrls: Record<string, string>
  hostPort: number
  internalPort: number
  healthPath: string
  sanitizedRepoDir: string
  seededPersonas: SeededPersonaSummary[]
  startedAt: number
  stop: () => Promise<void>
}

export interface LabRunnerOptions {
  /** Where crash-recovery records live. Defaults to `KovoPaths.labStateDir` (`KOVO_LAB_STATE_DIR`, else `<stateDir>/lab-state`). */
  stateDir?: string
  /** Injectable Docker CLI runner (tests use a deterministic fake). */
  docker?: DockerRunner
  env?: NodeJS.ProcessEnv
  /** Shared ContainerSupervisor instance (defaults to process-wide singleton when no overrides are given). */
  supervisor?: ContainerSupervisor
  /** Owner process PID override for deterministic supervisor tests. */
  ownerPid?: number
}

export interface LaunchLabServiceParams {
  runId: string
  networkName: string
  sanitizedRepoDir: string
  service: LabServiceSpec
  labConfig: LabConfig
  isPrimary: boolean
  storage?: LabContainerStore
  signal?: AbortSignal
}

export interface LaunchedLabService {
  containerName: string
  containerId: string
  containerIp: string
  imageName: string
  builtImage: boolean
  volumes: string[]
  /** The database engine it was launched as (`null`: none), from its resolved image and boot env. */
  dbKind: LabDatabaseKind | null
  /** Make it the run's current container of its service in the launch profile (a patch swap: only once it is healthy). */
  recordLaunch: () => void
}

/**
 * How a run's DB universe forks into isolated copies inside the warm pool: `sqlite_tmpfs` snapshots the DB file into
 * sibling files of its own (per-run tmpfs) data dir. `unforkable` engines are refused, never mutated live; PostgreSQL
 * is one of them here because a Postgres universe forks whole cloned servers instead (`lab-fork-pg-route.ts`).
 */
export type LabUniverseBackend =
  | {
      readonly kind: 'sqlite_tmpfs'
      readonly conn: Extract<DbConnection, { readonly engine: 'sqlite' }>
      readonly exec: DbPlantExecutor
    }
  | { readonly kind: 'unforkable'; readonly engine: 'postgres' | 'mysql' | 'mariadb' }

export type LabUniverseForkBackend = Exclude<LabUniverseBackend['kind'], 'unforkable'>

/** A run universe's live DBs: one, or every Postgres DB the primary reaches (frozen / forked / dropped atomically). */
export type LabUniverseMembers = readonly [DbConnection, ...DbConnection[]]

/** One checked-out isolated copy of a run's frozen baseline `S_0`. */
export interface LabUniverseForkHandle {
  readonly forkId: string
  readonly backend: LabUniverseForkBackend
  /**
   * One fork per universe member, index-aligned with the members `start` froze: the live DBs, `S_0` and every sibling
   * fork are unreachable through them.
   */
  readonly connections: LabUniverseMembers
  /** Drops the fork (idempotent; a failed drop rejects with the engine's error). */
  dispose(): Promise<void>
}

export type LabUniverseUnsupportedReason =
  | 'engine_unforkable'
  | 'pool_exhausted'
  | 'disposed'
  | 'not_started'

export type LabUniverseForkOutcome =
  | {
      readonly kind: 'forked'
      readonly handle: LabUniverseForkHandle
      readonly checkoutMs: number
      readonly backend: LabUniverseForkBackend
    }
  | { readonly kind: 'unsupported'; readonly reason: LabUniverseUnsupportedReason }

export type LabUniverseStartOutcome =
  | { readonly kind: 'warm'; readonly backend: LabUniverseForkBackend; readonly standby: number }
  | { readonly kind: 'unsupported'; readonly reason: 'engine_unforkable' }

/** `ephemeral_fork_destructive`: the probe ran against a fork that was dropped in `finally`. */
export type LabUniverseEphemeralOutcome<T> =
  | {
      readonly kind: 'ran'
      readonly value: T
      readonly backend: LabUniverseForkBackend
      readonly checkoutMs: number
    }
  | { readonly kind: 'unsupported'; readonly reason: LabUniverseUnsupportedReason }

/** Run-scoped forkable DB universes over the lab DB containers (`lab-universe-pool.ts`). */
export interface LabUniversePort {
  /** Freezes `S_0` from every member live DB and pre-mints the warm standby forks; resolves once they are ready. */
  start(
    runId: string,
    members: LabUniverseMembers,
    exec: DbPlantExecutor,
    signal: AbortSignal,
  ): Promise<LabUniverseStartOutcome>
  /** Hands out a ready standby fork without an engine round trip and refills the standby in the background. */
  checkout(runId: string): LabUniverseForkOutcome
  /** Runs `probe` against a checked-out fork and drops the fork in `finally`, whatever `probe` does. */
  runEphemeralDestructive<T>(
    runId: string,
    probe: (handle: LabUniverseForkHandle) => Promise<T>,
  ): Promise<LabUniverseEphemeralOutcome<T>>
  /** Drops every fork (standby and checked out) and `S_0` of the run. */
  disposeRun(runId: string): Promise<void>
  disposeAll(): Promise<void>
}
