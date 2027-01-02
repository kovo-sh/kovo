import type { ContainerSupervisor } from '../sandbox/container-supervisor.ts'
import type { LabContainerStore } from '../sandbox/container-supervisor.ts'
import type { DockerRunner, LabConfig, LabServiceSpec } from '../../lab-proxy.ts'
import type { Store } from '../../store.ts'
import type { LabDatabaseKind } from './lab-proxy-container-args.ts'
import type { PersonaAuthKind, PersonaPrivilege } from '../../../domain.ts'
import type { LabRunId } from '../../../shared/brands.ts'
import type { LabLaunchProfile } from './lab-launch-profile.ts'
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
  /** The id the lab was started under. */
  runId: LabRunId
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

/** The engine a lab runner drives: its supervisor's, or a stand-in, which has to say how its containers' SQLite files are listed. */
export type LabRunnerEngine =
  | { readonly docker?: undefined; readonly listSqliteFiles?: undefined }
  | {
      /** Injectable Docker CLI runner (tests use a deterministic fake). */
      readonly docker: DockerRunner
      readonly listSqliteFiles: DbPlantExecutor['listSqliteFiles']
    }

export type LabRunnerOptions = LabRunnerEngine & {
  /** Where crash-recovery records live. Defaults to `KovoPaths.labStateDir` (`KOVO_LAB_STATE_DIR`, else `<stateDir>/lab-state`). */
  stateDir?: string
  env?: NodeJS.ProcessEnv
  /** Shared ContainerSupervisor instance (defaults to process-wide singleton when no overrides are given). */
  supervisor?: ContainerSupervisor
  /** Owner process PID override for deterministic supervisor tests. */
  ownerPid?: number
}

export interface LaunchLabServiceParams {
  runId: LabRunId
  /** The launch this service belongs to. */
  profile: LabLaunchProfile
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

/** A run universe's live DBs: one, or every server DB the primary reaches. */
export type LabUniverseMembers = readonly [DbConnection, ...DbConnection[]]
