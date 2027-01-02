/**
 * Lab container supervisor contract: owner labels plus the structural types shared by the
 * `container-supervisor-*.ts` layers and re-exported unchanged from `container-supervisor.ts`.
 */
import type { Server as TcpServer } from 'node:net'
import type { DockerRunner, LabConfig, LabServiceSpec } from '../../lab-proxy.ts'
import type { LabLaunchProfile } from '../lab/lab-launch-profile.ts'
import type { SeededPersonaSummary } from '../lab/lab-runner-types.ts'

export const LAB_OWNER_PID_LABEL = 'dev.kovo.owner-pid'
export const LAB_OWNER_PID_NS_LABEL = 'dev.kovo.owner-pid-ns'
export const LAB_OWNER_START_TIME_LABEL = 'dev.kovo.owner-start-time'
export const LAB_OWNER_SESSION_LABEL = 'dev.kovo.owner-session'
export type LabContainerStatus = 'running' | 'orphaned' | 'reclaimed'

/**
 * Names per `docker volume rm` / `container rm` / `inspect` argv. Recovery drains EVERY owned
 * resource in batches of this size (never truncating the listing); it only bounds one exec's argv
 * (128-char names x 50 stays far below Linux ARG_MAX / Docker API request limits).
 */
// kovo-cap: physical:LAB_DOCKER_ARGV_GUARD — bounds one docker exec argv; callers loop until drained.
export const LAB_DOCKER_ARGV_BATCH_SIZE = 50

/** Basename prefix of every snapshot-VM scratch dir: recovery deletes no other recorded path. */
export const LAB_VM_DIR_PREFIX = 'kovo-lab-vm-'

/** Random bytes behind a clone's `vmToken` (written as lowercase hex). */
const LAB_VM_TOKEN_BYTES = 16

/**
 * Whether `token` is a clone's `vmToken`: fixed-length lowercase hex. It is searched for inside process command lines, so
 * a short, empty or variable-length token could name an unrelated process or a sibling clone.
 */
export function isLabVmToken(token: string): boolean {
  const bytes = Buffer.from(token, 'hex')
  return bytes.length === LAB_VM_TOKEN_BYTES && bytes.toString('hex') === token
}

/** Whether `id` is a container's full engine id: a paused container is recorded by nothing a recreated one could answer to. */
export function isFullContainerId(id: unknown): id is string {
  // @syntactic-regex: wire-grammar (the engine's full container `Id`)
  return typeof id === 'string' && /^[0-9a-f]{64}$/.test(id)
}

/**
 * Narrow structural view of the merged v6 Store lab-container registry. Every member is required:
 * the supervisor never probes private SQL clients or in-memory Maps behind this port.
 */
export interface LabContainerStore {
  recordLabContainer(input: {
    runId: string
    assignmentId?: string | null
    containerName: string
    imageName?: string | null
    status?: LabContainerStatus
  }): unknown
  markLabContainerOrphaned(runId: string, containerName: string): void
  listLabContainers(runId: string): Array<{ containerName: string; status?: string }>
  /** Rows across all runs still `'running'` or `'orphaned'` (crash survivors to reap). */
  listOrphanedLabContainers(): Array<{ runId: string; containerName: string; status?: string }>
  /** Delete one registry row once Docker confirms the container is removed or absent. */
  deleteLabContainer(runId: string, containerName: string): void
}

export interface PersistedLabContainerRef {
  runId: string
  containerName: string
}

/**
 * One resource a run owns beyond its live stack state, claimed in the run ledger BEFORE it is created. `scope` is
 * `'base'` for the booting stack's own resources (a failed boot disowns them), else what holds it (a fork).
 */
export type RunArtifact =
  | { readonly kind: 'container'; readonly name: string; readonly scope: string }
  | { readonly kind: 'volume'; readonly name: string; readonly scope: string }
  | { readonly kind: 'fork_network'; readonly name: string; readonly scope: string }
  | { readonly kind: 'proxy_dir'; readonly path: string; readonly scope: string }
  /** The source copy of a boot until its lab is up, or a scratch folder of an earlier stack or proxy whose removal failed. */
  | { readonly kind: 'left_dir'; readonly path: string; readonly scope: string }
  /** An image committed for the run. The engine copies the source container's labels onto it, so no label names the run. */
  | { readonly kind: 'image'; readonly name: string; readonly scope: string }
  /**
   * A live container an `S_0` freeze is about to pause. The run does not own it: cleanup means `unpause`, never `rm`.
   * Nothing on the engine says who paused it, so this claim is its only recovery handle.
   */
  | { readonly kind: 'paused_container'; readonly containerId: string; readonly scope: string }
  /** A snapshot template's files. A VM that builds one is claimed as its own `vm_clone`: a template names no process. */
  | { readonly kind: 'vm_template'; readonly templateDir: string; readonly scope: string }
  /** A VM clone, claimed before any pid exists: every process of it must carry `vmToken` on its command line. */
  | {
      readonly kind: 'vm_clone'
      readonly vmToken: string
      readonly overlayDir: string
      readonly socketDir: string
      readonly scope: string
    }

/** A recorded template. `pidNs` is the claimer's pid namespace: only from there can its users be ruled out. */
export interface LabVmTemplateRecord {
  readonly templateDir: string
  readonly pidNs: string
}

/** A recorded VM clone; `pidNs` as in {@link LabVmTemplateRecord}. */
export interface LabVmCloneRecord {
  readonly vmToken: string
  readonly overlayDir: string
  readonly socketDir: string
  readonly pidNs: string
}

type VmArtifact = Extract<RunArtifact, { kind: 'vm_template' | 'vm_clone' }>

/** An artifact as the run ledger holds it: a VM arm also carries the pid namespace it was claimed in. */
export type LedgerClaim =
  | Exclude<RunArtifact, VmArtifact>
  | (VmArtifact & { readonly pidNs: string })

/** One process as `/proc` identifies it; `startTicks` tells a recycled pid from the original. */
export interface VmProcessIdentity {
  readonly pidNs: string | null
  readonly startTicks: string | null
  readonly pgid: number
  readonly exited: boolean
}

/** The process table VM recovery reads and signals (`/proc` in production). */
export interface VmProcessTable {
  /** Every visible pid; throws when the table cannot be read (nothing is then proven gone). */
  pids(): number[]
  /** NUL-separated argv; `''` for an exited process or one of another user. */
  cmdline(pid: number): string
  identity(pid: number): VmProcessIdentity | null
  /** SIGKILL a process group; one that is already gone is a success. */
  killGroup(pgid: number): void
}

export interface LabRunRecord {
  version: 1
  runId: string
  networkName: string
  /** Fork bridges beside the run's own network. Absent in records that hold none (older records stay loadable). */
  forkNetworks?: string[]
  containerNames: string[]
  containerIds: string[]
  proxyContainerName?: string
  volumes: string[]
  /**
   * Ephemeral images built for the run. Absent in records written before
   * c58 M4; readers default it to `[]` so older records stay loadable (no version bump).
   */
  images?: string[]
  /** Full ids of live containers a freeze may have left paused: resumed, never removed. Absent when there are none. */
  pausedContainers?: string[]
  /** Snapshot VM custody. Absent in records that hold none (older records stay loadable). */
  vmTemplates?: readonly LabVmTemplateRecord[]
  vmClones?: readonly LabVmCloneRecord[]
  sanitizedRepoDir?: string
  proxyDir?: string
  /** Scratch folders nothing else names: a boot's source copy, or one whose removal failed. Absent when there are none. */
  leftDirs?: string[]
  startedAt: number
  updatedAt: number
  pid: number
  pidNs?: string | null
  pidStartTime?: string | null
  sessionId?: string
}

export interface LabRecoveryResult {
  runId: string
  containersRemoved: number
  networksRemoved: number
  volumesRemoved: number
  tempDirsRemoved: number
  recoveredFromRecord: boolean
  /** Docker verbs (e.g. `network rm`) a socket proxy refused with HTTP 403 (resources may remain); empty = none. */
  proxyDenied: string[]
  /** Owned resources that could not be removed (the run record was retained with exactly these); `null` = none. */
  residual: LabResidualCounts | null
}

/** Counts of owned resources still held by the engine after a cleanup pass (record retained). */
export interface LabResidualCounts {
  status: 'cleanup_pending'
  containers: number
  networks: number
  volumes: number
  images: number
  /** Live containers still paused; absent when the pass left none. */
  pausedContainers?: number
  /** VM custody still held; absent when the pass left none. */
  vmTemplates?: number
  vmClones?: number
  /** Scratch folders whose removal failed; absent when the pass left none. */
  leftDirs?: number
}

/** Outcome of `cleanupDockerArtifacts`: `cleanup_pending` lists exactly what the engine still holds. */
export type LabArtifactCleanup =
  | { status: 'complete'; volumes: []; images: []; networkName: '' }
  | { status: 'cleanup_pending'; volumes: string[]; images: string[]; networkName: string }

/** Owned resources a recovery/stop pass could not confirm removed; persisted so a later sweep resumes. */
export interface LabRunResidual {
  containerNames: string[]
  networkName: string
  /** Networks beyond `networkName` (fork bridges) the engine still holds. */
  forkNetworks: string[]
  volumes: string[]
  images: string[]
  /** Live containers a freeze paused that the engine would not resume. */
  pausedContainers: readonly string[]
  /** VM custody whose processes were not proven gone, or whose dirs could not be removed. */
  vmTemplates: readonly LabVmTemplateRecord[]
  vmClones: readonly LabVmCloneRecord[]
  /** Scratch folders whose removal failed. */
  leftDirs: string[]
  /** A label listing / registry read failed, so completion is unprovable: the record is retained even if empty. */
  listingIncomplete: boolean
}

/** Outcome of removing one Docker object: `absent` (already gone) completes cleanup like `removed`. */
export type DockerRemovalOutcome = 'removed' | 'absent' | 'retained'

export interface SupervisedTargetHandle {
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

export interface SupervisedTargetState {
  handle: SupervisedTargetHandle
  labConfig: LabConfig
  primaryService: LabServiceSpec
  builtImages: string[]
  containerNames: string[]
  containerIds: string[]
  volumes: string[]
  forwarder: TcpServer
  proxyContainerName: string
  proxyDir: string
  /** What its services were launched with, and its callback listener. */
  readonly profile: LabLaunchProfile
  storage?: LabContainerStore
}

export interface ContainerSupervisorOptions {
  /** Where crash-recovery records live. Defaults to `KovoPaths.labStateDir` (`KOVO_LAB_STATE_DIR`, else `<stateDir>/lab-state`). */
  stateDir?: string
  /** Injectable Docker CLI runner (tests use a deterministic fake). */
  docker?: DockerRunner
  env?: NodeJS.ProcessEnv
  /** Owner process PID written to container labels and used to detect stale crash leftovers. */
  ownerPid?: number
  /** Owner Linux PID namespace (`pid:[...]`) for cross-namespace orphan safety. */
  ownerPidNs?: string | null
  /** Owner process start ticks (`/proc/<pid>/stat` field 22) to detect PID reuse. */
  ownerStartTime?: string | null
  /** Optional PID liveness predicate for deterministic unit testing. */
  isPidAlive?: (pid: number) => boolean
  /** Optional start-ticks reader for deterministic PID-reuse testing. */
  readPidStartTime?: (pid: number) => string | null
  /** Process table for VM recovery. Defaults to `/proc`. */
  vmProcesses?: VmProcessTable
  /** TTL before a foreign-namespace lab container may be swept as abandoned (default 30 min). */
  foreignOwnerTtlMs?: number
}
