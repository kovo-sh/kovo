/**
 * Bottom layer of the `ContainerSupervisor` class chain: owner identity labels, active/booting
 * run bookkeeping, crash-record persistence, and best-effort `LabContainerStore` row sync.
 * No Docker calls happen in this layer.
 */
import { randomUUID } from 'node:crypto'
import { existsSync } from 'node:fs'
import { validateLabRunId } from '../../lab-proxy.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import {
  LAB_OWNER_PID_LABEL,
  LAB_OWNER_PID_NS_LABEL,
  LAB_OWNER_SESSION_LABEL,
  LAB_OWNER_START_TIME_LABEL,
} from './container-supervisor-contract.ts'
import type {
  LabArtifactCleanup,
  LabContainerStatus,
  LabContainerStore,
  LabResidualCounts,
  LabRunRecord,
  LabRunResidual,
  SupervisedTargetState,
} from './container-supervisor-contract.ts'
import {
  labRunRecordPath,
  readTrustedLabRunRecordText,
  removeLabRunRecord,
  writeLabRunRecord,
} from './container-supervisor-records.ts'
import { parseLabExternalSidecarRecord } from '../lab/lab-external-sidecar.ts'
import type { LabExternalSidecarRecord } from '../lab/lab-external-sidecar.ts'

const SUPERVISOR_SESSION_ID = randomUUID()

/** Owned-resource body of a crash-recovery record (owner identity is stamped by the writer). */
type LabRunResources = Omit<
  LabRunRecord,
  'version' | 'runId' | 'updatedAt' | 'pid' | 'pidNs' | 'pidStartTime' | 'sessionId'
>

/** Resources a `cleanupDockerArtifacts` pass left behind (its `cleanup_pending` payload). */
type LabArtifactResidual = Omit<LabArtifactCleanup, 'status'>

/** Resolved construction inputs; `ContainerSupervisor` resolves them from its options. */
export interface ContainerSupervisorRegistryInit {
  docker: DockerRunner
  stateDir: string
  env: NodeJS.ProcessEnv
  ownerPid: number
  ownerPidNs: string | null
  ownerStartTime: string | null
}

export abstract class ContainerSupervisorRegistry {
  readonly docker: DockerRunner
  readonly stateDir: string
  readonly env: NodeJS.ProcessEnv
  readonly ownerPid: number
  readonly ownerPidNs: string | null
  readonly ownerStartTime: string | null
  protected readonly active = new Map<string, SupervisedTargetState>()
  protected readonly inFlightBootIds = new Set<string>()
  /** Per-run `kovo-ext` sidecars; entries are dropped by `stopRun` / `reapSyncAll` with the run. */
  protected readonly externalSidecars = new Map<string, LabExternalSidecarRecord>()

  constructor(init: ContainerSupervisorRegistryInit) {
    this.docker = init.docker
    this.env = init.env
    this.stateDir = init.stateDir
    this.ownerPid = init.ownerPid
    this.ownerPidNs = init.ownerPidNs
    this.ownerStartTime = init.ownerStartTime
  }

  ownerExtraLabels(): Record<string, string> {
    return {
      [LAB_OWNER_PID_LABEL]: String(this.ownerPid),
      ...(this.ownerPidNs ? { [LAB_OWNER_PID_NS_LABEL]: this.ownerPidNs } : {}),
      ...(this.ownerStartTime ? { [LAB_OWNER_START_TIME_LABEL]: this.ownerStartTime } : {}),
      [LAB_OWNER_SESSION_LABEL]: SUPERVISOR_SESSION_ID,
    }
  }

  hasActiveRun(runId: string): boolean {
    return this.active.has(runId)
  }

  /**
   * Claim a boot AND write ahead its crash-recovery record BEFORE any staging, network, or image
   * build side effect, so a crash mid-boot always leaves a record naming the run (recovery then reaps
   * the union of that record, SQLite rows, and `dev.kovo.run` labels). A prior record's resources are
   * carried forward (folded into the live state by `absorbBootRecord`); an existing but unreadable
   * record refuses the boot rather than being clobbered.
   */
  markBooting(runId: string): void {
    validateLabRunId(runId)
    const prior = readLabRunRecord(this.stateDir, runId)
    if (!prior && existsSync(labRunRecordPath(this.stateDir, runId))) {
      throw new Error(
        `Lab run ${runId} has an unreadable or untrusted recovery record; refusing to overwrite it.`,
      )
    }
    this.writeOwnedRecord(runId, prior ?? emptyResources())
    this.inFlightBootIds.add(runId)
  }

  /**
   * Release the boot claim. A failed boot's still-empty write-ahead record is dropped; one still
   * naming resources (carried-forward or a cleanup residual) is disowned (pid 0) so `recoverAll()`
   * reclaims it instead of skipping it as live-owned.
   */
  clearBooting(runId: string): void {
    this.inFlightBootIds.delete(runId)
    if (this.active.has(runId)) return
    const record = readLabRunRecord(this.stateDir, runId)
    if (!record || record.pid !== this.ownerPid) return
    if (resourcesEmpty(record)) {
      removeLabRunRecord(this.stateDir, runId)
      return
    }
    const { sessionId: _owner, ...resources } = record
    writeLabRunRecord(this.stateDir, {
      ...resources,
      updatedAt: Date.now(),
      pid: 0,
      pidNs: null,
      pidStartTime: null,
    })
  }

  /**
   * Retain what an artifact cleanup could not remove, so no caller can drop it. An active run tracks
   * the residual in its state (run teardown reaps it); otherwise it is merged into the run's crash
   * record: under this owner while booting, else disowned (pid 0) so `recoverAll()` reclaims it.
   */
  retainArtifactResidual(runId: string, residual: LabArtifactResidual): void {
    const { volumes, images, networkName } = residual
    if (volumes.length === 0 && images.length === 0 && networkName === '') return
    const state = this.active.get(runId)
    if (state) {
      state.volumes = [...new Set([...state.volumes, ...volumes])]
      state.builtImages = [...new Set([...state.builtImages, ...images])]
      this.persistState(runId)
      return
    }
    const prior = readLabRunRecord(this.stateDir, runId)
    if (!prior && existsSync(labRunRecordPath(this.stateDir, runId))) {
      console.warn(
        `[container-supervisor] lab run ${runId}: unreadable recovery record kept as-is; residual ` +
          `${volumes.length} volume(s), ${images.length} image(s) not merged into it`,
      )
      return
    }
    const base = prior ?? { ...emptyResources(), version: 1 as const, runId, updatedAt: 0, pid: 0 }
    const merged: LabRunResources = {
      // One network slot: a prior record's network wins; the residual's is `dev.kovo.run`-labelled for recovery.
      networkName: base.networkName || networkName,
      containerNames: base.containerNames,
      containerIds: base.containerIds,
      ...(base.proxyContainerName ? { proxyContainerName: base.proxyContainerName } : {}),
      volumes: [...new Set([...base.volumes, ...volumes])],
      images: [...new Set([...(base.images ?? []), ...images])],
      ...(base.sanitizedRepoDir ? { sanitizedRepoDir: base.sanitizedRepoDir } : {}),
      ...(base.proxyDir ? { proxyDir: base.proxyDir } : {}),
      ...(base.externalSidecar ? { externalSidecar: base.externalSidecar } : {}),
      startedAt: base.startedAt,
    }
    try {
      if (this.inFlightBootIds.has(runId)) this.writeOwnedRecord(runId, merged)
      else
        writeLabRunRecord(this.stateDir, {
          ...merged,
          version: 1,
          runId,
          updatedAt: Date.now(),
          pid: 0,
          pidNs: null,
          pidStartTime: null,
        })
    } catch (err) {
      console.warn(
        `[container-supervisor] could not persist artifact residual for lab run ${runId}: ${errorText(err)}`,
      )
    }
  }

  isBooting(runId: string): boolean {
    return this.inFlightBootIds.has(runId)
  }

  getActiveRun(runId: string): SupervisedTargetState | undefined {
    return this.active.get(runId)
  }

  listActiveRuns(): SupervisedTargetState[] {
    return [...this.active.values()]
  }

  deleteActiveRun(runId: string): SupervisedTargetState | undefined {
    const state = this.active.get(runId)
    this.active.delete(runId)
    return state
  }

  /**
   * Fold the run's write-ahead record into the state about to go live, BEFORE `persistState` rewrites
   * that record from the state alone. A relaunch's stop of the previous stack (or a prior record
   * carried by `markBooting`) may have left residual images/volumes there; once folded into the state,
   * every later path (record, `stopRun`, exit reap) keeps draining them. Images carry no
   * `dev.kovo.run` label, so the record is their only recovery handle. Containers and networks are
   * not folded: they stay label-discoverable, and `containerNames`/`containerIds` are index-paired.
   */
  protected absorbBootRecord(runId: string, state: SupervisedTargetState): void {
    const record = readLabRunRecord(this.stateDir, runId)
    if (!record) return
    state.builtImages = [...new Set([...state.builtImages, ...(record.images ?? [])])]
    state.volumes = [...new Set([...state.volumes, ...record.volumes])]
  }

  private recordFor(runId: string, state: SupervisedTargetState): LabRunRecord {
    const externalSidecar = this.externalSidecars.get(runId)
    return {
      version: 1,
      runId,
      networkName: state.handle.networkName,
      containerNames: [...state.containerNames],
      containerIds: [...state.containerIds],
      proxyContainerName: state.proxyContainerName,
      volumes: [...state.volumes],
      images: [...state.builtImages],
      sanitizedRepoDir: state.handle.sanitizedRepoDir,
      proxyDir: state.proxyDir,
      ...(externalSidecar ? { externalSidecar } : {}),
      startedAt: state.handle.startedAt,
      updatedAt: Date.now(),
      pid: this.ownerPid,
      pidNs: this.ownerPidNs,
      pidStartTime: this.ownerStartTime,
      sessionId: SUPERVISOR_SESSION_ID,
    }
  }

  /**
   * Persist crash-recovery state for an active run, whether or not a SQLite `LabContainerStore` is
   * attached: recovery reaps the union of these records, `lab_containers` rows, and Docker labels
   * (rows never name networks, volumes, images, or scratch dirs).
   */
  persistState(runId: string): void {
    const state = this.active.get(runId)
    if (!state) return
    try {
      writeLabRunRecord(this.stateDir, this.recordFor(runId, state))
    } catch (err) {
      // Label/row reaping still covers containers; surface why scratch dirs/images may need it.
      console.warn(
        `[container-supervisor] could not persist recovery record for lab run ${runId}: ${errorText(err)}`,
      )
    }
  }

  /** Write a record of exactly `resources` stamped with THIS owner's identity (throws on failure). */
  private writeOwnedRecord(runId: string, resources: LabRunResources): void {
    writeLabRunRecord(this.stateDir, {
      ...resources,
      version: 1,
      runId,
      updatedAt: Date.now(),
      pid: this.ownerPid,
      pidNs: this.ownerPidNs,
      pidStartTime: this.ownerStartTime,
      sessionId: SUPERVISOR_SESSION_ID,
    })
  }

  recordContainerRow(
    storage: LabContainerStore | undefined,
    runId: string,
    containerName: string,
    imageName: string,
    status: LabContainerStatus,
  ): void {
    if (!storage) return
    try {
      storage.recordLabContainer({ runId, containerName, imageName, status })
    } catch {
      // Registry persistence is advisory: label-based reaping still covers a missing row.
    }
  }

  markContainerOrphaned(
    storage: LabContainerStore | undefined,
    runId: string,
    containerName: string,
  ): void {
    if (!storage) return
    try {
      storage.markLabContainerOrphaned(runId, containerName)
    } catch {
      // Best-effort: the durable label/recovery record remains the source of truth.
    }
  }

  protected collectStoreOrphanRunIds(storage: LabContainerStore | undefined): string[] {
    if (!storage) return []
    const runIds = new Set<string>()
    try {
      for (const row of storage.listOrphanedLabContainers()) {
        if (
          typeof row.runId === 'string' &&
          /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(row.runId)
        ) {
          runIds.add(row.runId)
        }
      }
    } catch (err) {
      console.warn(`[container-supervisor] lab registry orphan scan failed: ${errorText(err)}`)
    }
    return [...runIds]
  }

  /**
   * Settle a run's crash-recovery record after a cleanup pass: removed only once every owned
   * resource is gone; otherwise rewritten with exactly the residual so a later sweep resumes. The
   * residual record carries no live owner identity (pid 0), so `recoverAll()` always reclaims it.
   * While the run is booting (a relaunch stopping its previous stack) the write-ahead record is
   * kept, holding exactly the residual under this owner's identity.
   */
  settleRunRecord(
    runId: string,
    residual: LabRunResidual,
    base: Pick<
      LabRunRecord,
      'sanitizedRepoDir' | 'proxyDir' | 'externalSidecar' | 'startedAt'
    > | null,
  ): LabResidualCounts | undefined {
    const containers = [...new Set(residual.containerNames)]
    const volumes = [...new Set(residual.volumes)]
    const images = [...new Set(residual.images)]
    const networks = residual.networkName ? 1 : 0
    const resources: LabRunResources = {
      networkName: residual.networkName,
      containerNames: containers,
      containerIds: [],
      volumes,
      images,
      ...(base?.sanitizedRepoDir ? { sanitizedRepoDir: base.sanitizedRepoDir } : {}),
      ...(base?.proxyDir ? { proxyDir: base.proxyDir } : {}),
      ...(base?.externalSidecar ? { externalSidecar: base.externalSidecar } : {}),
      startedAt: base?.startedAt ?? Date.now(),
    }
    const complete =
      containers.length === 0 &&
      volumes.length === 0 &&
      images.length === 0 &&
      networks === 0 &&
      !residual.listingIncomplete
    const booting = this.inFlightBootIds.has(runId)
    if (complete && !booting) {
      removeLabRunRecord(this.stateDir, runId)
      return undefined
    }
    try {
      if (booting) this.writeOwnedRecord(runId, complete ? emptyResources() : resources)
      else
        writeLabRunRecord(this.stateDir, {
          ...resources,
          version: 1,
          runId,
          updatedAt: Date.now(),
          pid: 0,
          pidNs: null,
          pidStartTime: null,
        })
    } catch (err) {
      console.warn(
        `[container-supervisor] could not persist residual record for lab run ${runId}: ${errorText(err)}`,
      )
    }
    if (complete) return undefined
    const counts: LabResidualCounts = {
      status: 'cleanup_pending',
      containers: containers.length,
      networks,
      volumes: volumes.length,
      images: images.length,
    }
    console.warn(
      `[container-supervisor] lab run ${runId} cleanup incomplete; retaining recovery record with ` +
        `${counts.containers} container(s), ${counts.networks} network(s), ${counts.volumes} volume(s), ` +
        `${counts.images} image(s) (cleanup_pending)` +
        (residual.listingIncomplete ? ' (label listing incomplete)' : ''),
    )
    return counts
  }
}

function emptyResources(): LabRunResources {
  return {
    networkName: '',
    containerNames: [],
    containerIds: [],
    volumes: [],
    images: [],
    startedAt: Date.now(),
  }
}

/** True when a record names no Docker object or scratch dir (a pure write-ahead claim). */
function resourcesEmpty(record: LabRunRecord): boolean {
  return (
    record.networkName === '' &&
    record.containerNames.length === 0 &&
    record.containerIds.length === 0 &&
    !record.proxyContainerName &&
    record.volumes.length === 0 &&
    (record.images ?? []).length === 0 &&
    !record.sanitizedRepoDir &&
    !record.proxyDir &&
    !record.externalSidecar
  )
}

/**
 * Parse a crash-recovery record WITHOUT truncating its owned-resource arrays: the only ceiling is the
 * physical record-byte guard in `-records`, which refuses oversize files fail-closed (`null`).
 */
export function readLabRunRecord(stateDir: string, runId: string): LabRunRecord | null {
  const read = readTrustedLabRunRecordText(labRunRecordPath(stateDir, runId))
  if (!read.ok) return null
  let parsed: Partial<LabRunRecord>
  try {
    parsed = JSON.parse(read.text) as Partial<LabRunRecord>
  } catch {
    return null
  }
  if (!parsed || parsed.version !== 1 || parsed.runId !== runId) return null
  if (!Array.isArray(parsed.containerNames) || !Array.isArray(parsed.containerIds)) return null
  const strings = (raw: unknown): string[] =>
    Array.isArray(raw) ? raw.filter((v): v is string => typeof v === 'string') : []
  const externalSidecar = parseLabExternalSidecarRecord(parsed.externalSidecar)
  const images = strings(parsed.images)
  return {
    version: 1,
    runId,
    networkName: typeof parsed.networkName === 'string' ? parsed.networkName : '',
    containerNames: strings(parsed.containerNames),
    containerIds: strings(parsed.containerIds),
    ...(typeof parsed.proxyContainerName === 'string'
      ? { proxyContainerName: parsed.proxyContainerName }
      : {}),
    volumes: strings(parsed.volumes),
    ...(images.length > 0 ? { images } : {}),
    ...(typeof parsed.sanitizedRepoDir === 'string'
      ? { sanitizedRepoDir: parsed.sanitizedRepoDir }
      : {}),
    ...(typeof parsed.proxyDir === 'string' ? { proxyDir: parsed.proxyDir } : {}),
    ...(externalSidecar ? { externalSidecar } : {}),
    startedAt: typeof parsed.startedAt === 'number' ? parsed.startedAt : Date.now(),
    updatedAt: typeof parsed.updatedAt === 'number' ? parsed.updatedAt : Date.now(),
    pid: typeof parsed.pid === 'number' ? parsed.pid : 0,
  }
}

export function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}
