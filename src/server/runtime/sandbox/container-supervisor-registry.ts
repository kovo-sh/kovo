/**
 * Bottom layer of the `ContainerSupervisor` class chain: owner identity labels, active/booting
 * run bookkeeping, crash-record persistence, and best-effort `LabContainerStore` row sync.
 * No Docker calls happen in this layer.
 */
import { randomUUID } from 'node:crypto'
import { validateLabRunId } from '../../lab-proxy.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import {
  LAB_OWNER_PID_LABEL,
  LAB_OWNER_PID_NS_LABEL,
  LAB_OWNER_SESSION_LABEL,
  LAB_OWNER_START_TIME_LABEL,
} from './container-supervisor-contract.ts'
import type {
  LabContainerStatus,
  LabContainerStore,
  LabRecoveryResult,
  LabRunRecord,
  LabRunResidual,
  SupervisedTargetState,
} from './container-supervisor-contract.ts'
import { removeLabRunRecord, writeLabRunRecord } from './container-supervisor-records.ts'
import type { LabExternalSidecarRecord } from '../lab/lab-external-sidecar.ts'

const SUPERVISOR_SESSION_ID = randomUUID()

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

  markBooting(runId: string): void {
    validateLabRunId(runId)
    this.inFlightBootIds.add(runId)
  }

  clearBooting(runId: string): void {
    this.inFlightBootIds.delete(runId)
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
   * Persist crash-recovery state. When a SQLite `LabContainerStore` is attached, `lab_containers`
   * rows plus Docker labels are the durable authority, so we avoid duplicating JSON files.
   */
  persistState(runId: string): void {
    const state = this.active.get(runId)
    if (!state || state.storage) return
    try {
      writeLabRunRecord(this.stateDir, this.recordFor(runId, state))
    } catch {
      // Persistence is best-effort: label-based reaping still covers a crash.
    }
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
   */
  settleRunRecord(
    runId: string,
    residual: LabRunResidual,
    base: Pick<
      LabRunRecord,
      'sanitizedRepoDir' | 'proxyDir' | 'externalSidecar' | 'startedAt'
    > | null,
  ): LabRecoveryResult['residual'] {
    const containers = new Set(residual.containerNames)
    const volumes = new Set(residual.volumes)
    const networks = residual.networkName ? 1 : 0
    if (
      containers.size === 0 &&
      volumes.size === 0 &&
      networks === 0 &&
      !residual.listingIncomplete
    ) {
      removeLabRunRecord(this.stateDir, runId)
      return undefined
    }
    const counts = { containers: containers.size, networks, volumes: volumes.size }
    console.warn(
      `[container-supervisor] lab run ${runId} cleanup incomplete; retaining recovery record with ` +
        `${counts.containers} container(s), ${counts.networks} network(s), ${counts.volumes} volume(s)` +
        (residual.listingIncomplete ? ' (label listing incomplete)' : ''),
    )
    try {
      writeLabRunRecord(this.stateDir, {
        version: 1,
        runId,
        networkName: residual.networkName,
        containerNames: [...containers],
        containerIds: [],
        volumes: [...volumes],
        ...(base?.sanitizedRepoDir ? { sanitizedRepoDir: base.sanitizedRepoDir } : {}),
        ...(base?.proxyDir ? { proxyDir: base.proxyDir } : {}),
        ...(base?.externalSidecar ? { externalSidecar: base.externalSidecar } : {}),
        startedAt: base?.startedAt ?? Date.now(),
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
    return counts
  }
}

export function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}
