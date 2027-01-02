/**
 * Unified Docker lab container lifecycle supervisor (M-6, M-20).
 *
 * Single owner for:
 *   - Active lab run/container tracking across LabRunner instances in a process
 *   - Owner-PID labeling (`dev.kovo.owner-pid`) so live sibling processes are never disrupted
 *   - Durable crash-recovery state records and SQLite `LabContainerStore` row synchronization
 *   - Startup orphan Docker reaping (`recoverAll`) that removes live Docker containers, networks,
 *     volumes, and scratch directories *before* clearing SQLite registry rows
 *   - Synchronous signal/exit best-effort reaping (`reapSyncAll`)
 *
 * Facade over cohesive `container-supervisor-*.ts` sub-modules: `-contract` (owner labels + types),
 * `-records` (crash-recovery record files), `-proxy-denial` (socket-proxy 403
 * classification), `sandbox-exit-hooks.ts` (signal/exit reaping), and the class
 * chain `-registry` -> `-reaper` -> `ContainerSupervisor` (option resolution, label scans, recovery).
 */
import { resolveKovoPaths } from '../../core/config/kovo-paths.ts'
import { isErr, isOk, type Result, tryResultAsync, unwrapOrThrow } from '../../core/fx/result.ts'
import {
  LAB_LABELS,
  removeLabTempDirs,
  runDocker,
  validateLabRunId,
} from '../../lab-proxy.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import { LAB_SQLITE_HELPER_ROLE } from '../lab/lab-labels.ts'
import {
  LAB_OWNER_PID_LABEL,
  LAB_OWNER_PID_NS_LABEL,
  LAB_OWNER_START_TIME_LABEL,
} from './container-supervisor-contract.ts'
import type {
  ContainerSupervisorOptions,
  LabContainerStore,
  LabRecoveryResult,
  LabRunRecord,
  PersistedLabContainerRef,
} from './container-supervisor-contract.ts'
import { ContainerSupervisorReaper, PROC_VM_PROCESSES } from './container-supervisor-reaper.ts'
import type { LabLabelKind } from './container-supervisor-reaper.ts'
import { LabFailure, type LabRecovery, type NotRemoved, On } from '../lab/lab-machine.ts'
import { errorText } from './container-supervisor-registry.ts'
import { dockerArgvBatches, labContainerRmArgs } from './sandbox-exit-hooks.ts'
import { currentPidNamespace, isOwnerPidAlive, isOwnerReapable, readProcStartTicks } from './worker-backend-owner.ts'
import {
  readLabRunRecord,
  removeHalfWrittenLabRunRecord,
  scanTrustedLabRunRecords,
} from './container-supervisor-records.ts'

export {
  LAB_OWNER_PID_LABEL,
  LAB_OWNER_PID_NS_LABEL,
  LAB_OWNER_SESSION_LABEL,
  LAB_OWNER_START_TIME_LABEL,
} from './container-supervisor-contract.ts'
export type {
  ContainerSupervisorOptions,
  LabArtifactCleanup,
  LabContainerStatus,
  LabContainerStore,
  LabRecoveryResult,
  LabRunRecord,
  PersistedLabContainerRef,
  RunArtifact,
  SupervisedTargetHandle,
  SupervisedTargetState,
} from './container-supervisor-contract.ts'
export { labRunRecordPath, readLabRunRecord, removeLabRunRecord, writeLabRunRecord } from './container-supervisor-records.ts'
export { bindLabSignalHooks } from './sandbox-exit-hooks.ts'
export type { LabSignalHookOptions, LabSignalHookTarget } from './sandbox-exit-hooks.ts'

export const DEFAULT_LAB_FOREIGN_OWNER_TTL_MS = 30 * 60_000

// ===========================================================================
// Durable crash-recovery state records
// ===========================================================================

/** Directory holding crash-recovery records; owner-only, disk-backed (never tmpfs), never inside the repo. */
export function labStateDir(env: NodeJS.ProcessEnv = process.env): string {
  return resolveKovoPaths(env).labStateDir
}

const DOCKER_OBJECT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/

const LAB_RUN_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/

/** `run-label<TAB>RFC3339 creation time` per inspected network/volume (both carry only lab + run labels). */
const ARTIFACT_RUN_AGE_FORMAT: Record<'network' | 'volume', string> = {
  network: `{{index .Labels "${LAB_LABELS.run}"}}\t{{.Created.Format "2006-01-02T15:04:05Z07:00"}}`,
  volume: `{{index .Labels "${LAB_LABELS.run}"}}\t{{.CreatedAt}}`,
}

/**
 * Run ids owning `dev.kovo.lab=1` networks/volumes at least `minAgeMs` old. These carry no owner-PID labels, so a
 * run whose containers and crash record are already gone (e.g. a failed exit-time `network rm`) is only discoverable
 * here; the age gate spares a sibling's boot window, and an unparsable age is spared (fail-closed). Every listed
 * object is inspected in argv-bounded batches (no truncated scan).
 */
async function agedLabArtifactRunIds(docker: DockerRunner, kind: 'network' | 'volume', minAgeMs: number): Promise<string[]> {
  let names: string[]
  try {
    const out = await docker([kind, 'ls', '-q', '--filter', `label=${LAB_LABELS.lab}=1`], AbortSignal.timeout(10_000))
    names = out.trim().split(/\s+/).filter(Boolean)
  } catch (err) {
    console.warn(`[container-supervisor] lab ${kind} label scan unavailable: ${errorText(err)}`)
    return []
  }
  const runIds = new Set<string>()
  for (const batch of dockerArgvBatches(names.filter(n => DOCKER_OBJECT_NAME_RE.test(n)))) {
    let out: string
    try {
      out = await docker([kind, 'inspect', '-f', ARTIFACT_RUN_AGE_FORMAT[kind], ...batch], AbortSignal.timeout(10_000))
    } catch (err) {
      console.warn(`[container-supervisor] lab ${kind} inspect of ${batch.length} object(s) failed: ${errorText(err)}`)
      continue
    }
    for (const line of out.split('\n')) {
      const [rawRunId = '', rawCreated = ''] = line.trim().split('\t')
      const createdAtMs = Date.parse(rawCreated.trim())
      if (LAB_RUN_ID_RE.test(rawRunId.trim()) && Date.now() - createdAtMs >= minAgeMs) runIds.add(rawRunId.trim())
    }
  }
  return [...runIds]
}

const nothingRecovered = (runId: string): LabRecoveryResult => ({
  runId,
  containersRemoved: 0,
  networksRemoved: 0,
  volumesRemoved: 0,
  tempDirsRemoved: 0,
  recoveredFromRecord: false,
  proxyDenied: [],
  residual: null,
})

// ===========================================================================
// ContainerSupervisor
// ===========================================================================

export class ContainerSupervisor extends ContainerSupervisorReaper {
  private readonly isPidAliveFn: (pid: number) => boolean
  private readonly readPidStartTimeFn: (pid: number) => string | null
  private readonly foreignOwnerTtlMs: number

  constructor(options: ContainerSupervisorOptions = {}) {
    const env = options.env ?? process.env
    super({
      docker: options.docker ?? runDocker,
      env,
      stateDir: options.stateDir ?? labStateDir(env),
      ownerPid: options.ownerPid ?? process.pid,
      ownerPidNs: options.ownerPidNs !== undefined ? options.ownerPidNs : currentPidNamespace(),
      ownerStartTime: options.ownerStartTime !== undefined ? options.ownerStartTime : readProcStartTicks('self'),
      vmProcesses: options.vmProcesses ?? PROC_VM_PROCESSES,
    })
    this.isPidAliveFn = options.isPidAlive ?? isOwnerPidAlive
    this.readPidStartTimeFn = options.readPidStartTime ?? readProcStartTicks
    this.foreignOwnerTtlMs = Math.max(0, options.foreignOwnerTtlMs ?? DEFAULT_LAB_FOREIGN_OWNER_TTL_MS)
  }

  deleteContainerRow(
    storage: LabContainerStore | undefined,
    runId: string,
    containerName: string,
  ): void {
    if (!storage) return
    try {
      storage.deleteLabContainer(runId, containerName)
    } catch (err) {
      // A stale row is reclaimed on the next restart; surface why it survived this one.
      console.warn(`[container-supervisor] lab registry row ${runId}/${containerName} not deleted: ${errorText(err)}`)
    }
  }

  /**
   * Removes what an earlier process left of the run, as its lab's state `Recovering`: a start waits for the end, and a lab that
   * boots is left alone. A lab that runs here is stopped first.
   */
  async recover(
    runId: string,
    storage?: LabContainerStore,
    extraContainerNames: readonly string[] = [],
  ): Promise<LabRecoveryResult> {
    validateLabRunId(runId)
    const begun: Promise<Result<LabRecoveryResult, NotRemoved>>[] = []
    const recovery: LabRecovery = {
      run: () => {
        const ended = tryResultAsync(
          () => this.removeLeftovers(runId, storage, extraContainerNames),
          error => LabFailure.NotRemoved({ error }),
        )
        begun.push(ended)
        return ended
      },
    }
    while (isErr(this.labs.send(runId, On.Recover({ recovery })))) {
      if (this.isBooting(runId)) return nothingRecovered(runId)
      const { kind } = this.labs.read(runId)
      if (kind === 'Running') await this.stopRun(runId)
      else await this.labs.until(runId, s => s.kind !== kind)
    }
    await this.labs.until(runId, s => s.kind !== 'Recovering' || s.recovery !== recovery)
    const [ended] = begun
    if (ended === undefined) return nothingRecovered(runId) // a stop came before it began
    return unwrapOrThrow(await ended, ({ error }) => (error instanceof Error ? error : new Error(String(error))))
  }

  /**
   * Reap every resource for a run: containers/networks/volumes by label, plus every VM and path in the
   * persisted crash record and SQLite registry rows; live containers a freeze left paused are resumed. Idempotent.
   */
  private async removeLeftovers(
    runId: string,
    storage: LabContainerStore | undefined,
    extraContainerNames: readonly string[],
  ): Promise<LabRecoveryResult> {
    const read = readLabRunRecord(this.stateDir, runId)
    const record = isOk(read) ? read.value : null
    // Every claim is named in the record read above, so this pass reaps it; one made later stays the claimer's.
    const claims = this.ownedArtifacts(runId)
    // A record file that exists but cannot be loaded (oversize, untrusted, corrupt) may name resources
    // this pass never sees: it is never deleted or overwritten here.
    const recordRefused = !isOk(read) && read.error === 'refused'
    const result = { ...nothingRecovered(runId), recoveredFromRecord: record !== null }
    // First: a live service stays frozen until this, and every step below may be slow.
    const pausedContainers = await this.resumePaused(runId, record?.pausedContainers ?? [])
    const denied = new Set<string>()
    let listingIncomplete = false
    // A docker-proxy 403 (verb outside the compose allowlist) is reported in `proxyDenied`, never as "nothing to reap".
    const listOwned = async (kind: LabLabelKind): Promise<readonly string[]> => {
      const listing = await this.labelListing(kind, runId)
      if (listing.kind === 'listed') return listing.ids
      if (listing.failure === 'denied') denied.add(`${kind} ls`)
      listingIncomplete = true
      return []
    }
    const residualContainers: string[] = []
    const processedContainers = new Set<string>()

    const containerTargets = new Set<string>([
      ...(record?.containerNames ?? []),
      ...(record?.containerIds ?? []),
      ...(record?.proxyContainerName ? [record.proxyContainerName] : []),
      ...extraContainerNames,
      ...(await listOwned('container')),
    ])
    const reapContainer = async (target: string): Promise<void> => {
      const outcome = await this.removeContainerOutcome(storage, runId, target)
      if (outcome === 'removed') result.containersRemoved += 1
      if (outcome === 'retained') residualContainers.push(target)
    }
    for (const target of containerTargets) {
      if (!DOCKER_OBJECT_NAME_RE.test(target) || processedContainers.has(target)) continue
      await reapContainer(target)
      processedContainers.add(target)
    }
    if (storage) {
      try {
        for (const row of storage.listLabContainers(runId)) {
          if (!processedContainers.has(row.containerName)) await reapContainer(row.containerName)
        }
      } catch (err) {
        listingIncomplete = true
        console.warn(`[container-supervisor] lab registry rows for run ${runId} unreadable: ${errorText(err)}`)
      }
    }

    const networkTargets = new Set<string>([
      ...(record?.networkName ? [record.networkName] : []),
      ...(record?.forkNetworks ?? []),
      ...(await listOwned('network')),
    ])
    const networks = await this.drainNetworks([...networkTargets].filter(n => DOCKER_OBJECT_NAME_RE.test(n)), denied)
    result.networksRemoved = networks.removed

    const volumeTargets = new Set<string>([...(record?.volumes ?? []), ...(await listOwned('volume'))])
    const drained = await this.drainVolumes(runId, [...volumeTargets].filter(v => DOCKER_OBJECT_NAME_RE.test(v)), denied)
    result.volumesRemoved = drained.removed
    // Ephemeral run images (record + `dev.kovo.run` labels).
    const residualImages = await this.drainImages(runId, [...(record?.images ?? []), ...(await listOwned('image'))], denied)
    if (denied.size > 0) {
      result.proxyDenied = [...denied].sort()
      // Distinct from "0 removed": the Docker endpoint refused these verbs, so resources may remain.
      console.warn(
        `[container-supervisor] docker-proxy denied ${result.proxyDenied.join(', ')} for lab run ${runId}; ` +
          'lab networks/volumes/images were not reaped (local lab requires a host Docker daemon).',
      )
    }

    const vms = await this.drainVms(runId, {
      vmTemplates: record?.vmTemplates ?? [],
      vmClones: record?.vmClones ?? [],
    })
    result.tempDirsRemoved += vms.dirsRemoved
    const dirs = removeLabTempDirs([record?.sanitizedRepoDir, record?.proxyDir, ...(record?.leftDirs ?? [])])
    result.tempDirsRemoved += dirs.removed

    if (recordRefused) {
      console.warn(`[container-supervisor] lab run ${runId} recovery record unreadable or untrusted; left in place`)
      return result
    }
    const [residualNetwork = '', ...forkNetworks] = networks.remaining
    this.dropClaims(runId, claims)
    result.residual = this.settleRunRecord(
      runId,
      {
        containerNames: residualContainers,
        networkName: residualNetwork,
        forkNetworks,
        volumes: drained.remaining,
        images: residualImages,
        pausedContainers,
        vmTemplates: vms.vmTemplates,
        vmClones: vms.vmClones,
        leftDirs: dirs.left,
        listingIncomplete,
      },
      record?.startedAt ?? Date.now(),
    )
    return result
  }

  /**
   * Owner-protection predicate over the shared `isOwnerReapable` verdict: our own PID is never protected
   * (active runs are guarded separately), and `pid <= 0` means no owner.
   */
  private isOwnerLiveOrProtected(input: {
    pid: number
    pidNs: string | null
    startTime: string | null
    createdAtMs: number | null
  }): boolean {
    if (input.pid <= 0) return false
    const ageMs = input.createdAtMs === null ? null : Date.now() - input.createdAtMs
    return !isOwnerReapable({ ...input, ageMs }, {
      currentPidNs: this.ownerPidNs,
      isPidAlive: pid => pid !== this.ownerPid && this.isPidAliveFn(pid),
      readPidStartTime: this.readPidStartTimeFn,
      foreignOwnerTtlMs: this.foreignOwnerTtlMs,
    })
  }

  /**
   * Recover every orphaned run found in persisted crash records, Docker `dev.kovo.lab=1` label
   * scans (skipping containers owned by a different still-alive PID or foreign PID namespace
   * within TTL, currently booting, or holding live fork claims here), labelled networks/volumes older than that TTL, and optional
   * `LabContainerStore` / pre-collected persisted rows. While Docker does not say who owns every container, only runs whose own
   * record names a dead owner are recovered: any other may be the lab of a live server.
   */
  async recoverAll(
    storage?: LabContainerStore,
    options: { includeLiveOwners?: boolean; persistedContainers?: ReadonlyArray<PersistedLabContainerRef> } = {},
  ): Promise<LabRecoveryResult[]> {
    const runIds = new Set<string>()
    const extraContainersByRun = new Map<string, string[]>()
    const liveOwnerRunIds = new Set<string>()
    const abandonedByRecord = new Set<string>()
    let areOwnersKnown = true
    const isProtectedRun = (runId: string) => this.ownsRun(runId)

    // 0. Optional pre-collected persisted rows (e.g., returned by Store.recover() before row wipe)
    for (const ref of options.persistedContainers ?? []) {
      if (
        typeof ref?.runId !== 'string'
        || typeof ref?.containerName !== 'string'
        || !LAB_RUN_ID_RE.test(ref.runId)
        || !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(ref.containerName)
      ) {
        continue
      }
      if (isProtectedRun(ref.runId)) continue
      runIds.add(ref.runId)
      const list = extraContainersByRun.get(ref.runId) ?? []
      list.push(ref.containerName)
      extraContainersByRun.set(ref.runId, list)
    }

    // 1. Persisted JSON crash-recovery records
    // Foreign-owned / world-writable / symlinked state dirs and records are refused fail-closed.
    const recordScan = scanTrustedLabRunRecords(this.stateDir)
    if (recordScan.refused.length > 0) {
      console.warn(
        `[container-supervisor] refused ${recordScan.refused.length} untrusted lab state record path(s): ${[...new Set(recordScan.refused.map(r => r.reason))].join(',')}`,
      )
    }
    for (const { entry, writer } of recordScan.halfWritten)
      if (!this.isOwnerLiveOrProtected(writer)) removeHalfWrittenLabRunRecord(this.stateDir, entry)
    for (const { entry, text } of recordScan.records) {
      let parsed: Record<string, unknown> | null = null
      let why = 'it names no run'
      try {
        parsed = JSON.parse(text) as Record<string, unknown> | null
      } catch (err) {
        why = errorText(err)
      }
      const runId = parsed?.runId
      if (!parsed || typeof runId !== 'string' || !LAB_RUN_ID_RE.test(runId)) {
        // The label scan below still finds its live orphans.
        console.warn(`[container-supervisor] corrupt lab state record ${entry} skipped and left in place: ${why}`)
        continue
      }
      const { pid, pidNs, pidStartTime, updatedAt, startedAt } = parsed
      const createdAtMs = [updatedAt, startedAt].find(at => typeof at === 'number') ?? null
      const isLive = !options.includeLiveOwners && this.isOwnerLiveOrProtected({
        pid: typeof pid === 'number' ? pid : 0,
        pidNs: typeof pidNs === 'string' ? pidNs : null,
        startTime: typeof pidStartTime === 'string' ? pidStartTime : null,
        createdAtMs,
      })
      if (isLive) liveOwnerRunIds.add(runId)
      else if (!isProtectedRun(runId)) {
        runIds.add(runId)
        abandonedByRecord.add(runId)
      }
    }

    // 2. Store orphaned / stale rows (M-6): inspect active/orphaned rows BEFORE deletion
    for (const storeRunId of this.collectStoreOrphanRunIds(storage)) {
      if (!isProtectedRun(storeRunId)) {
        runIds.add(storeRunId)
      }
    }

    // 3. Docker label scan (`dev.kovo.lab=1`), checking `dev.kovo.owner-pid` + namespace/start-time when present.
    // Every listed container is inspected, in argv-bounded batches (no truncated scan).
    let ids: string[] = []
    try {
      ids = (await this.docker(['ps', '-aq', '--filter', `label=${LAB_LABELS.lab}=1`], AbortSignal.timeout(10_000)))
        .trim()
        .split(/\s+/)
        .filter(Boolean)
    } catch (err) {
      areOwnersKnown = false
      console.warn(`[container-supervisor] lab label scan unavailable: ${errorText(err)}`)
    }
    const labelFormat =
      `{{index .Config.Labels "${LAB_LABELS.run}"}}\t{{index .Config.Labels "${LAB_OWNER_PID_LABEL}"}}\t` +
      `{{index .Config.Labels "${LAB_OWNER_PID_NS_LABEL}"}}\t{{index .Config.Labels "${LAB_OWNER_START_TIME_LABEL}"}}\t{{.Created}}\t` +
      `{{index .Config.Labels "${LAB_LABELS.role}"}}`
    for (const batch of dockerArgvBatches(ids)) {
      let labels: string
      try {
        labels = await this.docker(['inspect', '-f', labelFormat, ...batch], AbortSignal.timeout(10_000))
      } catch (err) {
        areOwnersKnown = false
        console.warn(`[container-supervisor] lab label inspect of ${batch.length} container(s) failed: ${errorText(err)}`)
        continue
      }
      const lines = labels.split('\n').map(l => l.trim()).filter(Boolean)
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i]
        if (line === undefined) continue
        const [rawRunId = '', ownerPidRaw = '', ownerPidNsRaw = '', ownerStartTimeRaw = '', createdAtRaw = '', role = ''] = line.split('\t')
        // A SQLite helper names no owner, so it proves no orphan: its run may be attached to a stack and own nothing else yet.
        // It is `--rm` and ends with its client; a run found orphaned by anything else still loses its helpers.
        if (role.trim() === LAB_SQLITE_HELPER_ROLE && !options.includeLiveOwners) continue
        const runId = rawRunId.trim()
        const ownerPidNum = /^\d+$/.test(ownerPidRaw.trim()) ? Number(ownerPidRaw.trim()) : 0
        const parsedCreatedAt = createdAtRaw.trim() ? Date.parse(createdAtRaw.trim()) : NaN
        const isOtherLiveOwner = !options.includeLiveOwners
          && this.isOwnerLiveOrProtected({
            pid: ownerPidNum,
            pidNs: ownerPidNsRaw,
            startTime: ownerStartTimeRaw,
            createdAtMs: Number.isFinite(parsedCreatedAt) ? parsedCreatedAt : null,
          })
        if (isOtherLiveOwner) {
          if (runId && runId !== '<no value>') liveOwnerRunIds.add(runId)
          continue
        }

        if (runId && runId !== '<no value>' && LAB_RUN_ID_RE.test(runId)) {
          if (!isProtectedRun(runId)) {
            runIds.add(runId)
          }
        } else {
          const containerRef = batch[i]
          if (containerRef === undefined || !DOCKER_OBJECT_NAME_RE.test(containerRef)) continue
          // Unlabelled-run container carrying `dev.kovo.lab=1` with dead/no owner PID: reap directly.
          await this.tryDocker(labContainerRmArgs(containerRef), AbortSignal.timeout(10_000))
        }
      }
    }

    // 4. Network/volume-only runs (`/28` subnets + volumes whose containers and record are already gone).
    const artifactMinAgeMs = options.includeLiveOwners ? 0 : this.foreignOwnerTtlMs
    for (const kind of ['network', 'volume'] as const) {
      for (const runId of await agedLabArtifactRunIds(this.docker, kind, artifactMinAgeMs)) runIds.add(runId)
    }

    const results: LabRecoveryResult[] = []
    for (const runId of runIds) {
      if (runId === '<no value>' || isProtectedRun(runId) || liveOwnerRunIds.has(runId)) continue
      if (!areOwnersKnown && !options.includeLiveOwners && !abandonedByRecord.has(runId)) {
        console.warn(`[container-supervisor] lab run ${runId} left alone: Docker did not say who owns it`)
        continue
      }
      results.push(await this.recover(runId, storage, extraContainersByRun.get(runId)))
    }
    return results
  }
}

let sharedSupervisor: ContainerSupervisor | undefined

export function getSharedContainerSupervisor(): ContainerSupervisor {
  if (!sharedSupervisor) {
    sharedSupervisor = new ContainerSupervisor()
  }
  return sharedSupervisor
}
