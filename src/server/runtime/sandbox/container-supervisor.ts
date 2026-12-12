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
 * `-records` (crash-recovery record files), `-signals` (signal/exit reaping hooks), `-proxy-denial`
 * (socket-proxy 403 classification), and the class
 * chain `-registry` -> `-reaper` -> `ContainerSupervisor` (option resolution, label scans, recovery).
 */
import { existsSync } from 'node:fs'
import { resolveKovoPaths } from '../../core/config/kovo-paths.ts'
import { assertNever } from '../../run-status.ts'
import {
  LAB_LABELS,
  LAB_PATHS,
  runDocker,
  safeRemoveLabTempDir,
  validateLabRunId,
} from '../../lab-proxy.ts'
import type { DockerRunner } from '../../lab-proxy.ts'
import {
  LAB_OWNER_PID_LABEL,
  LAB_OWNER_PID_NS_LABEL,
  LAB_OWNER_START_TIME_LABEL,
} from './container-supervisor-contract.ts'
import type {
  ContainerSupervisorOptions,
  LabContainerStore,
  LabReclaimResult,
  LabRecoveryResult,
  LabRunRecord,
  PersistedLabContainerRef,
} from './container-supervisor-contract.ts'
import { ContainerSupervisorReaper, dockerArgvBatches, isMissingContainerError } from './container-supervisor-reaper.ts'
import { errorText } from './container-supervisor-registry.ts'
import { isDockerProxyDeniedError, removeDockerArtifact } from './container-supervisor-proxy-denial.ts'
import { releaseLabNetworkSubnet } from '../lab/lab-proxy-container-args.ts'
import { parseLabExternalSidecarRecord } from '../lab/lab-external-sidecar.ts'
import { classifyOwnerLiveness, currentPidNamespace, readProcStartTicks } from './worker-backend-owner.ts'
import {
  labRunRecordPath,
  readTrustedLabRunRecordText,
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
  LabContainerStatus,
  LabContainerStore,
  LabReclaimResult,
  LabRecoveryResult,
  LabRunRecord,
  PersistedLabContainerRef,
  SupervisedTargetHandle,
  SupervisedTargetState,
} from './container-supervisor-contract.ts'
export { labRunRecordPath, removeLabRunRecord, writeLabRunRecord } from './container-supervisor-records.ts'
export { bindLabSignalHooks } from './container-supervisor-signals.ts'
export type { LabSignalHookOptions, LabSignalHookTarget } from './container-supervisor-signals.ts'

export const DEFAULT_LAB_FOREIGN_OWNER_TTL_MS = 30 * 60_000

// ===========================================================================
// Durable crash-recovery state records
// ===========================================================================

/** Directory holding crash-recovery records; owner-only, disk-backed (never tmpfs), never inside the repo. */
export function labStateDir(env: NodeJS.ProcessEnv = process.env): string {
  return resolveKovoPaths(env).labStateDir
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
  return {
    version: 1,
    runId,
    networkName: typeof parsed.networkName === 'string' ? parsed.networkName : '',
    containerNames: strings(parsed.containerNames),
    containerIds: strings(parsed.containerIds),
    ...(typeof parsed.proxyContainerName === 'string' ? { proxyContainerName: parsed.proxyContainerName } : {}),
    volumes: strings(parsed.volumes),
    ...(typeof parsed.sanitizedRepoDir === 'string' ? { sanitizedRepoDir: parsed.sanitizedRepoDir } : {}),
    ...(typeof parsed.proxyDir === 'string' ? { proxyDir: parsed.proxyDir } : {}),
    ...(externalSidecar ? { externalSidecar } : {}),
    startedAt: typeof parsed.startedAt === 'number' ? parsed.startedAt : Date.now(),
    updatedAt: typeof parsed.updatedAt === 'number' ? parsed.updatedAt : Date.now(),
    pid: typeof parsed.pid === 'number' ? parsed.pid : 0,
  }
}

const DOCKER_OBJECT_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/

type LabelKind = 'container' | 'network' | 'volume'

/**
 * Full label listing for one run: callers drain every owned object in argv-bounded batches (never
 * truncated here). `failure` makes an unknown listing distinct from an empty one.
 */
async function labelListing(
  docker: DockerRunner,
  kind: LabelKind,
  runId: string,
): Promise<{ ids: string[]; failure: 'denied' | 'error' | null }> {
  const filter = `label=${LAB_LABELS.run}=${runId}`
  const args = kind === 'container' ? ['ps', '-aq', '--filter', filter] : [kind, 'ls', '-q', '--filter', filter]
  try {
    const out = await docker(args, AbortSignal.timeout(10_000))
    return { ids: out.trim().split(/\s+/).filter(Boolean), failure: null }
  } catch (err) {
    if (isDockerProxyDeniedError(err)) return { ids: [], failure: 'denied' }
    console.warn(`[container-supervisor] ${kind} ls for lab run ${runId} failed: ${errorText(err)}`)
    return { ids: [], failure: 'error' }
  }
}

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

function defaultIsPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code
    return code === 'EPERM'
  }
}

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
    })
    this.isPidAliveFn = options.isPidAlive ?? defaultIsPidAlive
    this.readPidStartTimeFn = options.readPidStartTime ?? readProcStartTicks
    this.foreignOwnerTtlMs = Math.max(0, options.foreignOwnerTtlMs ?? DEFAULT_LAB_FOREIGN_OWNER_TTL_MS)
  }

  /**
   * Label scan. A docker-proxy 403 (verb outside the compose allowlist) is recorded in `denied`
   * when supplied, so recovery reports it instead of silently looking like "nothing to reap".
   */
  async listByLabel(
    kind: 'container' | 'network' | 'volume',
    runId: string,
    denied?: Set<string>,
  ): Promise<string[]> {
    const listing = await labelListing(this.docker, kind, runId)
    if (listing.failure === 'denied') denied?.add(`${kind} ls`)
    return listing.ids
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
   * Reclaim containers persisted in SQLite (`Store.recover()`). Each candidate is removed only
   * when its `dev.kovo.run` label matches the requested run.
   */
  async reclaimPersisted(
    containers: ReadonlyArray<PersistedLabContainerRef>,
    storage?: LabContainerStore,
  ): Promise<LabReclaimResult> {
    const result: LabReclaimResult = { removed: 0, skipped: 0, mismatched: 0 }
    const seen = new Set<string>()
    for (const ref of containers) {
      if (
        typeof ref?.runId !== 'string' ||
        typeof ref?.containerName !== 'string' ||
        !LAB_RUN_ID_RE.test(ref.runId) ||
        !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(ref.containerName)
      ) {
        result.skipped += 1
        continue
      }
      const key = `${ref.runId}\u0000${ref.containerName}`
      if (seen.has(key)) continue
      seen.add(key)

      let label: string | null = null
      try {
        label = (await this.docker(
          ['inspect', '-f', `{{index .Config.Labels "${LAB_LABELS.run}"}}`, ref.containerName],
          AbortSignal.timeout(5_000),
        )).trim()
      } catch (err) {
        if (isMissingContainerError(err)) {
          this.deleteContainerRow(storage, ref.runId, ref.containerName)
        }
        result.skipped += 1
        continue
      }
      if (label !== ref.runId) {
        result.mismatched += 1
        continue
      }
      const removed = await this.tryDocker(['container', 'rm', '--force', ref.containerName], AbortSignal.timeout(10_000))
      if (removed) {
        result.removed += 1
        this.deleteContainerRow(storage, ref.runId, ref.containerName)
      } else {
        result.skipped += 1
      }
    }
    return result
  }

  /**
   * Reap every resource for a run: containers/networks/volumes by label, plus every path in the
   * persisted crash record and SQLite registry rows. Idempotent.
   */
  async recover(
    runId: string,
    storage?: LabContainerStore,
    extraContainerNames: readonly string[] = [],
  ): Promise<LabRecoveryResult> {
    validateLabRunId(runId)
    if (this.inFlightBootIds.has(runId)) {
      return {
        runId,
        containersRemoved: 0,
        networksRemoved: 0,
        volumesRemoved: 0,
        tempDirsRemoved: 0,
        recoveredFromRecord: false,
      }
    }
    if (this.active.has(runId)) {
      await this.stopRun(runId)
    }
    const record = readLabRunRecord(this.stateDir, runId)
    // A record file that exists but cannot be loaded (oversize, untrusted, corrupt) may name resources
    // this pass never sees: it is never deleted or overwritten here.
    const recordRefused = record === null && existsSync(labRunRecordPath(this.stateDir, runId))
    const result: LabRecoveryResult = {
      runId,
      containersRemoved: 0,
      networksRemoved: 0,
      volumesRemoved: 0,
      tempDirsRemoved: 0,
      recoveredFromRecord: record !== null,
    }
    const denied = new Set<string>()
    let listingIncomplete = false
    const listOwned = async (kind: LabelKind): Promise<string[]> => {
      const listing = await labelListing(this.docker, kind, runId)
      if (listing.failure === 'denied') denied.add(`${kind} ls`)
      if (listing.failure !== null) listingIncomplete = true
      return listing.ids
    }
    const residualContainers: string[] = []
    const processedContainers = new Set<string>()

    // c57 `kovo-ext` sidecar first: detached from an operator network (never removed), then its socket dir.
    const sidecar = record?.externalSidecar
    let sidecarResidual = false
    if (sidecar) {
      const teardown = await this.teardownExternalSidecar(runId, sidecar, storage)
      if (teardown.container === 'removed') result.containersRemoved += 1
      if (teardown.container === 'retained') residualContainers.push(sidecar.containerName)
      if (teardown.socketDirRemoved) result.tempDirsRemoved += 1
      sidecarResidual = teardown.container === 'retained' || teardown.socketDirLeft
      processedContainers.add(sidecar.containerName)
    }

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
      ...(await listOwned('network')),
    ])
    const residualNetworks: string[] = []
    for (const network of networkTargets) {
      if (!DOCKER_OBJECT_NAME_RE.test(network)) continue
      if (sidecar && !sidecar.networkOwned && network === sidecar.networkName) continue
      const outcome = await removeDockerArtifact(this.docker, ['network', 'rm', network], denied)
      if (outcome === 'removed') result.networksRemoved += 1
      if (outcome === 'retained') {
        residualNetworks.push(network)
        continue
      }
      // Only a gone network returns its `/28` subnet slot to the allocator pool.
      releaseLabNetworkSubnet(network)
    }

    const volumeTargets = new Set<string>([...(record?.volumes ?? []), ...(await listOwned('volume'))])
    const drained = await this.drainVolumes(runId, [...volumeTargets].filter(v => DOCKER_OBJECT_NAME_RE.test(v)), denied)
    result.volumesRemoved = drained.removed
    if (denied.size > 0) {
      result.proxyDenied = [...denied].sort()
      // Distinct from "0 removed": the Docker endpoint refused these verbs, so resources may remain.
      console.warn(
        `[container-supervisor] docker-proxy denied ${result.proxyDenied.join(', ')} for lab run ${runId}; ` +
          'lab networks/volumes were not reaped (local lab requires a host Docker daemon).',
      )
    }

    if (safeRemoveLabTempDir(record?.sanitizedRepoDir, [LAB_PATHS.repoPrefix])) result.tempDirsRemoved += 1
    if (safeRemoveLabTempDir(record?.proxyDir, [LAB_PATHS.proxyPrefix])) result.tempDirsRemoved += 1

    if (recordRefused) {
      console.warn(`[container-supervisor] lab run ${runId} recovery record unreadable or untrusted; left in place`)
      return result
    }
    // Extra networks beyond the record's one are label-discoverable; the record keeps the first for resumption.
    const residualNetwork = residualNetworks[0] ?? ''
    const { externalSidecar: _sidecar, ...recordBase } = record ?? { startedAt: Date.now() }
    const residual = this.settleRunRecord(
      runId,
      { containerNames: residualContainers, networkName: residualNetwork, volumes: drained.remaining, listingIncomplete },
      { ...recordBase, ...(sidecar && sidecarResidual ? { externalSidecar: sidecar } : {}) },
    )
    if (residual) result.residual = residual
    return result
  }

  /**
   * Owner-protection predicate over the shared H-31 `classifyOwnerLiveness` verdict: `foreign_ns` (foreign or
   * unlabelled PID namespace) is spared until `foreignOwnerTtlMs` has elapsed (unknown age: spared), our own PID
   * is never protected (active runs are guarded separately), and `pid <= 0` means no owner.
   */
  private isOwnerLiveOrProtected(input: {
    pid: number
    pidNs: string | null
    startTime: string | null
    createdAtMs: number | null
  }): boolean {
    if (input.pid <= 0) return false
    const liveness = classifyOwnerLiveness(input, {
      currentPidNs: this.ownerPidNs,
      isPidAlive: pid => pid !== this.ownerPid && this.isPidAliveFn(pid),
      readPidStartTime: this.readPidStartTimeFn,
    })
    switch (liveness) {
      case 'dead':
        return false
      case 'alive':
        return true
      case 'foreign_ns':
        return input.createdAtMs === null || !Number.isFinite(input.createdAtMs)
          || Date.now() - input.createdAtMs < this.foreignOwnerTtlMs
      default:
        return assertNever(liveness, 'Unexpected OwnerLiveness')
    }
  }

  /**
   * Recover every orphaned run found in persisted crash records, Docker `dev.kovo.lab=1` label
   * scans (skipping containers owned by a different still-alive PID or foreign PID namespace
   * within TTL or currently booting), labelled networks/volumes older than that TTL, and optional
   * `LabContainerStore` / pre-collected persisted rows.
   */
  async recoverAll(
    storage?: LabContainerStore,
    options: { includeLiveOwners?: boolean; persistedContainers?: ReadonlyArray<PersistedLabContainerRef> } = {},
  ): Promise<LabRecoveryResult[]> {
    const runIds = new Set<string>()
    const extraContainersByRun = new Map<string, string[]>()
    const liveOwnerRunIds = new Set<string>()
    const isProtectedRun = (runId: string) => this.active.has(runId) || this.inFlightBootIds.has(runId)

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
    try {
      for (const { text } of recordScan.records) {
        try {
          const parsed = JSON.parse(text) as {
            runId?: unknown
            pid?: unknown
            pidNs?: unknown
            pidStartTime?: unknown
            updatedAt?: unknown
            startedAt?: unknown
          }
          const pid = typeof parsed.pid === 'number' ? parsed.pid : 0
          const createdAtMs = typeof parsed.updatedAt === 'number'
            ? parsed.updatedAt
            : (typeof parsed.startedAt === 'number' ? parsed.startedAt : null)
          if (
            !options.includeLiveOwners
            && this.isOwnerLiveOrProtected({
              pid,
              pidNs: typeof parsed.pidNs === 'string' ? parsed.pidNs : null,
              startTime: typeof parsed.pidStartTime === 'string' ? parsed.pidStartTime : null,
              createdAtMs,
            })
          ) {
            if (typeof parsed.runId === 'string') liveOwnerRunIds.add(parsed.runId)
            continue
          }
          if (typeof parsed.runId === 'string' && LAB_RUN_ID_RE.test(parsed.runId)) {
            if (!isProtectedRun(parsed.runId)) runIds.add(parsed.runId)
          }
        } catch {
          // Ignore unreadable/corrupt records; the label scan below still finds live orphans.
        }
      }
    } catch {
      // No state dir yet.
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
      console.warn(`[container-supervisor] lab label scan unavailable: ${errorText(err)}`)
    }
    const labelFormat =
      `{{index .Config.Labels "${LAB_LABELS.run}"}}\t{{index .Config.Labels "${LAB_OWNER_PID_LABEL}"}}\t` +
      `{{index .Config.Labels "${LAB_OWNER_PID_NS_LABEL}"}}\t{{index .Config.Labels "${LAB_OWNER_START_TIME_LABEL}"}}\t{{.Created}}`
    for (const batch of dockerArgvBatches(ids)) {
      let labels: string
      try {
        labels = await this.docker(['inspect', '-f', labelFormat, ...batch], AbortSignal.timeout(10_000))
      } catch (err) {
        console.warn(`[container-supervisor] lab label inspect of ${batch.length} container(s) failed: ${errorText(err)}`)
        continue
      }
      const lines = labels.split('\n').map(l => l.trim()).filter(Boolean)
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i]
        const [rawRunId = '', ownerPidRaw = '', ownerPidNsRaw = '', ownerStartTimeRaw = '', createdAtRaw = ''] = line.split('\t')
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
        } else if (batch[i] && DOCKER_OBJECT_NAME_RE.test(batch[i])) {
          // Unlabelled-run container carrying `dev.kovo.lab=1` with dead/no owner PID: reap directly.
          await this.tryDocker(['container', 'rm', '--force', batch[i]], AbortSignal.timeout(10_000))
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
