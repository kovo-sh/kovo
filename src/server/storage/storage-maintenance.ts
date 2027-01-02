/**
 * Move S3 — `StorageMaintenanceController` (WAL Checkpointing, TTL/Operations Retention &
 * Safe Orphan Disk Sweeper).
 *
 * Owned by `AppRuntime` and started/stopped cleanly with `.unref()` timers:
 *  - Periodic non-blocking `PRAGMA wal_checkpoint(PASSIVE)` so WAL stays bounded during runs.
 *  - Idle-only (`activeRuns === 0`) `PRAGMA wal_checkpoint(TRUNCATE)` + `PRAGMA incremental_vacuum`.
 *  - Scheduled retention via `purgeExpiredArtifacts()` (exchanges, FTS, aged evidence, temp files).
 *  - Bounded `operations` table retention (default 7-day idempotency window).
 *  - DB-authoritative, symlink-safe orphan disk sweeper across `scratch/`, `artifacts/`, and
 *    `agent-sessions/` that never deletes active run dirs, live references, or in-flight files
 *    within the grace window.
 *  - C8-S5 fail-closed GC: every destructive stage (TTL purge, operations retention, orphan sweep)
 *    consumes ONE liveness snapshot (`repos/evidence-pins.ts`): a short write transaction pins active-run
 *    evidence in `evidence_pins`, then one read transaction takes every full-table liveness scan. If ANY
 *    liveness query errors (SQLITE_BUSY after bounded retry, missing required table, corrupt reference
 *    JSON) the whole GC aborts with zero rows/files deleted
 *    and the report carries the `StageResult` fault plus a `RunCompletenessReport`. A GC walk that hits
 *    its registered entry ceiling (`walkTruncated`) degrades the completeness verdict (`gc.walk`).
 *  - Files of deleted rows (`store-files-to-remove.ts`): the delete listed them, so they need no liveness snapshot.
 */
import { resolve } from 'node:path'
import { buildRunCompletenessReport, stageFault, toStageFailure, unwrapStage, attempt } from '../core/result/stage-result.ts'
import type { StageFailureCode, StageResult } from '../core/result/stage-result.ts'
import { assertNever, isEligibleForArtifactTtlPurge } from '../run-status.ts'
import { collectGcLivenessSnapshot } from './repos/evidence-pins.ts'
import type { GcLivenessSnapshot } from './repos/evidence-pins.ts'
import { jailedUnlinker, purgeExpiredArtifacts } from './artifact-ttl.ts'
import { liveStagedScratchDirRegistry } from '../core/scratch/live-staged-scratch-dirs.ts'
import type { ArtifactTtlPolicy, ArtifactTtlPurgeResult } from './artifact-ttl.ts'
import { sweepOrphansWithSnapshot } from './storage-maintenance-orphans.ts'
import { emptyOrphanSweepReport } from './storage-maintenance-reports.ts'
import type {
  OperationsPruneReport,
  OrphanSweepReport,
  StorageMaintenanceReport,
  WalCheckpointReport,
} from './storage-maintenance-reports.ts'
import { tenantBlobSegment } from './store-session.ts'
import type { Store } from '../store.ts'

export type {
  OperationsPruneReport,
  OrphanSweepReport,
  StorageMaintenanceReport,
  WalCheckpointReport,
} from './storage-maintenance-reports.ts'

export const DEFAULT_WAL_CHECKPOINT_INTERVAL_MS = 5 * 60_000
export const DEFAULT_MAINTENANCE_INTERVAL_MS = 30 * 60_000
export const DEFAULT_OPERATIONS_RETENTION_MS = 7 * 24 * 60 * 60_000
export const DEFAULT_ORPHAN_GRACE_MS = 30 * 60_000
export const DEFAULT_INCREMENTAL_VACUUM_PAGES = 200
const DAY_MS = 24 * 60 * 60_000

/**
 * Safe default TTL policy (R3-H-16): automatic exchange, artifact, and temp-file TTL pruning is
 * OFF (`0`) unless the operator explicitly configures retention via `StorageMaintenanceOptions.ttlRetention`
 * or environment variables (`KOVO_EXCHANGE_TTL_DAYS` / `KOVO_ARTIFACT_TTL_DAYS`).
 * When retention IS explicitly enabled, cited exchanges/evidence and non-terminal runs stay protected.
 */
export const DEFAULT_MAINTENANCE_TTL_POLICY: ArtifactTtlPolicy = {
  exchangeTtlMs: 0,
  artifactTtlMs: 0,
  tempFileTtlMs: 0,
  keepLatestExchanges: 0,
  preserveConfirmedEvidence: true,
  actor: 'storage-maintenance',
}

function parsePositiveDaysEnv(raw: string | undefined): number {
  if (typeof raw !== 'string') return 0
  const trimmed = raw.trim()
  if (!trimmed) return 0
  const days = Number(trimmed)
  if (!Number.isFinite(days) || days <= 0) return 0
  return Math.round(days * DAY_MS)
}

function hasPositiveTtl(policy: ArtifactTtlPolicy): boolean {
  return (policy.exchangeTtlMs ?? 0) > 0
    || (policy.artifactTtlMs ?? 0) > 0
    || (policy.tempFileTtlMs ?? 0) > 0
}

/**
 * How scheduled GC decides artifact/exchange/temp TTL retention:
 *  - `from_env`: resolve `KOVO_EXCHANGE_TTL_DAYS` / `KOVO_ARTIFACT_TTL_DAYS`; OFF when neither is a positive number.
 *  - `disabled`: never TTL-prune, whatever the environment says.
 *  - `enabled`: prune with `policy`, merged onto `DEFAULT_MAINTENANCE_TTL_POLICY`.
 */
export type TtlRetentionMode =
  | { kind: 'from_env' }
  | { kind: 'disabled' }
  | { kind: 'enabled'; policy: ArtifactTtlPolicy }

/** A retention mode with the environment already consulted. */
export type ResolvedTtlRetention = Exclude<TtlRetentionMode, { kind: 'from_env' }>

function enabledIfPositive(policy: ArtifactTtlPolicy): ResolvedTtlRetention {
  const merged: ArtifactTtlPolicy = { ...DEFAULT_MAINTENANCE_TTL_POLICY, ...policy }
  return hasPositiveTtl(merged) ? { kind: 'enabled', policy: merged } : { kind: 'disabled' }
}

/**
 * Resolve a `TtlRetentionMode` against the environment (R3-H-16 safety contract). A policy without any
 * positive TTL resolves to `disabled`. Scheduled GC always adds the `terminal_only` run guard plus the
 * liveness snapshot's pinned runs on top of an `enabled` policy.
 */
export function resolveTtlRetention(mode: TtlRetentionMode, env: NodeJS.ProcessEnv = process.env): ResolvedTtlRetention {
  switch (mode.kind) {
    case 'disabled':
      return mode
    case 'enabled':
      return enabledIfPositive(mode.policy)
    case 'from_env':
      return enabledIfPositive({
        exchangeTtlMs: parsePositiveDaysEnv(env.KOVO_EXCHANGE_TTL_DAYS),
        artifactTtlMs: parsePositiveDaysEnv(env.KOVO_ARTIFACT_TTL_DAYS),
      })
    default:
      return assertNever(mode)
  }
}

export interface StorageMaintenanceOptions {
  store: Store
  /** Data directory root (defaults to `store.directory`). */
  dataDir?: string
  /** Callback returning active in-memory run IDs (e.g. `AppRuntime.activeRunIds()`). */
  getActiveRunIds?: () => readonly string[]
  /** Periodic WAL PASSIVE checkpoint interval in ms (`<= 0` disables timer). Default 5m. */
  walCheckpointIntervalMs?: number
  /** Periodic full maintenance sweep interval in ms (`<= 0` disables timer). Default 30m. */
  maintenanceIntervalMs?: number
  /** Artifact/exchange/temp TTL retention mode; required so every caller states its retention choice. */
  ttlRetention: TtlRetentionMode
  /** Optional environment map used when resolving `KOVO_*_TTL_DAYS` (defaults to `process.env`). */
  env?: NodeJS.ProcessEnv
  /** Operations table idempotency retention window in ms (`<= 0` disables). Default 7d. */
  operationsRetentionMs?: number
  /** Grace window protecting recently created/in-flight files from orphan sweeping. Default 30m. */
  orphanGraceMs?: number
  /** Max freelist pages reclaimed per idle incremental vacuum (`<= 0` disables). Default 200. */
  incrementalVacuumPages?: number
  /** Optional extra scratch roots scanned in addition to `<dataDir>/scratch`. */
  scratchDirs?: readonly string[]
  /** Injectable clock for deterministic testing. */
  now?: () => number
  /**
   * Extra structured error hook for background maintenance failures. Errors are ALWAYS counted into `health()` first;
   * `AppRuntime` always wires a structured-warning sink so production failures are never silent.
   */
  onError?: (stage: string, error: unknown, health: StorageMaintenanceHealth) => void
}

/** Background-maintenance error accounting (WAL checkpoint, GC stages, whole-cycle throws). */
export interface StorageMaintenanceHealth {
  errorCount: number
  lastMaintenanceError: {
    stage: string
    code: StageFailureCode
    errorName: string
    message: string
    at: string
  } | null
}

/** Completeness stage for a GC walk that hit its registered entry ceiling (entries past it were kept). */
function walkTruncatedStage(sources: readonly string[]): StageResult<null> {
  return {
    status: 'degraded',
    stage: 'gc.walk',
    value: null,
    failures: sources.map(stage => ({
      stage,
      code: 'walk_truncated',
      errorName: 'WalkTruncated',
      message: `${stage} walk hit its registered entry ceiling; remaining entries were kept for the next cycle.`,
      transient: true,
      attempts: 1,
    })),
  }
}

type UpkeepTimer = ReturnType<typeof setInterval>

/** `running` owns at least one timer; `undefined` there means that the options disable that timer. */
type UpkeepPhase =
  | { readonly kind: 'idle' }
  | {
      readonly kind: 'running'
      readonly walTimer: UpkeepTimer | undefined
      readonly maintenanceTimer: UpkeepTimer | undefined
    }

export class StorageMaintenanceController {
  private readonly store: Store
  private readonly dataDir: string
  private readonly getActiveRunIdsFn: (() => readonly string[]) | undefined
  private readonly walCheckpointIntervalMs: number
  private readonly maintenanceIntervalMs: number
  private readonly ttlRetention: ResolvedTtlRetention
  private readonly operationsRetentionMs: number
  private readonly orphanGraceMs: number
  private readonly incrementalVacuumPages: number
  private readonly scratchDirs: readonly string[]
  private readonly nowFn: () => number
  private readonly onError: StorageMaintenanceOptions['onError']
  private errorCount = 0
  private lastMaintenanceError: StorageMaintenanceHealth['lastMaintenanceError'] = null

  private phase: UpkeepPhase = { kind: 'idle' }

  constructor(options: StorageMaintenanceOptions) {
    this.store = options.store
    this.dataDir = resolve(options.dataDir ?? options.store.directory)
    this.getActiveRunIdsFn = options.getActiveRunIds
    this.walCheckpointIntervalMs = options.walCheckpointIntervalMs ?? DEFAULT_WAL_CHECKPOINT_INTERVAL_MS
    this.maintenanceIntervalMs = options.maintenanceIntervalMs ?? DEFAULT_MAINTENANCE_INTERVAL_MS
    this.ttlRetention = resolveTtlRetention(options.ttlRetention, options.env)
    this.operationsRetentionMs = options.operationsRetentionMs ?? DEFAULT_OPERATIONS_RETENTION_MS
    this.orphanGraceMs = Math.max(0, options.orphanGraceMs ?? DEFAULT_ORPHAN_GRACE_MS)
    this.incrementalVacuumPages = Math.max(0, Math.trunc(options.incrementalVacuumPages ?? DEFAULT_INCREMENTAL_VACUUM_PAGES))
    this.scratchDirs = options.scratchDirs ?? []
    this.nowFn = options.now ?? (() => Date.now())
    this.onError = options.onError
  }

  /** Start periodic `.unref()` maintenance timers (idempotent). */
  start(): void {
    if (this.phase.kind === 'running') return
    const walTimer = this.every(this.walCheckpointIntervalMs, 'wal_checkpoint', () => this.runCheckpoint({ allowTruncate: false }))
    const maintenanceTimer = this.every(this.maintenanceIntervalMs, 'maintenance_cycle', () => this.runMaintenanceCycle())
    if (walTimer || maintenanceTimer) this.phase = { kind: 'running', walTimer, maintenanceTimer }
  }

  private every(intervalMs: number, stage: string, tick: () => void): UpkeepTimer | undefined {
    if (!(intervalMs > 0)) return undefined
    const timer = setInterval(() => {
      if (this.phase.kind !== 'running') return
      try {
        tick()
      } catch (error) {
        this.recordError(stage, error)
      }
    }, intervalMs)
    timer.unref()
    return timer
  }

  /** Stop all maintenance timers cleanly (idempotent). */
  stop(): void {
    switch (this.phase.kind) {
      case 'idle':
        return
      case 'running':
        clearInterval(this.phase.walTimer)
        clearInterval(this.phase.maintenanceTimer)
        this.phase = { kind: 'idle' }
        return
      default:
        assertNever(this.phase)
    }
  }

  isRunning(): boolean {
    return this.phase.kind === 'running'
  }

  /** Background-maintenance error counter + last failure (bounded, never the raw error object). */
  health(): StorageMaintenanceHealth {
    return { errorCount: this.errorCount, lastMaintenanceError: this.lastMaintenanceError }
  }

  /** Count + classify a background failure BEFORE the hook so a throwing / absent hook can never silence it. */
  private recordError(stage: string, error: unknown): void {
    const failure = toStageFailure(stage, error)
    this.errorCount += 1
    this.lastMaintenanceError = {
      stage,
      code: failure.code,
      errorName: failure.errorName,
      message: failure.message,
      at: new Date(this.nowFn()).toISOString(),
    }
    this.onError?.(stage, error, this.health())
  }

  /** Defensive copy of the resolved TTL retention mode. */
  effectiveTtlRetention(): ResolvedTtlRetention {
    return structuredClone(this.ttlRetention)
  }

  /** Run the TTL purge for the resolved mode; `null` when TTL pruning is disabled. */
  private purgeTtlStage(liveness: GcLivenessSnapshot, now: number): StageResult<ArtifactTtlPurgeResult> | null {
    const retention = this.ttlRetention
    switch (retention.kind) {
      case 'disabled':
        return null
      case 'enabled':
        return attempt('gc.ttl', () => purgeExpiredArtifacts(this.store, {
          ...retention.policy,
          runGuard: { kind: 'terminal_only', protectedRunIds: liveness.activeRunIds },
          // Runs owning pinned evidence are skipped entirely by the TTL purge, under every run guard.
          pinnedRunIds: liveness.pinnedRunIds,
          now,
        }))
      default:
        return assertNever(retention)
    }
  }

  /**
   * Resolve active runs from both in-memory `AppRuntime` and SQLite `runs.status = 'running'`.
   * Fail-closed: a failed liveness query is a `fault`, never an empty (= "nothing active") set.
   */
  activeRunIdsResult(): StageResult<Set<string>> {
    return attempt('gc.active_runs', () => {
      const active = new Set<string>()
      for (const id of this.getActiveRunIdsFn?.() ?? []) {
        if (id) active.add(id)
      }
      const rows = this.store.client.prepare(
        "SELECT id FROM runs WHERE status = 'running'",
      ).all() as Array<{ id: string }>
      for (const row of rows) {
        if (row.id) active.add(row.id)
      }
      return active
    }, { maxAttempts: 3 })
  }

  /** Throwing variant of `activeRunIdsResult()` (raises `StageFaultError` instead of returning `[]`). */
  activeRunIds(): Set<string> {
    return unwrapStage(this.activeRunIdsResult())
  }

  /**
   * Take the authoritative, transactional GC liveness snapshot (pins active-run evidence in
   * `evidence_pins`). Returns a `fault` when ANY liveness query fails; callers must delete nothing.
   */
  collectLiveness(options: { now?: number } = {}): StageResult<GcLivenessSnapshot> {
    const flushed = attempt('gc.flush', () => this.store.flushNow())
    if (flushed.status === 'fault') return stageFault('gc.liveness', flushed.failure)
    return collectGcLivenessSnapshot(this.store.client, {
      inMemoryActiveRunIds: this.getActiveRunIdsFn?.() ?? [],
      isRunEligibleForGc: status => isEligibleForArtifactTtlPurge(status),
      tenantSegment: tenantBlobSegment,
      inWriteTransaction: fn => this.store.transaction(fn, { behavior: 'immediate' }),
      inReadTransaction: fn => this.store.transaction(fn, { behavior: 'deferred' }),
      maxBusyAttempts: 2,
      now: options.now ?? this.nowFn(),
    })
  }

  /**
   * Run a SQLite WAL checkpoint. Always uses non-blocking `PASSIVE` while runs are active;
   * runs `TRUNCATE` + `PRAGMA incremental_vacuum` strictly when `allowTruncate` is true and
   * `activeRuns === 0`.
   */
  runCheckpoint(options: { allowTruncate?: boolean } = {}): WalCheckpointReport {
    this.store.flushNow()
    const active = this.activeRunIdsResult()
    // Fail closed: if liveness is unknown, assume runs are active (non-blocking PASSIVE only).
    const activeRuns = active.status === 'fault' ? Number.POSITIVE_INFINITY : active.value.size
    const useTruncate = Boolean(options.allowTruncate) && activeRuns === 0
    const mode: 'passive' | 'truncate' = useTruncate ? 'truncate' : 'passive'
    const pragma = useTruncate ? 'PRAGMA wal_checkpoint(TRUNCATE)' : 'PRAGMA wal_checkpoint(PASSIVE)'
    const row = this.store.client.prepare(pragma).get() as
      | { busy?: number; log?: number; checkpointed?: number }
      | undefined

    let incrementalVacuumRan = false
    if (useTruncate && this.incrementalVacuumPages > 0) {
      this.store.client.exec(`PRAGMA incremental_vacuum(${this.incrementalVacuumPages});`)
      incrementalVacuumRan = true
    }

    return {
      mode,
      busy: Number(row?.busy ?? 0),
      log: Number(row?.log ?? 0),
      checkpointed: Number(row?.checkpointed ?? 0),
      activeRuns: Number.isFinite(activeRuns) ? activeRuns : -1,
      incrementalVacuumRan,
      incrementalVacuumPages: incrementalVacuumRan ? this.incrementalVacuumPages : 0,
    }
  }

  /** Enforce bounded retention on the idempotency `operations` table (default 7-day window). */
  pruneOperations(options: { retentionMs?: number; now?: number } = {}): OperationsPruneReport {
    const retentionMs = options.retentionMs ?? this.operationsRetentionMs
    const now = options.now ?? this.nowFn()
    const cutoff = now - Math.max(0, retentionMs)
    if (!(retentionMs > 0)) {
      return { deleted: 0, cutoff, retentionMs }
    }
    const cols = this.store.client.prepare('PRAGMA table_info(operations)').all() as Array<{ name: string }>
    if (!cols.some(col => col.name === 'created_at')) {
      return { deleted: 0, cutoff, retentionMs }
    }
    const deleted = this.store.transaction(() => {
      const info = this.store.client.prepare(
        'DELETE FROM operations WHERE created_at < ?',
      ).run(cutoff)
      return Number(info.changes ?? 0)
    }, { behavior: 'immediate' })
    return { deleted, cutoff, retentionMs }
  }

  /**
   * Sweep stale orphaned disk files across `scratch/`, `artifacts/`, and `agent-sessions/`.
   * Never follows symlinks, never touches active run dirs, never removes DB-referenced files,
   * and respects `graceMs` so in-flight writes cannot be raced.
   */
  sweepOrphans(options: { graceMs?: number; now?: number } = {}): OrphanSweepReport {
    return unwrapStage(this.sweepOrphansStage(options))
  }

  /**
   * `StageResult` form of `sweepOrphans()`: returns a `fault` (with ZERO files deleted) when the
   * liveness snapshot cannot be taken. Pass `liveness` to reuse a snapshot taken earlier in the cycle.
   */
  sweepOrphansStage(
    options: { graceMs?: number | undefined; now?: number; liveness?: GcLivenessSnapshot } = {},
  ): StageResult<OrphanSweepReport> {
    const now = options.now ?? this.nowFn()
    let snapshot = options.liveness
    if (!snapshot) {
      const liveness = this.collectLiveness({ now })
      if (liveness.status === 'fault') return stageFault('gc.orphans', liveness.failure)
      snapshot = liveness.value
    }
    const host = {
      dataDir: this.dataDir,
      scratchDirs: this.scratchDirs,
      orphanGraceMs: this.orphanGraceMs,
      liveScratchDirs: liveStagedScratchDirRegistry(),
      safeUnlinkFile: jailedUnlinker(this.dataDir),
    }
    // A liveness snapshot with a non-custody protective id throws before any deletion -> `gc.orphans` fault.
    const liveness = snapshot
    return attempt('gc.orphans', () => sweepOrphansWithSnapshot(host, liveness, now, options.graceMs))
  }


  /**
   * Execute a full maintenance pass (fully synchronous, so timer ticks can never overlap):
   *  1. Artifact/exchange/temp TTL purge (`artifact-ttl.ts`)
   *  2. Bounded `operations` table retention
   *  3. Orphan disk file sweep (`scratch/`, `artifacts/`, `agent-sessions/`)
   *  4. WAL checkpoint (`TRUNCATE` + `incremental_vacuum` when `activeRuns === 0`, else `PASSIVE`)
   */
  runMaintenanceCycle(options: { now?: number; graceMs?: number } = {}): StorageMaintenanceReport {
    const now = options.now ?? this.nowFn()
    const errors: string[] = []
    const stages: Array<StageResult<unknown>> = []
    let ttl: ArtifactTtlPurgeResult | null = null
    let operations: OperationsPruneReport = { deleted: 0, cutoff: now, retentionMs: this.operationsRetentionMs }
    let orphans: OrphanSweepReport = emptyOrphanSweepReport()
    let checkpoint: WalCheckpointReport = {
      mode: 'passive',
      busy: 0,
      log: 0,
      checkpointed: 0,
      activeRuns: 0,
      incrementalVacuumRan: false,
      incrementalVacuumPages: 0,
    }
    const recordStage = <T>(result: StageResult<T>, label: string): T | undefined => {
      stages.push(result)
      if (result.status !== 'fault') return result.value
      errors.push(`${label}: ${result.failure.code}: ${result.failure.message}`)
      this.recordError(label, result.failure)
      return undefined
    }

    // Before the rest, and also when it is aborted: these are on the list by name, and the disk logs what it refuses.
    recordStage(attempt('gc.files_to_remove', () => this.store.session.filesToRemove.remove()), 'files_to_remove')

    // 0. Fail-closed liveness snapshot: every destructive stage below depends on it.
    const liveness = recordStage(this.collectLiveness({ now }), 'liveness')
    const gcAborted = liveness === undefined

    if (liveness) {
      const purge = this.purgeTtlStage(liveness, now)
      if (purge) ttl = recordStage(purge, 'ttl') ?? null

      operations = recordStage(attempt('gc.operations', () => this.pruneOperations({ now })), 'operations') ?? operations
      orphans = recordStage(this.sweepOrphansStage({ now, graceMs: options.graceMs, liveness }), 'orphans') ?? orphans

      const truncatedWalks = [
        ...(ttl?.walkTruncated ? ['gc.ttl'] : []),
        ...(orphans.walkTruncated ? ['gc.orphans'] : []),
      ]
      if (truncatedWalks.length > 0) stages.push(walkTruncatedStage(truncatedWalks))
    }

    checkpoint = recordStage(attempt('gc.checkpoint', () => this.runCheckpoint({ allowTruncate: !gcAborted })), 'checkpoint') ?? checkpoint

    return {
      ranAt: new Date(now).toISOString(),
      activeRuns: checkpoint.activeRuns,
      checkpoint,
      ttl,
      operations,
      orphans,
      errors,
      gcAborted,
      pins: liveness?.pins ?? { pinned: 0, released: 0, expired: 0 },
      completeness: buildRunCompletenessReport(stages),
    }
  }
}
