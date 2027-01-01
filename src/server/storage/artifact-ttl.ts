/**
 * v7 M4 Production Operations — Deterministic Artifact TTL Purge.
 *
 * Purges expired broker exchanges (+ FTS rows + unreferenced blobs), aged evidence
 * artifact rows and their on-disk files (supporting both sharded and legacy flat
 * layouts), and expired temporary files under `<dataDir>/tmp` (never following
 * symlinks). Every purge appends a structured entry to the tenant audit log.
 *
 * Every evidence-file unlink and shard-dir removal goes through the single filesystem jail
 * (`jailedUnlinker`): a path with ANY symlink component, or one escaping the data dir, is skipped.
 */
import { createHash } from 'node:crypto'
import { lstatSync, readdirSync, rmdirSync, unlinkSync } from 'node:fs'
import { isAbsolute, join, relative } from 'node:path'
import { TTL_TEMP_PURGE_WALK_MAX_ENTRIES } from '../core/budgets/run-safety-budgets-storage.ts'
import { mintScopedArtifactPath } from '../core/fs/scoped-path.ts'
import { collectProtectedEvidenceIdsForRun } from '../evidence-citations.ts'
import { assertNever, isEligibleForArtifactTtlPurge, isTerminalRunStatus } from '../run-status.ts'
import type { Store } from '../store.ts'
import { listProtectedExchangeIdsForRun } from './repos/findings-queries.ts'

export { isTerminalRunStatus }

export interface ArtifactTtlPolicy {
  /** Delete broker exchanges older than this many ms (<= 0 disables exchange purge). */
  exchangeTtlMs?: number
  /** Delete evidence rows and artifact files older than this many ms (<= 0 disables). */
  artifactTtlMs?: number
  /** Delete temp files under `<dataDir>/tmp` (and `tempDirs`) older than this many ms (<= 0 disables). */
  tempFileTtlMs?: number
  /** Always preserve the newest N exchanges per run. Default 0. */
  keepLatestExchanges?: number
  /**
   * When true (default), preserve EVERY exchange (row, FTS entry, blob) and evidence artifact
   * referenced by findings, replay specs / proof receipts, retest runs, facts, or surfaced canaries.
   * Pass `false` explicitly only for hard-wipe / ZDR sweeps.
   */
  preserveConfirmedEvidence?: boolean
  /** Scope purge to a single run. */
  runId?: string
  /** Scope purge to a single tenant (projects/runs belonging to this tenant). */
  tenantId?: string
  /** Extra temporary directories to scan in addition to `<dataDir>/tmp`. */
  tempDirs?: string[]
  /** Actor recorded in the append-only tenant audit log. Default `'system'`. */
  actor?: string
  /** Injectable clock for deterministic tests. */
  now?: number
}

/**
 * Which runs a purge may touch (SEAM-ADT-AUDIT Lens 11). `terminal_only` prunes strictly terminal runs
 * (`complete`, `stopped`, `failed`) minus `protectedRunIds` (in-memory active runs); `hard_wipe` is the
 * explicit ZDR sweep that ignores run lifecycle. Neither kind bypasses `pinnedRunIds`.
 */
export type ArtifactTtlRunGuard =
  | { kind: 'terminal_only'; protectedRunIds: ReadonlySet<string> }
  | { kind: 'hard_wipe'; reason: 'zdr' }

/** One purge invocation: retention config plus the run-liveness guards resolved at call time. */
export interface ArtifactTtlPurgeRequest extends ArtifactTtlPolicy {
  runGuard: ArtifactTtlRunGuard
  /**
   * Runs owning pinned evidence (`evidence_pins`). ALWAYS skipped entirely, under every `runGuard`
   * kind; pass an empty set to clear pins deliberately.
   */
  pinnedRunIds: ReadonlySet<string>
}

export interface ArtifactTtlPurgeResult {
  purgedAt: string
  runsScanned: number
  exchangesDeleted: number
  ftsRowsDeleted: number
  blobsDeleted: number
  blobBytesFreed: number
  artifactsDeleted: number
  artifactFilesDeleted: number
  artifactBytesFreed: number
  tempFilesDeleted: number
  tempBytesFreed: number
  symlinksSkipped: number
  /** True when a temp-dir walk hit `TTL_TEMP_PURGE_WALK_MAX_ENTRIES` (entries past the ceiling were kept). */
  walkTruncated: boolean
  /** Temp entries the host was refused access to (EACCES / EPERM), so they are still there. */
  unreadable: number
}

/** A permission refusal (e.g. a non-root host facing a worker-owned `0o700` tree): counted, never silently skipped. */
export function isPermissionError(error: unknown): boolean {
  const code = (error as NodeJS.ErrnoException | null)?.code
  return code === 'EACCES' || code === 'EPERM'
}

function artifactBucket(id: string): string {
  return createHash('sha256').update(id).digest('hex').slice(0, 2)
}

export interface JailedUnlinkResult {
  deleted: boolean
  bytes: number
  skippedSymlink: boolean
}

/** Mint `path` inside the `dataDir` jail; `null` when it escapes or crosses ANY symlink component. */
function jailedDataPath(dataDir: string, path: string): string | null {
  const rel = relative(dataDir, path)
  if (rel === '' || isAbsolute(rel)) return null
  return mintScopedArtifactPath(dataDir, rel)
}

/**
 * Reference-checked unlink jailed under the data dir by the single filesystem jail (`ScopedArtifactPath`):
 * a path with ANY symlink component (including a symlinked parent dir), or one that escapes `dataDir`, is
 * skipped (reported as a symlink skip). Shared by the TTL purge and the orphan sweeper.
 */
export function jailedUnlinker(dataDir: string): (path: string) => JailedUnlinkResult {
  return path => {
    try {
      const scoped = jailedDataPath(dataDir, path)
      if (scoped === null) return { deleted: false, bytes: 0, skippedSymlink: true }
      const info = lstatSync(scoped)
      if (!info.isFile()) return { deleted: false, bytes: 0, skippedSymlink: false }
      unlinkSync(scoped)
      return { deleted: true, bytes: info.size, skippedSymlink: false }
    } catch {
      return { deleted: false, bytes: 0, skippedSymlink: false }
    }
  }
}

/** Remove an empty shard dir through the jail; non-empty, absent, or symlink-crossing dirs are left alone. */
function jailedRmdirIfEmpty(dataDir: string, path: string): void {
  try {
    const scoped = jailedDataPath(dataDir, path)
    if (scoped !== null && lstatSync(scoped).isDirectory()) rmdirSync(scoped)
  } catch {
    // Non-empty or absent: the shard dir stays until a later purge or the orphan sweep.
  }
}

function candidateArtifactPaths(directory: string, runId: string, evidenceId: string): string[] {
  const bucket = artifactBucket(evidenceId)
  return [
    join(directory, 'artifacts', runId, bucket, `${evidenceId}.txt`),
    join(directory, 'artifacts', runId, `${evidenceId}.txt`),
    join(directory, 'artifacts', `${evidenceId}.txt`),
  ]
}

function purgeTempDirectory(
  root: string,
  cutoffMs: number,
): { filesDeleted: number; bytesFreed: number; symlinksSkipped: number; walkTruncated: boolean; unreadable: number } {
  let unreadable = 0
  const noteError = (error: unknown): void => {
    if (isPermissionError(error)) unreadable += 1
  }
  let filesDeleted = 0
  let bytesFreed = 0
  let symlinksSkipped = 0
  let walkTruncated = false
  let seen = 0

  const walk = (dir: string, isRoot: boolean): boolean => {
    let entries
    try {
      const dirStat = lstatSync(dir)
      if (dirStat.isSymbolicLink()) {
        symlinksSkipped += 1
        return false
      }
      if (!dirStat.isDirectory()) return false
      entries = readdirSync(dir, { withFileTypes: true })
    } catch (error) {
      noteError(error)
      return false
    }
    let remaining = 0
    for (const entry of entries) {
      seen += 1
      if (seen > TTL_TEMP_PURGE_WALK_MAX_ENTRIES) {
        walkTruncated = true
        remaining += 1
        continue
      }
      const full = join(dir, entry.name)
      let info
      try {
        info = lstatSync(full)
      } catch (error) {
        noteError(error)
        continue
      }
      if (info.isSymbolicLink()) {
        symlinksSkipped += 1
        remaining += 1
        continue
      }
      if (info.isDirectory()) {
        const emptied = walk(full, false)
        if (!emptied) remaining += 1
      } else if (info.isFile()) {
        if (info.mtimeMs <= cutoffMs) {
          try {
            unlinkSync(full)
            filesDeleted += 1
            bytesFreed += info.size
          } catch (error) {
            noteError(error)
            remaining += 1
          }
        } else {
          remaining += 1
        }
      } else {
        remaining += 1
      }
    }
    if (!isRoot && remaining === 0) {
      try {
        rmdirSync(dir)
        return true
      } catch (error) {
        noteError(error)
        return false
      }
    }
    return false
  }

  walk(root, true)
  return { filesDeleted, bytesFreed, symlinksSkipped, walkTruncated, unreadable }
}

/**
 * Deterministically purge expired exchanges, evidence artifacts (DB rows + disk files),
 * and temporary files according to `policy`, recording an append-only audit entry.
 */
export function purgeExpiredArtifacts(
  storage: Store,
  policy: ArtifactTtlPurgeRequest,
): ArtifactTtlPurgeResult {
  storage.flushNow()
  const now = policy.now ?? Date.now()
  const { runGuard, pinnedRunIds } = policy
  const preserveEvidence = policy.preserveConfirmedEvidence ?? true
  const keepLatest = Math.max(0, Math.trunc(policy.keepLatestExchanges ?? 0))

  const result: ArtifactTtlPurgeResult = {
    purgedAt: new Date(now).toISOString(),
    runsScanned: 0,
    exchangesDeleted: 0,
    ftsRowsDeleted: 0,
    blobsDeleted: 0,
    blobBytesFreed: 0,
    artifactsDeleted: 0,
    artifactFilesDeleted: 0,
    artifactBytesFreed: 0,
    tempFilesDeleted: 0,
    tempBytesFreed: 0,
    symlinksSkipped: 0,
    walkTruncated: false,
    unreadable: 0,
  }

  const isRunEligible = (row: { id: string; status: string }): boolean => {
    // Pinned evidence is enforced before any run-guard decision, including `hard_wipe`.
    if (pinnedRunIds.has(row.id)) return false
    switch (runGuard.kind) {
      case 'terminal_only':
        return !runGuard.protectedRunIds.has(row.id) && isEligibleForArtifactTtlPurge(row.status)
      case 'hard_wipe':
        return true
      default:
        return assertNever(runGuard, 'Unhandled ArtifactTtlRunGuard kind')
    }
  }

  // 1. Resolve candidate runs respecting optional runId, tenantId, and strict terminal-run safety.
  let candidateRunIds: string[] = []
  if (policy.runId) {
    if (policy.tenantId !== undefined) {
      storage.assertRunTenantAccess(policy.runId, policy.tenantId, policy.actor ?? 'system')
    }
    const row = storage.client.prepare('SELECT id, status FROM runs WHERE id = ?').get(policy.runId) as
      | { id: string; status: string }
      | undefined
    if (row && isRunEligible(row)) {
      candidateRunIds = [row.id]
    }
  } else if (policy.tenantId !== undefined) {
    const runs = storage.listRunsForTenant(policy.tenantId)
    candidateRunIds = runs
      .filter(r => isRunEligible(r))
      .map(r => r.id)
  } else {
    const rows = storage.client.prepare('SELECT id, status FROM runs').all() as Array<{ id: string; status: string }>
    candidateRunIds = rows
      .filter(r => isRunEligible(r))
      .map(r => r.id)
  }

  result.runsScanned = candidateRunIds.length

  // 2. Purge expired evidence artifact rows BEFORE any exchange row is touched. The protected-evidence
  //    snapshot is computed INSIDE the same IMMEDIATE transaction as the deletes (no citation can land
  //    between snapshot and delete), and any protection-query error or corrupt JSON rolls the whole
  //    stage back so the prune aborts with zero deletions. On-disk unlinks run strictly post-COMMIT.
  if (policy.artifactTtlMs !== undefined && policy.artifactTtlMs > 0) {
    const cutoff = now - policy.artifactTtlMs
    const unlink = jailedUnlinker(storage.directory)
    storage.transaction(() => {
      const selectAged = storage.client.prepare('SELECT id FROM evidence WHERE run_id = ? AND created_at <= ?')
      const eligibleByRun = new Map<string, string[]>()
      for (const runId of candidateRunIds) {
        const protectedIds = preserveEvidence
          ? collectProtectedEvidenceIdsForRun(
            storage.client,
            runId,
            listProtectedExchangeIdsForRun(storage.client, runId),
          )
          : new Set<string>()
        const agedRows = selectAged.all(runId, cutoff) as Array<{ id: string }>
        const eligibleIds = agedRows.map(row => row.id).filter(id => !protectedIds.has(id))
        if (eligibleIds.length > 0) eligibleByRun.set(runId, eligibleIds)
      }
      const deleteEvidence = storage.client.prepare('DELETE FROM evidence WHERE id = ?')
      for (const [runId, eligibleIds] of eligibleByRun) {
        const deletedIds = eligibleIds.filter(evidenceId => Number(deleteEvidence.run(evidenceId).changes) > 0)
        result.artifactsDeleted += deletedIds.length
        if (deletedIds.length === 0) continue
        storage.session.afterCommit(() => {
          for (const evidenceId of deletedIds) {
            for (const candidatePath of candidateArtifactPaths(storage.directory, runId, evidenceId)) {
              const removed = unlink(candidatePath)
              if (removed.skippedSymlink) result.symlinksSkipped += 1
              if (removed.deleted) {
                result.artifactFilesDeleted += 1
                result.artifactBytesFreed += removed.bytes
              }
            }
            jailedRmdirIfEmpty(storage.directory, join(storage.directory, 'artifacts', runId, artifactBucket(evidenceId)))
          }
        })
      }
    }, { behavior: 'immediate' })
  }

  // 3. Purge expired broker exchanges (+ FTS + unreferenced blobs); `pruneExchanges` resolves and
  //    preserves every cited exchange itself unless evidence preservation is explicitly disabled.
  if (policy.exchangeTtlMs !== undefined && policy.exchangeTtlMs > 0) {
    for (const runId of candidateRunIds) {
      const pruned = storage.pruneExchanges({
        runId,
        olderThanMs: policy.exchangeTtlMs,
        keepLatest,
        now,
        emitEvent: false,
        preserveProtectedExchanges: preserveEvidence,
        preserveConfirmedEvidence: preserveEvidence,
      })
      result.exchangesDeleted += pruned.exchanges
      result.ftsRowsDeleted += pruned.ftsRows
      result.blobsDeleted += pruned.blobs
      result.blobBytesFreed += pruned.blobBytes
    }
  }

  // 4. Purge expired temporary files (never following symlinks).
  if (policy.tempFileTtlMs !== undefined && policy.tempFileTtlMs > 0) {
    const tempCutoff = now - policy.tempFileTtlMs
    const dirs = new Set<string>([join(storage.directory, 'tmp'), ...(policy.tempDirs ?? [])])
    for (const dir of dirs) {
      const swept = purgeTempDirectory(dir, tempCutoff)
      result.tempFilesDeleted += swept.filesDeleted
      result.tempBytesFreed += swept.bytesFreed
      result.symlinksSkipped += swept.symlinksSkipped
      result.walkTruncated ||= swept.walkTruncated
      result.unreadable += swept.unreadable
    }
  }

  // 5. Append structured audit entry to the append-only tenant audit log.
  const auditTenant = policy.tenantId ?? (policy.runId ? storage.getRunTenant(policy.runId) : 'default')
  storage.appendTenantAuditLog({
    tenantId: auditTenant,
    runId: policy.runId ?? null,
    actor: policy.actor ?? 'system',
    action: 'artifact.ttl_purge',
    resourceKind: 'artifacts',
    resourceId: policy.runId ?? null,
    outcome: 'purged',
    detail: {
      runsScanned: result.runsScanned,
      exchangesDeleted: result.exchangesDeleted,
      blobsDeleted: result.blobsDeleted,
      artifactsDeleted: result.artifactsDeleted,
      artifactFilesDeleted: result.artifactFilesDeleted,
      tempFilesDeleted: result.tempFilesDeleted,
      symlinksSkipped: result.symlinksSkipped,
      walkTruncated: result.walkTruncated,
      unreadable: result.unreadable,
    },
    now,
  })

  return result
}
