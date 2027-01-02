/**
 * `StoreSessionArtifacts`: middle layer of the `StoreSession` class chain. Run-sharded artifact
 * I/O, tenant-partitioned blob reads/writes, and run cleanup file collection/filtering.
 */
import { createHash } from 'node:crypto'
import { mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { forceTreeSync } from '../core/fs/durable-file.ts'
import { err, ok, unwrapOrThrow, type Result } from '../core/fx/result.ts'
import { parseBlobRef } from '../core/ids/custody-ids.ts'
import {
  collectDirectArtifactIdsForRun,
  filterUnreferencedDirectArtifactIds,
} from '../evidence-citations.ts'
import { redact } from '../redact.ts'
import type { NamedSecret } from '../redact.ts'
import { isTerminalRunStatus } from '../run-status.ts'
import { FilesToForce } from './files-to-force.ts'
import { StoreSessionCore } from './store-session-core.ts'
import {
  artifactShardFile,
  cleanupRunFilesOnDisk,
  isSafePathSegment,
  placeForArtifact,
  readArtifactFileOnDisk,
  readBlobFile,
  tenantBlobFile,
  writeArtifactFileOnDisk,
  writeBlobFile,
} from './store-session-files.ts'
import { TenantIsolationError, normalizeTenantId } from './store-session-tenant.ts'
import type { BlobLost } from './store-session-types.ts'

/** What this server knows of the stored files of one run, from its first write or its end on until all is settled. */
interface RunFiles {
  readonly toForce: FilesToForce
  /** False: an earlier server left answers, and nobody has looked yet whether a power cut took some. */
  answersKnown: boolean
  isOver: boolean
}

/** `store_settings` key, one per run that is over and whose stored answers are not all forced, or not all looked at. */
const UNSETTLED_END = 'unsettled_end:'

export abstract class StoreSessionArtifacts extends StoreSessionCore {
  private readonly runFiles = new Map<string, RunFiles>()
  /** The run whose end does not wait for its files ({@link endBeforeForcing}). */
  private endsFirst: string | null = null

  writeArtifactFile(
    runId: string,
    id: string,
    content: string,
    group?: string,
    durable = true,
  ): void {
    writeArtifactFileOnDisk(this.directory, runId, id, content, group, durable)
    this.noteWritten(runId, artifactShardFile(this.directory, runId, id, group))
  }

  readArtifactFile(runId: string, id: string, group?: string): string | null {
    return readArtifactFileOnDisk(this.directory, runId, id, group)
  }

  writeBlob(
    content: string,
    secrets: readonly NamedSecret[] = [],
    runId?: string,
    durable = true,
    tenantId?: string,
  ): { id: string; sha256: string } {
    return this.persistBlob(Buffer.from(redact(content, secrets), 'utf8'), runId, durable, tenantId)
  }

  /**
   * Persist an exchange's binary response body byte for byte (a ZIP / XLSX / PDF never survives a UTF-8 round trip). The
   * caller has already cleared the bytes of secrets (`projectResponseBodyCustody`): bytes cannot be redacted in place.
   */
  writeBinaryBlob(bytes: Uint8Array, runId: string): { id: string; sha256: string } {
    return this.persistBlob(bytes, runId, false, undefined)
  }

  /** The one content-addressed write: a blob file holds exactly the bytes its id digests, text or binary. */
  private persistBlob(
    bytes: Uint8Array,
    runId: string | undefined,
    durable: boolean,
    tenantId: string | undefined,
  ): { id: string; sha256: string } {
    const sha256 = createHash('sha256').update(bytes).digest('hex')
    const id = parseBlobRef('blob-' + sha256)
    if (id === null) throw new Error('Minted blob ID failed validation.')
    const resolvedTenant =
      tenantId !== undefined
        ? normalizeTenantId(tenantId)
        : runId
          ? (this.effectiveRunTenant(runId) ?? 'default')
          : 'default'

    if (resolvedTenant !== 'default' || !runId) {
      const file = tenantBlobFile(this.directory, resolvedTenant, id)
      mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
      this.keepBlob(file, bytes, durable, runId)
    } else {
      this.keepBlob(placeForArtifact(this.directory, runId, id, 'blobs'), bytes, durable, runId)
    }
    return { id, sha256 }
  }

  private keepBlob(
    file: string,
    bytes: Uint8Array,
    durable: boolean,
    runId: string | undefined,
  ): void {
    writeBlobFile(file, bytes, durable)
    // Also one that was there: another run, or a server that is gone, may have written it a moment ago.
    if (runId) this.noteWritten(runId, file)
  }

  private noteWritten(runId: string, file: string): void {
    const known = this.runFiles.get(runId)
    const status = known ? null : this.statusOf(runId)
    if (!known && status === null) return // no such run: nobody can ask for the file
    const isOver = known ? known.isOver && !known.toForce.isForcing : isTerminalRunStatus(status!)
    if (!isOver) return this.filesOf(runId).toForce.add(file)
    // No end comes any more that would force it: a retest, or an answer that was on its way when the run ended.
    try {
      forceTreeSync([file], this.directory)
    } catch (error) {
      // The answer itself stays: the next start looks whether it is lost, and says so.
      this.filesOf(runId).toForce.refuse(error)
      this.noteUnsettledEnd(runId)
    }
  }

  private statusOf(runId: string): string | null {
    const row = this.rawClient.prepare('SELECT status FROM runs WHERE id = ?').get(runId)
    return (row as { status: string } | undefined)?.status ?? null
  }

  private filesOf(runId: string): RunFiles {
    const known = this.runFiles.get(runId)
    if (known) return known
    // Asked for the first time: what an earlier server left of this run may not be on the disk either.
    const tenant = this.effectiveRunTenant(runId) ?? 'default'
    const idsOf = (sql: string, ...values: string[]) =>
      (this.rawClient.prepare(sql).all(...values) as Array<{ id: string }>).map(({ id }) => id)
    const answers = idsOf(
      `SELECT body_artifact_id AS id FROM broker_exchanges WHERE run_id = ? AND body_artifact_id IS NOT NULL
       UNION SELECT req_body_artifact_id FROM broker_exchanges WHERE run_id = ? AND req_body_artifact_id IS NOT NULL`,
      runId,
      runId,
    )
    const proofs = idsOf('SELECT id FROM evidence WHERE run_id = ?', runId)
    const files = [
      ...answers.flatMap(id => [
        tenantBlobFile(this.directory, tenant, id),
        artifactShardFile(this.directory, runId, id, 'blobs'),
      ]),
      ...proofs.map(id => artifactShardFile(this.directory, runId, id)),
    ]
    const left: RunFiles = {
      toForce: new FilesToForce(this.directory, files),
      answersKnown: answers.length === 0,
      isOver: false,
    }
    this.runFiles.set(runId, left)
    return left
  }

  /**
   * Ahead of the end of a run: its files are on the disk when this resolves, and the event loop goes on meanwhile. The end itself
   * ({@link forceBlobsAtCommit}) then has only those of the last moment left to wait for. `null`: there is nothing to wait for.
   * A disk that refuses is said by that end. Only for a run that sends no more requests; else {@link endBeforeForcing}.
   */
  forceBlobs(runId: string): Promise<void> | null {
    const known = this.runFiles.get(runId)
    if (known ? known.isOver : isTerminalRunStatus(this.statusOf(runId) ?? 'stopped')) return null
    return this.filesOf(runId).toForce.forceOnce()
  }

  /**
   * The open transaction ends the run: nobody can read that before every file of the run is on the disk, with its folders. An end
   * that came first ({@link endBeforeForcing}), that the disk refused, or whose answers nobody has looked at is noted in the same
   * commit, for `LostAnswers.settleEnd`.
   */
  forceBlobsAtCommit(runId: string): void {
    const run = this.filesOf(runId)
    const comesFirst = this.endsFirst === runId
    let isSettled = !comesFirst && run.answersKnown
    if (!isSettled) this.noteUnsettledEnd(runId)
    this.dbContext.forceAtCommit(() => {
      if (comesFirst) return
      try {
        run.toForce.forceAllSync()
      } catch (error) {
        isSettled = false
        this.noteUnsettledEnd(runId)
        throw error
      }
    })
    this.afterCommit(() => {
      run.isOver = true
      if (isSettled) this.runFiles.delete(runId)
    })
  }

  /**
   * Runs `end`, which ends the run while it may still send requests: that holds at once, and does not wait for the files. Until they
   * are forced (`LostAnswers.settleEnd`), the database says so: a start after a power cut looks for what was lost.
   */
  endBeforeForcing<T>(runId: string, end: () => T): T {
    const outer = this.endsFirst
    this.endsFirst = runId
    try {
      return end()
    } finally {
      this.endsFirst = outer
    }
  }

  /** Every file of a run that is over is on the disk when this resolves, unless {@link clearUnsettledEnd} says why not. */
  async forceEndedRun(runId: string): Promise<void> {
    const run = this.filesOf(runId)
    run.isOver = true
    await run.toForce.forceAll()
  }

  areAnswersKnown(runId: string): boolean {
    return this.filesOf(runId).answersKnown
  }

  /** Somebody looked at every stored answer of the run and said which are lost. */
  noteAnswersKnown(runId: string): void {
    this.filesOf(runId).answersKnown = true
  }

  private noteUnsettledEnd(runId: string): void {
    this.rawClient
      .prepare(
        'INSERT INTO store_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO NOTHING',
      )
      .run(UNSETTLED_END + runId, '1', Date.now())
  }

  /** The runs that are over and not settled, without those whose files the disk refused this server: the next one tries again. */
  unsettledEnds(): string[] {
    const rows = this.rawClient
      .prepare('SELECT key FROM store_settings WHERE substr(key, 1, ?) = ?')
      .all(UNSETTLED_END.length, UNSETTLED_END) as Array<{ key: string }>
    return rows
      .map(({ key }) => key.slice(UNSETTLED_END.length))
      .filter(runId => !this.runFiles.get(runId)?.toForce.refusal)
  }

  /** The end of the run is settled, unless the disk refused one of its files: then it stays noted, and the refusal is returned. */
  clearUnsettledEnd(runId: string): { readonly error: unknown } | null {
    const refusal = this.runFiles.get(runId)?.toForce.refusal ?? null
    if (refusal) return refusal
    this.forgetUnsettledEnd(runId)
    this.afterCommit(() => void this.runFiles.delete(runId))
    return null
  }

  protected forgetUnsettledEnd(runId: string): void {
    this.rawClient.prepare('DELETE FROM store_settings WHERE key = ?').run(UNSETTLED_END + runId)
  }

  /** A text blob decoded as UTF-8 (lossy for a binary body: {@link readBlobBytes} is the byte-exact read). */
  readBlob(blobId: string, runId?: string, tenantId?: string): string {
    return this.readBlobBytes(blobId, runId, tenantId).toString('utf8')
  }

  /** The blob's exact stored bytes, for a caller that needs them: a missing blob and a refused read are thrown. */
  readBlobBytes(blobId: string, runId?: string, tenantId?: string): Buffer {
    return unwrapOrThrow(this.findBlobBytes(blobId, runId, tenantId), lost =>
      lost.kind === 'blob_missing' ? new Error('Artifact not found.') : lost.cause,
    )
  }

  /** The blob's exact stored bytes, checked against its id. */
  findBlobBytes(blobId: string, runId?: string, tenantId?: string): Result<Buffer, BlobLost> {
    try {
      const bytes = this.lookForBlob(blobId, runId, tenantId)
      return bytes === null ? err({ kind: 'blob_missing' }) : ok(bytes)
    } catch (error) {
      const cause = error as NodeJS.ErrnoException
      if (cause.syscall === undefined) throw error
      return err({ kind: 'blob_unreadable', code: cause.code ?? cause.syscall, cause })
    }
  }

  private lookForBlob(
    blobId: string,
    runId: string | undefined,
    tenantId: string | undefined,
  ): Buffer | null {
    if (parseBlobRef(blobId) === null) throw new Error('Invalid blob ID.')
    let resolvedTenant: string
    if (tenantId !== undefined) {
      resolvedTenant = normalizeTenantId(tenantId)
      if (runId) {
        const runOwner = this.effectiveRunTenant(runId)
        if (runOwner !== null && runOwner !== resolvedTenant) {
          throw new TenantIsolationError(resolvedTenant, runOwner, runId)
        }
      }
    } else if (runId) {
      resolvedTenant = this.effectiveRunTenant(runId) ?? 'default'
    } else {
      resolvedTenant = 'default'
    }

    // 1. Tenant-partitioned content-addressed layout: artifacts/<tenantId>/blobs/<bucket>/<blobId>.txt
    const partitioned = readBlobFile(tenantBlobFile(this.directory, resolvedTenant, blobId), blobId)
    if (partitioned !== null) return partitioned

    // 2. Run-sharded layout for the authorized run (default tenant or legacy pre-migration run).
    if (runId && isSafePathSegment(runId)) {
      const file = artifactShardFile(this.directory, runId, blobId, 'blobs')
      const runScoped = readBlobFile(file, blobId)
      if (runScoped !== null) return runScoped
    }

    // 3. DB-indexed same-tenant run lookup (never scans other tenants' directories via readdirSync).
    const sameTenantRuns = this.client
      .prepare(
        `SELECT DISTINCT e.run_id AS runId
       FROM broker_exchanges e
       JOIN runs r ON r.id = e.run_id
       LEFT JOIN projects p ON p.id = r.project_id
       WHERE (e.body_artifact_id = ? OR e.req_body_artifact_id = ?)
         AND r.workspace_id = ?
         AND COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') = ?
       LIMIT 16`,
      )
      .all(blobId, blobId, this.workspace.id, resolvedTenant) as Array<{ runId: string }>
    for (const row of sameTenantRuns) {
      if (!isSafePathSegment(row.runId)) continue
      const file = artifactShardFile(this.directory, row.runId, blobId, 'blobs')
      const candidate = readBlobFile(file, blobId)
      if (candidate !== null) return candidate
    }

    // 4. Legacy flat path fallback during migration (only when owned by this tenant or unowned in default).
    const flat = readBlobFile(join(this.directory, 'artifacts', blobId + '.txt'), blobId)
    if (flat !== null) {
      if (sameTenantRuns.length > 0) {
        return flat
      }
      if (resolvedTenant === 'default') {
        const otherTenantRef = this.client
          .prepare(
            `SELECT 1 AS hit
           FROM broker_exchanges e
           JOIN runs r ON r.id = e.run_id
           LEFT JOIN projects p ON p.id = r.project_id
           WHERE (e.body_artifact_id = ? OR e.req_body_artifact_id = ?)
             AND r.workspace_id = ?
             AND COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') <> 'default'
           LIMIT 1`,
          )
          .get(blobId, blobId, this.workspace.id) as { hit?: number } | undefined
        if (!otherTenantRef?.hit) {
          return flat
        }
      }
    }
    return null
  }

  collectRunCleanupFiles(runId: string): { sessionIds: string[]; artifactIds: Set<string> } {
    const assignmentSessions = this.client
      .prepare(`SELECT DISTINCT session_id AS sid FROM assignments WHERE run_id = ?`)
      .all(runId) as { sid: string | null }[]
    const boardSessions = this.tableExists('board_members')
      ? (this.client
          .prepare(`SELECT DISTINCT session_id AS sid FROM board_members WHERE run_id = ?`)
          .all(runId) as { sid: string | null }[])
      : []
    const sessionIds = [
      ...new Set(
        [...assignmentSessions, ...boardSessions]
          .map(row => row.sid)
          .filter((sid): sid is string => typeof sid === 'string' && sid.length > 0),
      ),
    ]

    const artifactIds = collectDirectArtifactIdsForRun(this.client, runId, table =>
      this.tableExists(table),
    )
    return { sessionIds, artifactIds }
  }

  /** Keep any legacy flat artifact/blob still referenced by any surviving table across runs. */
  filterUnreferencedFlatArtifacts(artifactIds: ReadonlySet<string>): string[] {
    return filterUnreferencedDirectArtifactIds(this.client, artifactIds, table =>
      this.tableExists(table),
    )
  }

  /**
   * Return tenant-partitioned blob paths no longer referenced by any surviving run of `tenantId`,
   * counting both response-body (`body_artifact_id`) and request-body (`req_body_artifact_id`) refs.
   */
  filterUnreferencedTenantBlobs(tenantId: string, artifactIds: ReadonlySet<string>): string[] {
    if (artifactIds.size === 0) return []
    const normalized = normalizeTenantId(tenantId)
    const checkTenantRef = this.client.prepare(
      `SELECT 1 AS hit
       FROM broker_exchanges e
       JOIN runs r ON r.id = e.run_id
       LEFT JOIN projects p ON p.id = r.project_id
       WHERE (e.body_artifact_id = ? OR e.req_body_artifact_id = ?)
         AND r.workspace_id = ?
         AND COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') = ?
       LIMIT 1`,
    )
    const out: string[] = []
    for (const aid of artifactIds) {
      if (!/^blob-[a-f0-9]{64}$/.test(aid)) continue
      if (!checkTenantRef.get(aid, aid, this.workspace.id, normalized)) {
        out.push(tenantBlobFile(this.directory, normalized, aid))
      }
    }
    return out
  }

  cleanupRunFilesOnDisk(
    runId: string,
    sessionIds: readonly string[],
    flatArtifactIds: readonly string[],
    tenantBlobFiles: readonly string[] = [],
  ): string[] {
    this.runFiles.delete(runId)
    return cleanupRunFilesOnDisk(
      this.directory,
      runId,
      sessionIds,
      flatArtifactIds,
      tenantBlobFiles,
    )
  }
}
