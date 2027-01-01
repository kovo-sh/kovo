/**
 * `StoreSessionArtifacts`: middle layer of the `StoreSession` class chain. Run-sharded artifact
 * I/O, tenant-partitioned blob reads/writes, and run cleanup file collection/filtering.
 */
import { createHash } from 'node:crypto'
import { mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { forceTreeSync, forceTreeToDisk } from '../core/fs/durable-file.ts'
import { parseBlobRef } from '../core/ids/custody-ids.ts'
import { brandAcrossModuleCopies } from '../core/js/module-copy-brand.ts'
import {
  collectDirectArtifactIdsForRun,
  filterUnreferencedDirectArtifactIds,
} from '../evidence-citations.ts'
import { redact } from '../redact.ts'
import type { NamedSecret } from '../redact.ts'
import { isTerminalRunStatus } from '../run-status.ts'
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

/** There is no blob of this id for the caller: it was never stored, was removed, or its file is damaged. */
export class BlobMissingError extends Error {
  static {
    brandAcrossModuleCopies(this, 'BlobMissingError')
  }
  constructor() {
    super('Artifact not found.')
    this.name = 'BlobMissingError'
  }
}

/** The blob files of one run that a power cut may still take back. */
interface UnforcedBlobs {
  readonly files: Set<string>
  /** What the disk said when it refused some. It says so once per file, so the end of the run has to be told from here. */
  refusal: { readonly error: unknown } | null
}

export abstract class StoreSessionArtifacts extends StoreSessionCore {
  /** By run, until the run ends or is deleted. */
  private readonly unforced = new Map<string, UnforcedBlobs>()

  writeArtifactFile(
    runId: string,
    id: string,
    content: string,
    group?: string,
    durable = true,
  ): void {
    writeArtifactFileOnDisk(this.directory, runId, id, content, group, durable)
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
    if (runId && !this.runIsOver(runId)) this.unforcedOf(runId).files.add(file)
  }

  private runIsOver(runId: string): boolean {
    if (this.unforced.has(runId)) return false
    const row = this.rawClient.prepare('SELECT status FROM runs WHERE id = ?').get(runId) as
      | { status: string }
      | undefined
    return row === undefined || isTerminalRunStatus(row.status)
  }

  private unforcedOf(runId: string): UnforcedBlobs {
    const known = this.unforced.get(runId)
    if (known) return known
    // Asked for the first time: what an earlier server left of this run may not be on the disk either.
    const tenant = this.effectiveRunTenant(runId) ?? 'default'
    const rows = this.rawClient
      .prepare(
        `SELECT body_artifact_id AS id FROM broker_exchanges WHERE run_id = ? AND body_artifact_id IS NOT NULL
         UNION SELECT req_body_artifact_id FROM broker_exchanges WHERE run_id = ? AND req_body_artifact_id IS NOT NULL`,
      )
      .all(runId, runId) as Array<{ id: string }>
    const files = rows.flatMap(({ id }) => [
      tenantBlobFile(this.directory, tenant, id),
      artifactShardFile(this.directory, runId, id, 'blobs'),
    ])
    const unforced: UnforcedBlobs = { files: new Set(files), refusal: null }
    this.unforced.set(runId, unforced)
    return unforced
  }

  /**
   * Ahead of the end of a run: its blobs are on the disk when this resolves, and the event loop goes on meanwhile. The end itself
   * ({@link forceBlobsAtCommit}) then has only those of the last moment left to wait for. `null`: there is nothing to wait for.
   * A disk that refuses is said by that end.
   */
  forceBlobs(runId: string): Promise<void> | null {
    if (this.runIsOver(runId)) return null
    const unforced = this.unforcedOf(runId)
    const files = [...unforced.files]
    if (files.length === 0) return null
    return forceTreeToDisk(files, this.directory).then(
      () => {
        for (const file of files) unforced.files.delete(file)
      },
      (error: unknown) => {
        unforced.refusal ??= { error }
      },
    )
  }

  /** The open transaction ends the run: nobody can read that before every blob of the run is on the disk, with its folders. */
  forceBlobsAtCommit(runId: string): void {
    this.dbContext.forceAtCommit(() => {
      const { files, refusal } = this.unforcedOf(runId)
      forceTreeSync(files, this.directory)
      if (refusal) throw refusal.error
    })
    this.afterCommit(() => void this.unforced.delete(runId))
  }

  /** A text blob decoded as UTF-8 (lossy for a binary body: {@link readBlobBytes} is the byte-exact read). */
  readBlob(blobId: string, runId?: string, tenantId?: string): string {
    return this.readBlobBytes(blobId, runId, tenantId).toString('utf8')
  }

  /** The blob's exact stored bytes, checked against its id. Throws {@link BlobMissingError}, also for a damaged file. */
  readBlobBytes(blobId: string, runId?: string, tenantId?: string): Buffer {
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
    throw new BlobMissingError()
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
    this.unforced.delete(runId)
    return cleanupRunFilesOnDisk(
      this.directory,
      runId,
      sessionIds,
      flatArtifactIds,
      tenantBlobFiles,
    )
  }
}
