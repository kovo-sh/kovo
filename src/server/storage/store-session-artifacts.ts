/**
 * `StoreSessionArtifacts`: middle layer of the `StoreSession` class chain. Run-sharded artifact
 * I/O, tenant-partitioned blob reads/writes, and run cleanup file collection/filtering.
 */
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { parseBlobRef } from '../core/ids/custody-ids.ts'
import {
  collectDirectArtifactIdsForRun,
  filterUnreferencedDirectArtifactIds,
} from '../evidence-citations.ts'
import { redact } from '../redact.ts'
import type { NamedSecret } from '../redact.ts'
import { StoreSessionCore } from './store-session-core.ts'
import {
  artifactShardFile,
  cleanupRunFilesOnDisk,
  isSafePathSegment,
  readArtifactFileOnDisk,
  tenantBlobFile,
  writeArtifactFileOnDisk,
} from './store-session-files.ts'
import { TenantIsolationError, normalizeTenantId } from './store-session-tenant.ts'

export abstract class StoreSessionArtifacts extends StoreSessionCore {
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
      try {
        writeFileSync(file, bytes, { flag: 'wx', mode: 0o600, flush: durable })
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
      }
    } else {
      writeArtifactFileOnDisk(this.directory, runId, id, bytes, 'blobs', durable)
    }
    return { id, sha256 }
  }

  /** A text blob decoded as UTF-8 (lossy for a binary body: {@link readBlobBytes} is the byte-exact read). */
  readBlob(blobId: string, runId?: string, tenantId?: string): string {
    return this.readBlobBytes(blobId, runId, tenantId).toString('utf8')
  }

  /** The blob's exact stored bytes. */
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
    const partitioned = tenantBlobFile(this.directory, resolvedTenant, blobId)
    if (existsSync(partitioned)) return readFileSync(partitioned)

    // 2. Run-sharded layout for the authorized run (default tenant or legacy pre-migration run).
    if (runId && isSafePathSegment(runId)) {
      const runScoped = artifactShardFile(this.directory, runId, blobId, 'blobs')
      if (existsSync(runScoped)) return readFileSync(runScoped)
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
      const candidate = artifactShardFile(this.directory, row.runId, blobId, 'blobs')
      if (existsSync(candidate)) return readFileSync(candidate)
    }

    // 4. Legacy flat path fallback during migration (only when owned by this tenant or unowned in default).
    const flat = join(this.directory, 'artifacts', blobId + '.txt')
    if (existsSync(flat)) {
      if (sameTenantRuns.length > 0) {
        return readFileSync(flat)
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
          return readFileSync(flat)
        }
      }
    }
    throw new Error('Artifact not found.')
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
    return cleanupRunFilesOnDisk(
      this.directory,
      runId,
      sessionIds,
      flatArtifactIds,
      tenantBlobFiles,
    )
  }
}
