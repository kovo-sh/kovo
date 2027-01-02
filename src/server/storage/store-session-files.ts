/**
 * On-disk artifact layout: run-sharded artifact files, tenant-partitioned content-addressed
 * blobs, and which files a run has.
 */
import { createHash } from 'node:crypto'
import {
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  rmSync,
  rmdirSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { forceTreeSync, writeFileDurable } from '../core/fs/durable-file.ts'
import { mintScopedArtifactPath } from '../core/fs/scoped-path.ts'
import { parseArtifactId, parseRunId } from '../core/ids/custody-ids.ts'
import type { FileToRemove } from '../core/ports/files-to-remove.ts'
import { normalizeTenantId } from './store-session-tenant.ts'

/** Best-effort file size (0 when absent). */
export function safeFileSize(path: string): number {
  try {
    const info = lstatSync(path)
    return info.isFile() ? info.size : 0
  } catch {
    return 0
  }
}

/** Cap a string at `maxBytes` of UTF-8 without splitting a code point mid-sequence. */
export function capUtf8Bytes(text: string, maxBytes: number): string {
  if (text.length === 0) return text
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text
  return Buffer.from(text, 'utf8').subarray(0, Math.max(0, maxBytes)).toString('utf8')
}

/** Safe single filesystem segment for a tenant's partitioned blob namespace. */
export function tenantBlobSegment(tenantId: string): string {
  const normalized = normalizeTenantId(tenantId)
  if (/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(normalized) && !normalized.includes('..')) {
    return normalized
  }
  return `t_${createHash('sha256').update(normalized, 'utf8').digest('hex').slice(0, 32)}`
}

/** Partitioned content-addressed blob path: `artifacts/<tenantId>/blobs/<bucket>/<blobId>.txt`. */
export function tenantBlobFile(directory: string, tenantId: string, blobId: string): string {
  return join(
    directory,
    'artifacts',
    tenantBlobSegment(tenantId),
    'blobs',
    artifactBucket(blobId),
    blobId + '.txt',
  )
}

/** True when a single path segment contains no traversal or separator characters. */
export function isSafePathSegment(segment: string): boolean {
  return Boolean(segment) && !segment.includes('..') && !/[\\/\0]/.test(segment)
}

/** Deterministic 2-hex shard for artifact paths: `artifacts/<runId>/<bucket>/<id>.txt`. */
export function artifactBucket(id: string): string {
  return createHash('sha256').update(id).digest('hex').slice(0, 2)
}

export function artifactShardFile(
  directory: string,
  runId: string,
  id: string,
  group?: string,
): string {
  const parts = [directory, 'artifacts', runId]
  if (group) parts.push(group)
  parts.push(artifactBucket(id), id + '.txt')
  return join(...parts)
}

/** True when `bytes` are the ones that the name of the blob promises. */
export function isWholeBlob(blobId: string, bytes: Uint8Array): boolean {
  return blobId === 'blob-' + createHash('sha256').update(bytes).digest('hex')
}

/**
 * The one read of a blob file. `null`: there is none at `path`, or it holds other bytes than its name promises, as after a power
 * cut. Both are the same to every reader: that answer is missing, never empty.
 */
export function readBlobFile(path: string, blobId: string): Buffer | null {
  let bytes: Buffer
  try {
    bytes = readFileSync(path)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw error
  }
  return isWholeBlob(blobId, bytes) ? bytes : null
}

/** The one write of a blob file. One that is there already is kept only when it holds `bytes`; else it is written anew beside it. */
export function writeBlobFile(path: string, bytes: Uint8Array, durable: boolean): void {
  if (!createOnce(path, bytes, durable) && !holdsBytes(path, bytes)) writeFileDurable(path, bytes)
}

function holdsBytes(path: string, bytes: Uint8Array): boolean {
  try {
    return statSync(path).size === bytes.byteLength && readFileSync(path).equals(bytes)
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === undefined) throw error
    return false // a file that cannot be read holds nothing for its readers either
  }
}

/** False: a file of that name is there already, and stays as it is. */
function createOnce(path: string, content: string | Uint8Array, durable: boolean): boolean {
  try {
    writeFileSync(path, content, { flag: 'wx', mode: 0o600, flush: durable })
    return true
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
    return false
  }
}

/** Where a new artifact goes; its folder is there when this returns. */
export function placeForArtifact(
  directory: string,
  runId: string,
  id: string,
  group?: string,
): string {
  const runRef = parseRunId(runId)
  const idRef = parseArtifactId(id)
  if (runRef === null || idRef === null || (group ? parseArtifactId(group) === null : false)) {
    throw new Error('Refusing artifact write: run, artifact, or group id is not a custody token.')
  }
  // Every artifact-store write is jailed under `artifacts/` (no symlink component, no traversal) before mkdir.
  const artifactsRoot = join(directory, 'artifacts')
  mkdirSync(artifactsRoot, { recursive: true, mode: 0o700 })
  const parts = group
    ? [runRef, group, artifactBucket(idRef), `${idRef}.txt`]
    : [runRef, artifactBucket(idRef), `${idRef}.txt`]
  const file = mintScopedArtifactPath(artifactsRoot, parts.join('/'))
  if (file === null)
    throw new Error('Refusing artifact write: target escapes the artifact store root.')
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  return file
}

/** The artifact is on the disk when this returns, with the folders that name it: its row is stored next. */
export function writeArtifactFileOnDisk(
  directory: string,
  runId: string,
  id: string,
  content: string | Uint8Array,
  group?: string,
): void {
  const file = placeForArtifact(directory, runId, id, group)
  createOnce(file, content, false)
  forceTreeSync([file], directory)
}

/** Whether `path` exists. A folder on the way that cannot be read throws: that is no answer. */
export function isOnDisk(path: string): boolean {
  return statSync(path, { throwIfNoEntry: false }) !== undefined
}

/** Read a sharded artifact, falling back to the legacy flat `artifacts/<id>.txt` layout. */
export function readArtifactFileOnDisk(
  directory: string,
  runId: string,
  id: string,
  group?: string,
): string | null {
  const flat = join(directory, 'artifacts', id + '.txt')
  if (isOnDisk(flat)) return readFileSync(flat, 'utf8')
  const direct = artifactShardFile(directory, runId, id, group)
  if (isOnDisk(direct)) return readFileSync(direct, 'utf8')
  const runDir = join(directory, 'artifacts', runId)
  const buckets = [artifactBucket(id)]
  if (!isOnDisk(runDir)) return null
  for (const entry of readdirSync(runDir, { withFileTypes: true })) {
    if (entry.isDirectory() && entry.name !== buckets[0]) buckets.push(entry.name)
  }
  for (const bucket of buckets) {
    for (const prefix of group ? [group] : []) {
      const candidate = join(runDir, prefix, bucket, id + '.txt')
      if (isOnDisk(candidate)) return readFileSync(candidate, 'utf8')
    }
    const candidate = join(runDir, bucket, id + '.txt')
    if (isOnDisk(candidate)) return readFileSync(candidate, 'utf8')
  }
  return null
}

/**
 * Remove each file or folder and return those that are still on disk. One failure never stops the rest.
 */
export function removeFromDisk(paths: readonly string[]): string[] {
  return paths.filter(path => {
    try {
      rmSync(path, { recursive: true, force: true })
      return false
    } catch (error) {
      if (error instanceof TypeError) throw error
      const { code } = error as NodeJS.ErrnoException
      console.warn(JSON.stringify({ type: 'storage.files.left_on_disk', path, code }))
      return true
    }
  })
}

/** All files of a run but its stored answers, which other runs may share ({@link removeBlobFiles}). */
export function filesOfRun(
  directory: string,
  runId: string,
  sessionIds: readonly string[],
  flatArtifactIds: readonly string[],
): FileToRemove[] {
  const paths: string[] = []
  if (isSafePathSegment(runId)) {
    const safeVaultRunId = /^[A-Za-z0-9._-]{1,128}$/.test(runId)
      ? runId
      : runId.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 128) || 'run'
    paths.push(
      join(directory, 'artifacts', runId),
      join(directory, 'runs', runId),
      join(directory, 'agent-sessions', runId),
      ...[...new Set([runId, safeVaultRunId])].map(id =>
        join(directory, 'capability-vaults', `${id}.json`),
      ),
    )
  }
  for (const sessionId of sessionIds.filter(isSafePathSegment)) {
    const base = join(directory, 'agent-sessions', `${sessionId}.sqlite`)
    paths.push(base, `${base}-wal`, `${base}-shm`)
  }
  for (const artifactId of flatArtifactIds.filter(isSafePathSegment))
    paths.push(join(directory, 'artifacts', `${artifactId}.txt`))
  return paths.map(path => ({ kind: 'path', path }))
}

/** Remove stored answers that no row names any more, and return those still on disk: the orphan sweep tries them again. */
export function removeBlobFiles(tenantBlobFiles: readonly string[]): string[] {
  const leftOnDisk = removeFromDisk(tenantBlobFiles)
  for (const bucket of new Set(tenantBlobFiles.map(file => dirname(file)))) {
    try {
      rmdirSync(bucket)
    } catch {
      /* still holds other blobs, or is gone; an empty folder holds no content */
    }
  }
  return leftOnDisk
}
