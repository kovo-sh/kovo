/**
 * Durable crash-recovery state record files for lab runs (path derivation, atomic owner-only
 * writes, idempotent removal, fail-closed reads). Re-exported unchanged from `container-supervisor.ts`.
 */
import { createHash, randomUUID } from 'node:crypto'
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import type { Stats } from 'node:fs'
import { basename, join } from 'node:path'
import { err, ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import { validateLabRunId } from '../../lab-proxy.ts'
import { isVmCloneRecord, isVmTemplateRecord } from './container-supervisor-artifact-helpers.ts'
import { isFullContainerId } from './container-supervisor-contract.ts'
import type { LabRunRecord } from './container-supervisor-contract.ts'

function labRunRecordFileName(runId: string): string {
  const slug = runId.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 96)
  const digest = createHash('sha256').update(runId).digest('hex').slice(0, 8)
  return `${slug}-${digest}.json`
}

export function labRunRecordPath(stateDir: string, runId: string): string {
  validateLabRunId(runId)
  return join(stateDir, labRunRecordFileName(runId))
}

/** `writer` is the process that writes: the record's owner, unless the record is disowned. */
export function writeLabRunRecord(
  stateDir: string,
  record: LabRunRecord,
  writer: Pick<LabRunRecord, 'pid' | 'pidNs' | 'pidStartTime'> = record,
): void {
  validateLabRunId(record.runId)
  mkdirSync(stateDir, { recursive: true, mode: 0o700 })
  chmodSync(stateDir, 0o700)
  const target = labRunRecordPath(stateDir, record.runId)
  // The name says who writes: a half-written body cannot. `halfWrittenRecord` reads it back.
  const by = `${writer.pid}.${writer.pidNs ?? ''}.${writer.pidStartTime ?? ''}`
  const tmpPath = join(stateDir, `.${basename(target)}.${by}.${randomUUID()}.tmp`)
  writeFileSync(
    tmpPath,
    `${JSON.stringify({ ...record, version: 1, updatedAt: Date.now() }, null, 2)}\n`,
    {
      encoding: 'utf8',
      mode: 0o600,
    },
  )
  try {
    renameSync(tmpPath, target)
  } catch (err) {
    try {
      unlinkSync(tmpPath)
    } catch {
      /* ignore */
    }
    throw err
  }
}

export function removeLabRunRecord(stateDir: string, runId: string): void {
  try {
    unlinkSync(labRunRecordPath(stateDir, runId))
  } catch {
    // Idempotent: no record is a success.
  }
}

/** A record that was written but not yet renamed, and the process that wrote it. */
interface HalfWrittenLabRunRecord {
  entry: string
  writer: { pid: number; pidNs: string | null; startTime: string | null; createdAtMs: number }
}

function halfWrittenRecord(stateDir: string, entry: string): HalfWrittenLabRunRecord | null {
  if (!entry.startsWith('.') || !entry.includes('.json.') || !entry.endsWith('.tmp')) return null
  const st = lstatSync(join(stateDir, entry), { throwIfNoEntry: false })
  if (!st?.isFile()) return null
  // Older names carry no writer. Read this way they give a foreign pid namespace, so only their age frees them.
  const [pid, pidNs, startTime] = entry.split('.').slice(-5)
  return {
    entry,
    writer: {
      pid: Number(pid) || 1,
      pidNs: pidNs || null,
      startTime: startTime || null,
      createdAtMs: st.mtimeMs,
    },
  }
}

export function removeHalfWrittenLabRunRecord(stateDir: string, entry: string): void {
  try {
    unlinkSync(join(stateDir, entry))
  } catch (err) {
    console.warn(
      `[container-supervisor] half-written lab state record ${entry} not removed: ${String(err)}`,
    )
  }
}

// kovo-cap: physical:LAB_STATE_RECORD_OOM_GUARD — max bytes read from one crash-recovery record.
const MAX_LAB_RUN_RECORD_BYTES = 256 * 1024

export type LabStateTrustReason =
  | 'missing'
  | 'symlink'
  | 'not_directory'
  | 'not_regular_file'
  | 'foreign_owner'
  | 'world_writable'
  | 'too_large'
  | 'unreadable'

/**
 * Fail-closed trust check for lab state paths: owned by the current UID (when `process.getuid`
 * exists) and never world-writable. A record planted by another local user must not steer
 * `recoverAll()` into reaping or `rm -rf`-ing arbitrary containers/dirs.
 */
export function labStatePathTrustReason(
  st: Stats,
  expect: 'directory' | 'file',
): LabStateTrustReason | null {
  if (st.isSymbolicLink()) return 'symlink'
  if (expect === 'directory' && !st.isDirectory()) return 'not_directory'
  if (expect === 'file' && !st.isFile()) return 'not_regular_file'
  const uid = typeof process.getuid === 'function' ? process.getuid() : null
  if (uid !== null && st.uid !== uid) return 'foreign_owner'
  if ((st.mode & 0o002) !== 0) return 'world_writable'
  return null
}

/** Read one record file via `O_NOFOLLOW` + `fstat`, refusing untrusted or oversize files. */
export function readTrustedLabRunRecordText(
  path: string,
): { ok: true; text: string } | { ok: false; reason: LabStateTrustReason } {
  let fd: number | undefined
  try {
    fd = openSync(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK)
    const st = fstatSync(fd)
    const reason = labStatePathTrustReason(st, 'file')
    if (reason) return { ok: false, reason }
    if (st.size > MAX_LAB_RUN_RECORD_BYTES) return { ok: false, reason: 'too_large' }
    const buf = Buffer.alloc(st.size)
    let read = 0
    while (read < buf.length) {
      const n = readSync(fd, buf, read, buf.length - read, read)
      if (n <= 0) break
      read += n
    }
    return { ok: true, text: buf.subarray(0, read).toString('utf8') }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code
    if (code === 'ENOENT') return { ok: false, reason: 'missing' }
    if (code === 'ELOOP') return { ok: false, reason: 'symlink' }
    return { ok: false, reason: 'unreadable' }
  } finally {
    if (fd !== undefined) closeSync(fd)
  }
}

/**
 * Parse a crash-recovery record WITHOUT truncating its owned-resource arrays: the only ceiling is the
 * physical record-byte guard above, which refuses oversize files fail-closed. The owner identity
 * (`pid`, `pidNs`, `pidStartTime`, `sessionId`) round-trips as written. A malformed VM, paused-container or left-folder
 * entry refuses the whole record: nothing else names them, so dropping the entry would orphan it. Only `missing` means
 * there is no record; a `refused` one may name anything, so no caller deletes or overwrites it.
 */
export function readLabRunRecord(
  stateDir: string,
  runId: string,
): Result<LabRunRecord, 'missing' | 'refused'> {
  const read = readTrustedLabRunRecordText(labRunRecordPath(stateDir, runId))
  if (!read.ok) return err(read.reason === 'missing' ? 'missing' : 'refused')
  let parsed: Partial<LabRunRecord>
  try {
    parsed = JSON.parse(read.text) as Partial<LabRunRecord>
  } catch {
    return err('refused')
  }
  if (!parsed || parsed.version !== 1 || parsed.runId !== runId) return err('refused')
  if (!Array.isArray(parsed.containerNames) || !Array.isArray(parsed.containerIds))
    return err('refused')
  const { vmTemplates = [], vmClones = [], pausedContainers = [], leftDirs = [] } = parsed
  if (!Array.isArray(vmTemplates) || !vmTemplates.every(isVmTemplateRecord)) return err('refused')
  if (!Array.isArray(vmClones) || !vmClones.every(isVmCloneRecord)) return err('refused')
  if (!Array.isArray(pausedContainers) || !pausedContainers.every(isFullContainerId))
    return err('refused')
  if (!Array.isArray(leftDirs) || !leftDirs.every(dir => typeof dir === 'string'))
    return err('refused')
  const strings = (raw: unknown): string[] =>
    Array.isArray(raw) ? raw.filter((v): v is string => typeof v === 'string') : []
  const images = strings(parsed.images)
  const forkNetworks = strings(parsed.forkNetworks)
  const isTextOrNull = (v: unknown): v is string | null => typeof v === 'string' || v === null
  return ok({
    version: 1,
    runId,
    networkName: typeof parsed.networkName === 'string' ? parsed.networkName : '',
    ...(forkNetworks.length > 0 ? { forkNetworks } : {}),
    containerNames: strings(parsed.containerNames),
    containerIds: strings(parsed.containerIds),
    ...(typeof parsed.proxyContainerName === 'string'
      ? { proxyContainerName: parsed.proxyContainerName }
      : {}),
    volumes: strings(parsed.volumes),
    ...(images.length > 0 ? { images } : {}),
    ...(pausedContainers.length > 0 ? { pausedContainers } : {}),
    ...(vmTemplates.length > 0 ? { vmTemplates } : {}),
    ...(vmClones.length > 0 ? { vmClones } : {}),
    ...(typeof parsed.sanitizedRepoDir === 'string'
      ? { sanitizedRepoDir: parsed.sanitizedRepoDir }
      : {}),
    ...(typeof parsed.proxyDir === 'string' ? { proxyDir: parsed.proxyDir } : {}),
    ...(leftDirs.length > 0 ? { leftDirs } : {}),
    startedAt: typeof parsed.startedAt === 'number' ? parsed.startedAt : Date.now(),
    updatedAt: typeof parsed.updatedAt === 'number' ? parsed.updatedAt : Date.now(),
    pid: typeof parsed.pid === 'number' ? parsed.pid : 0,
    ...(isTextOrNull(parsed.pidNs) ? { pidNs: parsed.pidNs } : {}),
    ...(isTextOrNull(parsed.pidStartTime) ? { pidStartTime: parsed.pidStartTime } : {}),
    ...(typeof parsed.sessionId === 'string' ? { sessionId: parsed.sessionId } : {}),
  })
}

export interface TrustedLabRunRecordScan {
  /** Trusted record bodies (`*.json` only), in directory order. */
  records: Array<{ entry: string; text: string }>
  /** Refused paths with a structured reason (directory-level refusal uses `entry: '.'`). */
  refused: Array<{ entry: string; reason: LabStateTrustReason }>
  /** Left by a killed writer, or about to be renamed by a live one. */
  halfWritten: HalfWrittenLabRunRecord[]
}

/**
 * List crash-recovery records from `stateDir`, refusing the whole directory when it is a symlink,
 * foreign-owned, or world-writable, and refusing any individual untrusted record fail-closed.
 */
export function scanTrustedLabRunRecords(stateDir: string): TrustedLabRunRecordScan {
  const out: TrustedLabRunRecordScan = { records: [], refused: [], halfWritten: [] }
  let dirStat: Stats
  try {
    dirStat = lstatSync(stateDir)
  } catch {
    return out
  }
  const dirReason = labStatePathTrustReason(dirStat, 'directory')
  if (dirReason) {
    out.refused.push({ entry: '.', reason: dirReason })
    return out
  }
  let entries: string[]
  try {
    entries = readdirSync(stateDir)
  } catch {
    out.refused.push({ entry: '.', reason: 'unreadable' })
    return out
  }
  for (const entry of entries) {
    const half = halfWrittenRecord(stateDir, entry)
    if (half) out.halfWritten.push(half)
    if (!entry.endsWith('.json')) continue
    const result = readTrustedLabRunRecordText(join(stateDir, entry))
    if (result.ok) out.records.push({ entry, text: result.text })
    else if (result.reason !== 'missing') out.refused.push({ entry, reason: result.reason })
  }
  return out
}
