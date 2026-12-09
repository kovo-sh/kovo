import { randomBytes } from 'node:crypto'
import { existsSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'
import { isProviderFailureCode, type PersistedProviderFailureMeta } from './retry-backoff.ts'

/** Structural slice of the workspace store used for per-workspace profile failure metadata. */
export interface ProfileFailureStorage {
  readonly directory: string
  readonly workspace: { readonly id: string }
}

export interface PersistedProfileFailureRecord extends PersistedProviderFailureMeta {
  readonly retryAfterMs?: number | null
  readonly cooldownUntilMs?: number | null
}

type WorkspaceFailureMap = Record<string, PersistedProfileFailureRecord>

const PROFILE_FAILURE_META_FILENAME = '.model-profile-failures.json'
const profileFailureCache = new Map<string, WorkspaceFailureMap>()

/**
 * Cross-process lock over the shared multi-workspace file. A holder covers one small read-modify-write, so a lock
 * still held after `LOCK_WAIT_MS` means a hung holder: the write is skipped with a warning (the in-memory cache keeps
 * the record). A lock whose holder pid is gone, or older than `LOCK_STALE_MS`, is stolen.
 */
const LOCK_WAIT_MS = 2_000
const LOCK_STALE_MS = 30_000
const LOCK_RETRY_MS = 5
const lockSleepBuffer = new Int32Array(new SharedArrayBuffer(4))

/** Structured, path-free warning: the file is named by basename only. */
function warnProfileFailureMeta(event: string, detail: Record<string, string>): void {
  console.warn(`[model-profile-failures] ${JSON.stringify({ event, ...detail })}`)
}

const errCode = (err: unknown): string =>
  String((err as NodeJS.ErrnoException | null)?.code ?? (err as Error | null)?.name ?? 'unknown')

function profileFailureCacheKey(storage: ProfileFailureStorage): string {
  return `${storage.directory}\0${storage.workspace.id}`
}

function profileFailureMetaPath(storage: ProfileFailureStorage): string {
  return join(storage.directory, PROFILE_FAILURE_META_FILENAME)
}

type RootDocState =
  | { readonly kind: 'missing' }
  | { readonly kind: 'ok'; readonly doc: Record<string, unknown> }
  | { readonly kind: 'corrupt'; readonly reason: string }
  | { readonly kind: 'unreadable'; readonly reason: string }

function readRootDoc(filePath: string): RootDocState {
  let raw: string
  try {
    raw = readFileSync(filePath, 'utf8')
  } catch (err) {
    const code = errCode(err)
    return code === 'ENOENT' ? { kind: 'missing' } : { kind: 'unreadable', reason: code }
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return { kind: 'corrupt', reason: 'malformed_json' }
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
    return { kind: 'corrupt', reason: 'root_not_object' }
  return { kind: 'ok', doc: parsed as Record<string, unknown> }
}

function sanitizeWorkspaceFailureMap(wsMap: unknown): WorkspaceFailureMap | null {
  if (!wsMap || typeof wsMap !== 'object' || Array.isArray(wsMap)) return null
  const finite = (v: unknown): number | null =>
    typeof v === 'number' && Number.isFinite(v) ? v : null
  const clean: WorkspaceFailureMap = {}
  for (const [id, raw] of Object.entries(wsMap)) {
    if (!raw || typeof raw !== 'object') continue
    const rec = raw as Record<string, unknown>
    if (!isProviderFailureCode(rec.kind)) continue
    clean[id] = {
      kind: rec.kind,
      hard: Boolean(rec.hard),
      status: finite(rec.status),
      retryAfterMs: finite(rec.retryAfterMs),
      cooldownUntilMs: finite(rec.cooldownUntilMs),
      recordedAt: finite(rec.recordedAt) ?? 0,
    }
  }
  return clean
}

function sleepSync(ms: number): void {
  try {
    Atomics.wait(lockSleepBuffer, 0, 0, ms)
  } catch (err) {
    // Runtimes that forbid blocking the thread: retry immediately (bounded by the lock deadline).
    void err
  }
}

function lockIsStale(lockPath: string): boolean {
  let holder: string
  try {
    if (Date.now() - statSync(lockPath).mtimeMs > LOCK_STALE_MS) return true
    holder = readFileSync(lockPath, 'utf8').trim()
  } catch (err) {
    // Released meanwhile (`ENOENT`: the next `wx` attempt wins it) or not inspectable: wait for the deadline.
    void err
    return false
  }
  const pid = Number(holder)
  if (!Number.isInteger(pid) || pid <= 0 || pid === process.pid) return false
  try {
    process.kill(pid, 0)
    return false
  } catch (err) {
    return errCode(err) === 'ESRCH'
  }
}

/** Exclusive-create lock file holding the owner pid; `false` (after a warning) when it cannot be taken. */
function acquireMetaLock(lockPath: string): boolean {
  const deadline = Date.now() + LOCK_WAIT_MS
  for (;;) {
    try {
      writeFileSync(lockPath, String(process.pid), { flag: 'wx', mode: 0o600 })
      return true
    } catch (err) {
      if (errCode(err) !== 'EEXIST') {
        warnProfileFailureMeta('lock_failed', { file: basename(lockPath), code: errCode(err) })
        return false
      }
    }
    if (lockIsStale(lockPath)) {
      try {
        unlinkSync(lockPath)
      } catch (err) {
        if (errCode(err) !== 'ENOENT') {
          warnProfileFailureMeta('lock_steal_failed', {
            file: basename(lockPath),
            code: errCode(err),
          })
          return false
        }
      }
      continue
    }
    if (Date.now() >= deadline) {
      warnProfileFailureMeta('lock_timeout', { file: basename(lockPath) })
      return false
    }
    sleepSync(LOCK_RETRY_MS)
  }
}

function releaseMetaLock(lockPath: string): void {
  try {
    unlinkSync(lockPath)
  } catch (err) {
    warnProfileFailureMeta('lock_release_failed', { file: basename(lockPath), code: errCode(err) })
  }
}

/** Run `fn` under the file's lock; `false` when the lock could not be taken (already warned). */
function withMetaLock(filePath: string, fn: () => void): boolean {
  const lockPath = `${filePath}.lock`
  if (!acquireMetaLock(lockPath)) return false
  try {
    fn()
    return true
  } finally {
    releaseMetaLock(lockPath)
  }
}

/**
 * Move a corrupt shared file aside (sibling workspaces' records stay recoverable there; never reset to `{}`).
 * Caller holds the lock and has re-read the file under it. `false` (after a warning) when the move failed.
 */
function quarantineCorruptMeta(filePath: string, reason: string): boolean {
  const quarantined = `${filePath}.corrupt-${Date.now()}-${randomBytes(4).toString('hex')}`
  try {
    renameSync(filePath, quarantined)
  } catch (err) {
    warnProfileFailureMeta('corrupt_quarantine_failed', {
      file: basename(filePath),
      reason,
      code: errCode(err),
    })
    return false
  }
  warnProfileFailureMeta('corrupt_quarantined', {
    file: basename(filePath),
    reason,
    quarantinedAs: basename(quarantined),
  })
  return true
}

/** Re-check under the lock (a concurrent writer may already have replaced it), then quarantine. */
function quarantineIfStillCorrupt(filePath: string): void {
  withMetaLock(filePath, () => {
    const state = readRootDoc(filePath)
    if (state.kind === 'corrupt') quarantineCorruptMeta(filePath, state.reason)
  })
}

export function readWorkspaceProfileFailureMap(
  storage: ProfileFailureStorage,
): Record<string, PersistedProfileFailureRecord> {
  const cacheKey = profileFailureCacheKey(storage)
  const filePath = profileFailureMetaPath(storage)
  const state = readRootDoc(filePath)
  if (state.kind === 'ok') {
    const clean = sanitizeWorkspaceFailureMap(state.doc[storage.workspace.id])
    if (clean) {
      profileFailureCache.set(cacheKey, clean)
      return clean
    }
  } else if (state.kind === 'corrupt') {
    quarantineIfStillCorrupt(filePath)
  } else if (state.kind === 'unreadable') {
    warnProfileFailureMeta('read_failed', { file: basename(filePath), code: state.reason })
  }
  return profileFailureCache.get(cacheKey) ?? {}
}

/**
 * Serialized read-modify-write of this workspace's slice of the shared multi-workspace file (lock + atomic
 * temp+rename). A corrupt file is quarantined (never wiped to `{}`); an unreadable one is left untouched and the
 * write refused; every write failure is surfaced as a warning. The in-memory cache always holds the latest record.
 */
export function persistWorkspaceProfileFailureMeta(
  storage: ProfileFailureStorage,
  profileId: string,
  meta: PersistedProfileFailureRecord | null,
): void {
  const cacheKey = profileFailureCacheKey(storage)
  const apply = (base: WorkspaceFailureMap): WorkspaceFailureMap => {
    const next = { ...base }
    if (meta) next[profileId] = meta
    else delete next[profileId]
    profileFailureCache.set(cacheKey, next)
    return next
  }
  if (!storage.directory || !existsSync(storage.directory)) {
    apply(readWorkspaceProfileFailureMap(storage))
    return
  }
  const filePath = profileFailureMetaPath(storage)
  const locked = withMetaLock(filePath, () => {
    let state = readRootDoc(filePath)
    if (state.kind === 'corrupt')
      state = quarantineCorruptMeta(filePath, state.reason) ? { kind: 'missing' } : state
    if (state.kind === 'corrupt' || state.kind === 'unreadable') {
      apply(profileFailureCache.get(cacheKey) ?? {})
      if (state.kind === 'unreadable')
        warnProfileFailureMeta('write_refused', { file: basename(filePath), code: state.reason })
      return
    }
    const rootDoc: Record<string, unknown> = state.kind === 'ok' ? state.doc : {}
    const fromDisk = sanitizeWorkspaceFailureMap(rootDoc[storage.workspace.id])
    rootDoc[storage.workspace.id] = apply(fromDisk ?? profileFailureCache.get(cacheKey) ?? {})
    const tmpPath = `${filePath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
    try {
      writeFileSync(tmpPath, JSON.stringify(rootDoc), { mode: 0o600, flag: 'wx' })
      renameSync(tmpPath, filePath)
    } catch (err) {
      warnProfileFailureMeta('write_failed', { file: basename(filePath), code: errCode(err) })
      try {
        unlinkSync(tmpPath)
      } catch (cleanupErr) {
        if (errCode(cleanupErr) !== 'ENOENT')
          warnProfileFailureMeta('tmp_cleanup_failed', {
            file: basename(tmpPath),
            code: errCode(cleanupErr),
          })
      }
    }
  })
  if (!locked) apply(profileFailureCache.get(cacheKey) ?? {})
}
