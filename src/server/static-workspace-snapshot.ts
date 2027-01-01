/**
 * Single Phase A StaticWorkspaceSnapshot (Architecture Wave 2 Proposal B1).
 *
 * Performs ONE bounded, permission-safe, symlink-safe filesystem walk of `reposDir` and exposes an immutable
 * snapshot. No extension or file-name vocabulary: directories are pruned by the shared walker registry
 * (`PRUNED_DIRS` / `NOISE_DIRS`), the repo's own `.gitignore` files and the secret-path classifier; binaries are
 * recognised by content (NUL byte in the sniff window); and the source cache keeps exactly the files the caller's
 * `retainSource` parser family consumes.
 */
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  type Dirent,
} from 'node:fs'
import { join, resolve } from 'node:path'
import { assertNever } from '../shared/run-status.ts'
import { isTextFile } from './discovery/repo-topology.ts'
import { NOISE_DIRS, PRUNED_DIRS } from './discovery/route-ir/walker.ts'
import {
  enumerateWorkspaceFiles, fsErrorCode, selectWorkspaceFiles, workspaceEnumerationCeiling,
} from './discovery/workspace-file-budget.ts'
import { UntrustedComputeAbortedError } from './core/ports/runtime-discovery.ts'
import { isSecretWorkspaceDirSegment, isSecretWorkspacePath } from './core/fs/secret-workspace-path.ts'

/** Secret-path classifier lives in `core/fs` so lower layers (`verify`) share the one definition. */
export { isSecretWorkspacePath }

// ============================================================================
// Bounds & Exclusion Rules
// ============================================================================

export const DEFAULT_SNAPSHOT_MAX_FILES = 2500
export const DEFAULT_SNAPSHOT_MAX_FILE_BYTES = 256 * 1024
export const DEFAULT_SNAPSHOT_MAX_TOTAL_BYTES = 24 * 1024 * 1024

const SAFE_REPO_SEGMENT_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/
const MOUNT_SEGMENT_RE = /^[a-zA-Z0-9_.-]{1,128}$/
const NO_FOLLOW = (fsConstants as { O_NOFOLLOW?: number }).O_NOFOLLOW ?? 0

// ============================================================================
// Public Types
// ============================================================================

/**
 * Outcome of the single snapshot walk. Every walked field is required (no "absent means none" fallback), so a reader
 * can never mistake an unreported truncation or unreadable subtree for a clean walk. Phase-0 surfaces it verbatim as
 * `phase0.discovery.staticWorkspace`.
 */
export type StaticWorkspaceWalkStats =
  | {
      /** No walk happened: `reposDir` is missing, unresolvable, or not a directory. */
      readonly kind: 'no_root'
      readonly walkCount: 1
      readonly filesScanned: 0
      readonly bytesRead: 0
    }
  | {
      readonly kind: 'walked'
      readonly walkCount: 1
      readonly filesScanned: number
      readonly bytesRead: number
      /** Eligible files enumerated before prioritized selection (> `filesScanned` means the file budget truncated). */
      readonly filesObserved: number
      readonly maxFiles: number
      /** The stat-only enumeration itself hit its bounded ceiling (observed is a lower bound). */
      readonly enumerationCapped: boolean
      /** Cause-coded counts of directories, entries, `.gitignore` files, or uncached files the walk could not read. */
      readonly unreadable: Readonly<Record<string, number>>
      /** Eligible files over `maxFileBytes`: never listed nor cached (a per-file ceiling hit, never a silent drop). */
      readonly oversizeSkipped: number
      /**
       * Cause-coded counts of selected `retainSource` files absent from `sourceByPath` (`total_bytes`: the cumulative
       * byte budget was spent; `unreadable`: the safe read refused it), so a consumer's dropped operations are visible.
       */
      readonly retainedUncached: Readonly<Record<RetainedUncachedCause, number>>
    }

/** Why a selected `retainSource` file is missing from the source cache. */
type RetainedUncachedCause = 'total_bytes' | 'unreadable'

export interface StaticWorkspaceSnapshot {
  readonly reposDir: string
  readonly rootReal: string
  /** Sorted POSIX relative paths of the non-excluded text (non-binary) regular files scanned during the single walk. */
  readonly files: readonly string[]
  /**
   * Immutable, size-bounded UTF-8 source cache keyed by POSIX relative path: the `retainSource` files within the byte
   * budget (never secrets or binaries).
   */
  readonly sourceByPath: ReadonlyMap<string, string>
  /** Mounted repo roots (`owner/repo`) inferred during the single walk without extra `readdir` calls. */
  readonly mountedRepos: readonly string[]
  readonly createdAtMs: number
  readonly walkStats: StaticWorkspaceWalkStats
}

export interface BuildStaticWorkspaceSnapshotOptions {
  /** The consuming parser family: a text file is cached in `sourceByPath` iff some consumer parses it. */
  retainSource: (rel: string) => boolean
  /** Max regular files visited during the walk (default 2500). */
  maxFiles?: number
  /** Max individual file size in bytes (default 256 KiB). */
  maxFileBytes?: number
  /** Max cumulative bytes stored in `sourceByPath` (default 24 MiB). */
  maxTotalBytes?: number
  /** Optional explicit mounted repo list (skips inferring from walk depth). */
  mountedRepos?: readonly string[]
  /** Optional cancellation signal checked during the bounded walk. */
  signal?: AbortSignal
}

// ============================================================================
// Predicates & Safe File Helpers
// ============================================================================

/** A folder's entries; none when it does not exist. */
function entriesIfPresent(dir: string): Dirent[] {
  try {
    return readdirSync(dir, { withFileTypes: true })
  } catch (error) {
    if (fsErrorCode(error) === 'ENOENT') return []
    throw error
  }
}

/**
 * Mounted repos under the project repos root as `/repos/<owner>/<repo>` (two safe, non-hidden,
 * non-symlink directory levels), sorted. Shared by repo sync (remediation) and Phase-0 discovery.
 * Empty only when nothing is there: a folder that cannot be read throws its file-system error.
 */
export function listMountedRepos(reposDir: string): string[] {
  if (!reposDir || /[\0,\r\n]/.test(reposDir)) return []
  if (!lstatSync(reposDir, { throwIfNoEntry: false })?.isDirectory()) return []

  const mounted: string[] = []
  for (const ownerEntry of entriesIfPresent(reposDir)) {
    if (ownerEntry.name.startsWith('.') || !MOUNT_SEGMENT_RE.test(ownerEntry.name)) continue
    if (!ownerEntry.isDirectory() || ownerEntry.isSymbolicLink()) continue
    for (const repoEntry of entriesIfPresent(join(reposDir, ownerEntry.name))) {
      if (repoEntry.name.startsWith('.') || !MOUNT_SEGMENT_RE.test(repoEntry.name)) continue
      if (!repoEntry.isDirectory() || repoEntry.isSymbolicLink()) continue
      mounted.push(`/repos/${ownerEntry.name}/${repoEntry.name}`)
    }
  }
  return mounted.sort()
}

/**
 * Read a regular, non-symlink file safely using `O_NOFOLLOW` + `fstatSync` so symlinks,
 * permission errors, oversized files, and binary files (NUL bytes) are rejected cleanly.
 */
function readSafeUtf8RegularFile(fullPath: string, maxFileBytes: number): { content: string; bytes: number } | null {
  let fd: number | undefined
  try {
    fd = openSync(fullPath, fsConstants.O_RDONLY | NO_FOLLOW)
    const st = fstatSync(fd)
    if (!st.isFile() || st.size > maxFileBytes) return null
    const raw = readFileSync(fd)
    if (raw.byteLength > maxFileBytes) return null
    if (raw.includes(0)) return null
    return { content: raw.toString('utf8'), bytes: raw.byteLength }
  } catch {
    return null
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd) } catch { /* already closed */ }
    }
  }
}

function createImmutableMap<K, V>(entries: Iterable<readonly [K, V]>): ReadonlyMap<K, V> {
  const map = new Map<K, V>()
  for (const [k, v] of entries) map.set(k, v)
  const reject = () => {
    throw new TypeError('StaticWorkspaceSnapshot.sourceByPath is immutable')
  }
  Object.defineProperties(map, {
    set: { value: reject, enumerable: false, configurable: false, writable: false },
    delete: { value: reject, enumerable: false, configurable: false, writable: false },
    clear: { value: reject, enumerable: false, configurable: false, writable: false },
  })
  return Object.freeze(map)
}

// ============================================================================
// Snapshot Builder & Accessors
// ============================================================================

type CollectedSnapshotInputs =
  | { readonly kind: 'empty'; readonly snapshot: StaticWorkspaceSnapshot }
  | { readonly kind: 'walked'; readonly inputs: Omit<StaticWorkspaceSnapshot, 'reposDir'> }

function collectWorkspaceSnapshotInputs(
  reposDir: string,
  options: BuildStaticWorkspaceSnapshotOptions,
): CollectedSnapshotInputs {
  const createdAtMs = Date.now()
  const maxFiles = Math.max(1, Math.min(options.maxFiles ?? DEFAULT_SNAPSHOT_MAX_FILES, 20_000))
  const maxFileBytes = Math.max(1024, Math.min(options.maxFileBytes ?? DEFAULT_SNAPSHOT_MAX_FILE_BYTES, 4 * 1024 * 1024))
  const maxTotalBytes = Math.max(maxFileBytes, Math.min(options.maxTotalBytes ?? DEFAULT_SNAPSHOT_MAX_TOTAL_BYTES, 128 * 1024 * 1024))

  const emptySnapshot = (rootReal: string): StaticWorkspaceSnapshot => {
    return Object.freeze({
      reposDir,
      rootReal,
      files: Object.freeze([]),
      sourceByPath: createImmutableMap<string, string>([]),
      mountedRepos: Object.freeze(options.mountedRepos ? [...options.mountedRepos] : []),
      createdAtMs,
      walkStats: Object.freeze({ kind: 'no_root', walkCount: 1, filesScanned: 0, bytesRead: 0 } as const),
    })
  }

  if (!reposDir || /[\0\r\n]/.test(reposDir) || !existsSync(reposDir)) {
    return { kind: 'empty', snapshot: emptySnapshot('') }
  }

  let rootReal: string
  try {
    rootReal = realpathSync(reposDir)
    const rootSt = lstatSync(rootReal)
    if (!rootSt.isDirectory()) return { kind: 'empty', snapshot: emptySnapshot(rootReal) }
  } catch {
    return { kind: 'empty', snapshot: emptySnapshot('') }
  }

  const files: string[] = []
  const sourceEntries: Array<[string, string]> = []
  const inferredMountedRepos = new Set<string>()
  let filesScanned = 0
  let bytesRead = 0
  let oversizeSkipped = 0
  const retainedUncached: Record<RetainedUncachedCause, number> = { total_bytes: 0, unreadable: 0 }

  const checkAbort = () => {
    if (options.signal?.aborted) throw new UntrustedComputeAbortedError()
  }
  // Two-phase walk (stat-only enumeration, then a prioritized fair-share selection) so one oversized
  // package of a monorepo cannot exhaust `maxFiles` before its server package is even listed.
  const enumerated = enumerateWorkspaceFiles(rootReal, {
    maxEntries: workspaceEnumerationCeiling(maxFiles),
    checkAbort,
    includeDir: (name, depth, rel) => {
      if (PRUNED_DIRS.has(name) || NOISE_DIRS.has(name) || isSecretWorkspaceDirSegment(name)) return false
      const [seg1, seg2] = rel.split('/')
      if (depth === 2 && seg1 && seg2 && !seg1.startsWith('.') && !seg2.startsWith('.')
        && SAFE_REPO_SEGMENT_RE.test(seg1) && SAFE_REPO_SEGMENT_RE.test(seg2)) {
        inferredMountedRepos.add(`${seg1}/${seg2}`)
      }
      return true
    },
    includeFile: (_name, rel, size) => {
      if (isSecretWorkspacePath(rel)) return false
      if (size <= maxFileBytes) return true
      oversizeSkipped += 1
      return false
    },
  })
  const selection = selectWorkspaceFiles(enumerated.entries, maxFiles)
  const unreadable: Record<string, number> = { ...enumerated.unreadable }

  for (const entry of selection.selected) {
    if ((filesScanned & 255) === 0) checkAbort()
    const { rel, full } = entry
    filesScanned += 1

    // Listed but not cached (another parser family, or over the byte budget): a content sniff alone keeps binaries out.
    const retained = options.retainSource(rel)
    if (!retained || bytesRead + entry.size > maxTotalBytes) {
      if (retained) retainedUncached.total_bytes += 1
      try {
        if (isTextFile(full)) files.push(rel)
      } catch (error) {
        const cause = `file_${fsErrorCode(error)}`
        unreadable[cause] = (unreadable[cause] ?? 0) + 1
      }
      continue
    }

    const read = readSafeUtf8RegularFile(full, maxFileBytes)
    if (read === null) {
      retainedUncached.unreadable += 1
      continue
    }
    files.push(rel)
    if (bytesRead + read.bytes > maxTotalBytes) {
      retainedUncached.total_bytes += 1
      continue
    }
    bytesRead += read.bytes
    sourceEntries.push([rel, read.content])
  }

  files.sort()
  sourceEntries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))

  const mountedRepos = options.mountedRepos
    ? [...options.mountedRepos].sort()
    : [...inferredMountedRepos].sort()

  return {
    kind: 'walked',
    inputs: {
      rootReal,
      files: Object.freeze(files),
      sourceByPath: createImmutableMap(sourceEntries),
      mountedRepos: Object.freeze(mountedRepos),
      createdAtMs,
      walkStats: Object.freeze({
        kind: 'walked',
        walkCount: 1,
        filesScanned,
        bytesRead,
        filesObserved: selection.observed,
        maxFiles,
        enumerationCapped: enumerated.enumerationCapped,
        unreadable: Object.freeze(unreadable),
        oversizeSkipped,
        retainedUncached: Object.freeze(retainedUncached),
      } as const),
    },
  }
}

function matchesExistingSnapshot(reposDir: string, existing?: StaticWorkspaceSnapshot | null): existing is StaticWorkspaceSnapshot {
  if (!existing) return false
  if (existing.reposDir === reposDir) return true
  if (reposDir && existing.rootReal) {
    if (resolve(reposDir) === existing.rootReal || resolve(reposDir) === resolve(existing.reposDir)) {
      return true
    }
    try {
      if (realpathSync(reposDir) === existing.rootReal) return true
    } catch {
      // Directory may have been removed or unresolvable; fall through to rebuild if needed.
    }
  }
  return false
}

/**
 * Perform ONE bounded, permission-safe walk of `reposDir` and cache the bounded UTF-8 `retainSource`
 * files (excluding secrets & binaries).
 */
export function buildStaticWorkspaceSnapshot(
  reposDir: string,
  options: BuildStaticWorkspaceSnapshotOptions,
): StaticWorkspaceSnapshot {
  const collected = collectWorkspaceSnapshotInputs(reposDir, options)
  switch (collected.kind) {
    case 'empty':
      return collected.snapshot
    case 'walked':
      return Object.freeze({ reposDir, ...collected.inputs })
    default:
      return assertNever(collected, 'CollectedSnapshotInputs.kind')
  }
}

/**
 * Reuse an existing `StaticWorkspaceSnapshot` when it already matches `reposDir`
 * (zero filesystem walks), otherwise build a fresh snapshot once.
 */
export function getOrBuildStaticWorkspaceSnapshot(
  reposDir: string,
  existing: StaticWorkspaceSnapshot | null | undefined,
  options: BuildStaticWorkspaceSnapshotOptions,
): StaticWorkspaceSnapshot {
  if (matchesExistingSnapshot(reposDir, existing)) return existing
  return buildStaticWorkspaceSnapshot(reposDir, options)
}
