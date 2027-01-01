/**
 * Jailed, scrubbed, read-only run-file inspection for operators (`listRunFiles` / `readRunFileSlice`).
 *
 * A run owns exactly two run-keyed host roots: `scratch/<runId>` (the run's `/kovo-scratch` custody root, under
 * `KOVO_CONTAINER_SCRATCH_DIR/runs` in DooD mode via `resolveRunScratchRoot`, protected by the orphan sweep while the run row is retained) and `artifacts/<runId>` (the durable
 * artifact store). Every read is jailed by the ONE authoritative filesystem jail (`core/fs/scoped-path.ts`):
 *   - the run root itself must be a plain directory (a symlinked run root — e.g. pointing at another run — fails closed);
 *   - the relative path may not be absolute or contain `..`, and NO existing component may be a symlink;
 *   - file reads open with `O_NOFOLLOW | O_NONBLOCK` (a FIFO/device swapped in never blocks the event loop), reject any
 *     non-regular inode via `fstat` before reading, and re-check the opened inode against the canonical in-root path.
 *
 * Every byte returned is scrubbed with the run's persona secret needles + credential heuristics (`scrubText`; ZDR adds
 * PII). The WHOLE file is scrubbed before slicing so a secret can never straddle a page boundary; offsets therefore
 * index the scrubbed UTF-8 view. Budgets live in `core/budgets/run-safety-budgets-run-fs.ts`; rejections throw
 * `RunFsError` (`<CODE>: <reason>`) and are counted, never silently emptied.
 */
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readSync,
  realpathSync,
  statSync,
} from 'node:fs'
import type { Stats } from 'node:fs'
import { basename, isAbsolute, join, relative, sep } from 'node:path'
import {
  RUN_FS_BUDGETS,
  resolveRunFsListPageEntries,
  resolveRunFsSliceBytes,
} from '../../core/budgets/run-safety-budgets-run-fs.ts'
import { mintScopedArtifactPath, mintScopedScratchPath } from '../../core/fs/scoped-path.ts'
import { parseBlobRef, parseRunId } from '../../core/ids/custody-ids.ts'
import { runtimeConfigEnv } from '../../core/config/index.ts'
import type { NamedSecret } from '../../redact.ts'
import { resolveRunScratchRoot } from '../../runtime/sandbox/worker-backend-mounts.ts'
import { isWholeBlob } from '../../storage/store-session-files.ts'
import { scrubText } from '../export/receipt-export-common.ts'

export const RUN_FS_ROOTS = ['scratch', 'artifacts'] as const
export type RunFsRoot = (typeof RUN_FS_ROOTS)[number]

/** A run-keyed inspection root; only {@link resolveRunFsDir} builds one (run id parsed as a custody token). */
export interface RunFsDir {
  readonly root: RunFsRoot
  readonly runId: string
  readonly path: string
}

export type RunFsErrorCode =
  | 'RUN_FS_PATH_REJECTED'
  | 'RUN_FS_NOT_FOUND'
  | 'RUN_FS_NOT_A_FILE'
  | 'RUN_FS_NOT_A_DIRECTORY'
  | 'RUN_FS_FILE_TOO_LARGE'

export class RunFsError extends Error {
  readonly code: RunFsErrorCode
  constructor(code: RunFsErrorCode, reason: string) {
    super(`${code}: ${reason}`)
    this.name = 'RunFsError'
    this.code = code
  }
}

export interface RunFsCounters {
  readonly 'rpc.run_fs.slices_served': number
  readonly 'rpc.run_fs.listings_served': number
  readonly 'rpc.run_fs.paths_rejected': number
  readonly 'rpc.run_fs.oversize_rejected': number
}

/** Process-level served/rejected counters (fixed key set; snapshotted into every reply). */
const counters: { -readonly [K in keyof RunFsCounters]: number } = {
  'rpc.run_fs.slices_served': 0,
  'rpc.run_fs.listings_served': 0,
  'rpc.run_fs.paths_rejected': 0,
  'rpc.run_fs.oversize_rejected': 0,
}

export interface RunFsScrubOptions {
  /** Run persona secret needles (fail-closed `loadRunPersonaKeyring`). */
  readonly secrets: readonly NamedSecret[]
  /** ZDR mode additionally redacts PII. */
  readonly zdr: boolean
}

export type RunFsEntryKind = 'file' | 'dir' | 'symlink' | 'other'

export interface RunFsEntry {
  /** Scrubbed display name. */
  readonly name: string
  /** Root-relative POSIX path to request next; `null` when the name itself carried a secret (not addressable). */
  readonly path: string | null
  readonly kind: RunFsEntryKind
  readonly sizeBytes: number
  readonly mtimeMs: number
}

export interface RunFsListing {
  readonly root: RunFsRoot
  readonly path: string
  /** `false` when the run has no files under this root yet. */
  readonly rootExists: boolean
  readonly entries: readonly RunFsEntry[]
  readonly offset: number
  readonly totalEntries: number
  readonly nextOffset: number | null
  readonly counters: RunFsCounters
}

export interface RunFsSlice {
  readonly root: RunFsRoot
  readonly path: string
  /** Scrubbed-view byte window `[offset, endOffset)` (snapped to UTF-8 code point boundaries). */
  readonly offset: number
  readonly endOffset: number
  /** Scrubbed-view size (raw size for binary files). */
  readonly totalBytes: number
  readonly nextOffset: number | null
  /** Binary files (NUL byte present) are never served; `text` is empty. */
  readonly binary: boolean
  readonly text: string
  readonly counters: RunFsCounters
}

function snapshotCounters(): RunFsCounters {
  return { ...counters }
}

function reject(code: RunFsErrorCode, reason: string): never {
  if (code === 'RUN_FS_PATH_REJECTED') counters['rpc.run_fs.paths_rejected'] += 1
  if (code === 'RUN_FS_FILE_TOO_LARGE') counters['rpc.run_fs.oversize_rejected'] += 1
  throw new RunFsError(code, reason)
}

function contained(rootReal: string, candidate: string): boolean {
  const rel = relative(rootReal, candidate)
  return rel === '' || (!isAbsolute(rel) && rel !== '..' && !rel.startsWith(`..${sep}`))
}

/** The run-keyed root `<dataDir>/<root>/<runId>`; a non-custody run id or unknown root fails closed. */
export function resolveRunFsDir(dataDir: string, root: RunFsRoot, runId: string): RunFsDir {
  const parsed = parseRunId(runId)
  if (parsed === null || !RUN_FS_ROOTS.includes(root)) {
    reject('RUN_FS_PATH_REJECTED', 'run id or root is not a custody token')
  }
  // `scratch` resolves through the producers' shared DooD-aware run-scratch primitive (one authoritative path).
  const path =
    root === 'scratch'
      ? resolveRunScratchRoot(dataDir, parsed, runtimeConfigEnv())
      : join(dataDir, root, parsed)
  if (path === null) reject('RUN_FS_PATH_REJECTED', 'run id is not a custody token')
  return { root, runId: parsed, path }
}

/** Canonical run root, or `null` when the run has nothing under it yet. A symlinked / non-dir root fails closed. */
function runRootReal(dir: RunFsDir): string | null {
  const stat = lstatSync(dir.path, { throwIfNoEntry: false })
  if (stat === undefined) return null
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    reject('RUN_FS_PATH_REJECTED', 'run root is not a plain directory')
  }
  return realpathSync(dir.path)
}

function mintInRun(dir: RunFsDir, relPath: string): string {
  if (typeof relPath !== 'string') reject('RUN_FS_PATH_REJECTED', 'path must be a string')
  const minted =
    dir.root === 'artifacts'
      ? mintScopedArtifactPath(dir.path, relPath)
      : mintScopedScratchPath(dir.path, relPath)
  if (minted === null)
    reject('RUN_FS_PATH_REJECTED', 'path escapes the run root or crosses a symlink')
  return minted
}

function relPosix(rootReal: string, abs: string): string {
  return relative(rootReal, abs).split(sep).join('/')
}

function entryKind(stat: Stats): RunFsEntryKind {
  if (stat.isSymbolicLink()) return 'symlink'
  if (stat.isDirectory()) return 'dir'
  return stat.isFile() ? 'file' : 'other'
}

const clampOffset = (offset: number, total: number): number =>
  Math.min(total, Math.max(0, Number.isFinite(offset) ? Math.trunc(offset) : 0))

const kindRank = (kind: RunFsEntryKind): number => (kind === 'dir' ? 0 : 1)

/** One directory level of a run root (never follows symlinks; names scrubbed), paged by entry offset. */
export function listRunFiles(
  dir: RunFsDir,
  relPath: string,
  options: RunFsScrubOptions & { readonly offset?: number; readonly limit?: number },
): RunFsListing {
  const rootReal = runRootReal(dir)
  if (rootReal === null) {
    if (relPath !== '' && relPath !== '.') reject('RUN_FS_NOT_FOUND', 'run root does not exist')
    counters['rpc.run_fs.listings_served'] += 1
    return {
      root: dir.root,
      path: '',
      rootExists: false,
      entries: [],
      offset: 0,
      totalEntries: 0,
      nextOffset: null,
      counters: snapshotCounters(),
    }
  }
  const abs = mintInRun(dir, relPath)
  const stat = lstatSync(abs, { throwIfNoEntry: false })
  if (stat === undefined) reject('RUN_FS_NOT_FOUND', 'directory does not exist')
  if (!stat.isDirectory()) reject('RUN_FS_NOT_A_DIRECTORY', 'path is not a directory')
  const base = relPosix(rootReal, abs)
  const all: RunFsEntry[] = []
  for (const rawName of readdirSync(abs)) {
    const info = lstatSync(join(abs, rawName), { throwIfNoEntry: false })
    if (info === undefined) continue // removed between readdir and lstat
    const name = scrubText(rawName, options.secrets, options.zdr)
    const childPath = base === '' ? rawName : `${base}/${rawName}`
    all.push({
      name,
      path: name === rawName ? childPath : null,
      kind: entryKind(info),
      sizeBytes: info.size,
      mtimeMs: info.mtimeMs,
    })
  }
  all.sort(
    (a, b) =>
      kindRank(a.kind) - kindRank(b.kind) || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0),
  )
  const pageSize = resolveRunFsListPageEntries(options.limit)
  const offset = clampOffset(options.offset ?? 0, all.length)
  const end = Math.min(all.length, offset + pageSize)
  counters['rpc.run_fs.listings_served'] += 1
  return {
    root: dir.root,
    path: base,
    rootExists: true,
    entries: all.slice(offset, end),
    offset,
    totalEntries: all.length,
    nextOffset: end < all.length ? end : null,
    counters: snapshotCounters(),
  }
}

const isUtf8Continuation = (byte: number | undefined): boolean =>
  byte !== undefined && (byte & 0xc0) === 0x80

/** `[start, end)` inside `buf`, snapped so no UTF-8 code point is split; always advances when bytes remain. */
function utf8Window(buf: Buffer, offset: number, window: number): { start: number; end: number } {
  const total = buf.length
  let start = clampOffset(offset, total)
  while (start > 0 && start < total && isUtf8Continuation(buf[start])) start -= 1
  let end = Math.min(total, start + window)
  while (end > start && end < total && isUtf8Continuation(buf[end])) end -= 1
  if (end === start && start < total) {
    end = start + 1
    while (end < total && isUtf8Continuation(buf[end])) end += 1
  }
  return { start, end }
}

/** Opened inode must be the canonical in-root file (closes the lstat→open symlink-swap race). */
function assertOpenedInsideRoot(abs: string, rootReal: string, opened: Stats): void {
  const real = realpathSync(abs)
  const resolved = statSync(real)
  if (!contained(rootReal, real) || resolved.ino !== opened.ino || resolved.dev !== opened.dev) {
    reject('RUN_FS_PATH_REJECTED', 'opened file is not the jailed path')
  }
}

/** Read to EOF, returning `null` the moment more than `limit` bytes arrive (a file growing past `fstat` stays bounded). */
function readBounded(fd: number, limit: number): Buffer | null {
  const chunks: Buffer[] = []
  const chunk = Buffer.allocUnsafe(64 * 1024)
  let total = 0
  for (;;) {
    const n = readSync(fd, chunk, 0, chunk.length, null)
    if (n === 0) return Buffer.concat(chunks, total)
    total += n
    if (total > limit) return null
    chunks.push(Buffer.from(chunk.subarray(0, n)))
  }
}

/** `O_NONBLOCK`: opening a writer-less FIFO must not wedge the event loop; `fstat` then rejects non-regular inodes. */
function openNoFollow(abs: string): number {
  try {
    return openSync(
      abs,
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    )
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    if (code === 'ENOENT') reject('RUN_FS_NOT_FOUND', 'file does not exist')
    if (code === 'ELOOP') reject('RUN_FS_PATH_REJECTED', 'file is a symlink')
    throw error
  }
}

/** One scrubbed, bounded byte slice of a run file (whole file scrubbed first; see module doc). */
export function readRunFileSlice(
  dir: RunFsDir,
  relPath: string,
  options: RunFsScrubOptions & { readonly offset?: number; readonly limitBytes?: number },
): RunFsSlice {
  const rootReal = runRootReal(dir)
  if (rootReal === null) reject('RUN_FS_NOT_FOUND', 'run root does not exist')
  const abs = mintInRun(dir, relPath)
  const fd = openNoFollow(abs)
  let raw: Buffer | null
  try {
    const opened = fstatSync(fd)
    if (!opened.isFile()) reject('RUN_FS_NOT_A_FILE', 'path is not a regular file')
    assertOpenedInsideRoot(abs, rootReal, opened)
    if (opened.size > RUN_FS_BUDGETS.maxScrubFileBytes) {
      reject(
        'RUN_FS_FILE_TOO_LARGE',
        `file is ${opened.size} bytes (scrub ceiling ${RUN_FS_BUDGETS.maxScrubFileBytes})`,
      )
    }
    raw = readBounded(fd, RUN_FS_BUDGETS.maxScrubFileBytes)
  } finally {
    closeSync(fd)
  }
  if (raw === null) {
    reject(
      'RUN_FS_FILE_TOO_LARGE',
      `file grew past the scrub ceiling (${RUN_FS_BUDGETS.maxScrubFileBytes} bytes)`,
    )
  }
  const name = basename(abs, '.txt')
  if (dir.root === 'artifacts' && parseBlobRef(name) !== null && !isWholeBlob(name, raw))
    reject('RUN_FS_NOT_FOUND', 'this stored answer is damaged, as after a power cut')
  const path = relPosix(rootReal, abs)
  counters['rpc.run_fs.slices_served'] += 1
  if (raw.includes(0)) {
    return {
      root: dir.root,
      path,
      offset: 0,
      endOffset: 0,
      totalBytes: raw.length,
      nextOffset: null,
      binary: true,
      text: '',
      counters: snapshotCounters(),
    }
  }
  const scrubbed = Buffer.from(
    scrubText(raw.toString('utf8'), options.secrets, options.zdr),
    'utf8',
  )
  const { start, end } = utf8Window(
    scrubbed,
    options.offset ?? 0,
    resolveRunFsSliceBytes(options.limitBytes),
  )
  return {
    root: dir.root,
    path,
    offset: start,
    endOffset: end,
    totalBytes: scrubbed.length,
    nextOffset: end < scrubbed.length ? end : null,
    binary: false,
    text: scrubbed.subarray(start, end).toString('utf8'),
    counters: snapshotCounters(),
  }
}
