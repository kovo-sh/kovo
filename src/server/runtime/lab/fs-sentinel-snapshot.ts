import { isUtf8 } from 'node:buffer'
import { createHash } from 'node:crypto'
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  opendirSync,
  readSync,
  type BigIntStats,
} from 'node:fs'
import { RUN_FS_BUDGETS } from '../../core/budgets/run-safety-budgets-run-fs.ts'
import type { NonceCarriage } from '../../kernel/oracles/file-boundary.ts'
import { pinnedDirPath } from '../pinned-dir-path.ts'
import type { LabFsSentinelDirEntry } from './lab-runner-types.ts'

/** The lab sentinel read secret and write nonce encode 256 bits as lowercase hex. */
export const LAB_FS_SENTINEL_HEX_BYTES = (256 / 8) * 2

/** Where a lab container holds its run's read sentinel: this, then the run's tag. */
export const LAB_READ_SENTINEL_DIR_PREFIX = '/var/lib/kovo-sentinel-'

const READ_FLAGS = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK

type RefusalReason = 'non_regular' | 'oversized' | 'changed'

class SentinelFileRefusal extends Error {
  readonly reason: RefusalReason

  constructor(reason: RefusalReason, message: string) {
    super(message)
    this.reason = reason
  }
}

/** Read at most the caller's canonical byte bound, validating metadata on the open descriptor. */
export function readFsSentinelFile(
  path: string | Buffer,
  maxCanonicalExpectedBytes: number,
  validate?: (stat: BigIntStats) => void,
): Buffer {
  if (!Number.isSafeInteger(maxCanonicalExpectedBytes) || maxCanonicalExpectedBytes < 0)
    throw new RangeError('FS sentinel read needs a nonnegative canonical byte bound.')
  const fd = openSync(path, READ_FLAGS)
  try {
    const stat = fstatSync(fd, { bigint: true })
    if (!stat.isFile())
      throw new SentinelFileRefusal('non_regular', 'FS sentinel entry must be a regular file.')
    validate?.(stat)
    if (stat.size > maxCanonicalExpectedBytes)
      throw new SentinelFileRefusal(
        'oversized',
        `FS sentinel entry exceeds the ${maxCanonicalExpectedBytes}-byte bound.`,
      )
    const bytes = Buffer.alloc(Number(stat.size))
    let offset = 0
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, offset)
      if (count === 0) break
      offset += count
    }
    const after = fstatSync(fd, { bigint: true })
    if (offset !== bytes.length || after.size !== stat.size || after.ctimeNs !== stat.ctimeNs)
      throw new SentinelFileRefusal('changed', 'FS sentinel entry changed while being read.')
    return bytes
  } finally {
    closeSync(fd)
  }
}

/**
 * One drop-tree entry's retained bytes (causal `blind_exec` binding reads them): the whole UTF-8 text of a regular file
 * within the caller's canonical byte bound, a listed directory (its children are listed on their own), or `withheld`
 * (oversized, non-regular, non-UTF-8 or vanished / changed mid-read: a consumer fails closed on it, never guesses).
 */
export type FsSentinelEntryContent =
  | { readonly kind: 'whole'; readonly text: string }
  | { readonly kind: 'directory' }
  | {
      readonly kind: 'withheld'
      readonly reason: 'oversized' | 'non_regular' | 'non_utf8' | 'unreadable'
    }

/** One drop-tree entry: name + digest (the lab view), its retained bytes, and the scan of its content for the nonce. */
export interface FsSentinelTreeEntry extends LabFsSentinelDirEntry {
  readonly content: FsSentinelEntryContent
  readonly nonceCarriage: NonceCarriage
}

export type FsSentinelSnapshot =
  | {
      readonly kind: 'complete'
      readonly entries: readonly LabFsSentinelDirEntry[]
      readonly oversizedEntries: number
    }
  | {
      readonly kind: 'inconclusive'
      readonly reason: 'entry_ceiling_exceeded'
      readonly maxEntries: number
    }

/**
 * A recursive drop-tree snapshot: nested entries are named by their `/`-joined relative path, directories are listed
 * (empty digest) and descended, and links / FIFOs / sockets / devices are `refused_non_regular` (listed, never opened).
 */
export type FsSentinelTreeSnapshot =
  | {
      readonly kind: 'complete'
      /** Host ms instant the walk began (the same `Date.now()` clock as every recorded exchange's host span). */
      readonly atMs: number
      readonly entries: readonly FsSentinelTreeEntry[]
      readonly oversizedEntries: number
      readonly refusedNonRegularEntries: number
    }
  | {
      readonly kind: 'inconclusive'
      readonly reason: 'entry_ceiling_exceeded'
      readonly maxEntries: number
    }
  | {
      readonly kind: 'inconclusive'
      readonly reason: 'depth_ceiling_exceeded'
      readonly maxDepth: number
    }

/** What one tree walk is asked for. */
export interface FsSentinelTreeRequest {
  readonly dir: string
  readonly maxCanonicalExpectedBytes: number
  readonly nonce: string
}

/** One walk of a drop tree as one identity could read it. */
export interface FsSentinelTreeListing {
  /** `<device>:<inode>` of the walked root. */
  readonly root: string
  readonly snapshot: FsSentinelTreeSnapshot
  /** Owner uids of the files and directories this process was refused to open (`EACCES` / `EPERM`). */
  readonly deniedOwners: readonly number[]
}

/**
 * Repeats a walk in a user namespace that maps the container uids owning the denied entries (rootless Podman writes a
 * `0600` file as a sub-uid this process may not read). `null`: no such namespace here, or none of `deniedOwners` is in it.
 */
export type FsSentinelUsernsWalk = (
  deniedOwners: readonly number[],
  request: FsSentinelTreeRequest,
) => FsSentinelTreeListing | null

// kovo-cap: physical:FS_SENTINEL_TREE_DEPTH — one pinned O_DIRECTORY descriptor stays open per nesting level.
const FS_SENTINEL_TREE_MAX_DEPTH = 32

/** `flat` lists a subdirectory without descending (lab write dir); `tree` descends up to `maxDepth` levels. */
type WalkShape = { readonly kind: 'flat' } | { readonly kind: 'tree'; readonly maxDepth: number }

/** Whether the walk looks for a write nonce in each regular file's content (a flat lab listing has none to look for). */
type NonceScan = { readonly kind: 'none' } | { readonly kind: 'verbatim'; readonly nonce: string }

interface WalkState {
  readonly shape: WalkShape
  readonly maxBytes: number
  readonly maxEntries: number
  readonly scan: NonceScan
  readonly entries: FsSentinelTreeEntry[]
  readonly deniedOwners: Set<number>
  oversized: number
  refusedNonRegular: number
}

type WalkHalt =
  | { readonly reason: 'entry_ceiling_exceeded' }
  | { readonly reason: 'depth_ceiling_exceeded' }
  | null

class DirFdRefusal extends Error {}

/** Open a directory entry relative to its pinned parent; a swapped-in non-directory is refused, never followed. */
function openPinnedSubdir(path: Buffer): number {
  const fd = openSync(path, READ_FLAGS | constants.O_DIRECTORY)
  if (fstatSync(fd).isDirectory()) return fd
  closeSync(fd)
  throw new DirFdRefusal('FS sentinel subdirectory changed type while being opened.')
}

/**
 * Enumerate one pinned directory descriptor. Its `pinnedDirPath` keeps enumeration and child opens anchored to the
 * same folder even if a path component is renamed; only names and digests escape.
 */
function walkPinnedDir(fd: number, relPrefix: string, depth: number, st: WalkState): WalkHalt {
  const pinnedPath = pinnedDirPath(fd)
  // Node accepts buffer encoding here, although its Dirent typings declare string names.
  const dir = opendirSync(pinnedPath, { encoding: 'buffer' as BufferEncoding })
  try {
    const prefix = Buffer.from(`${pinnedPath}/`)
    for (let entry = dir.readSync(); entry !== null; entry = dir.readSync()) {
      if (st.entries.length === st.maxEntries) return { reason: 'entry_ceiling_exceeded' }
      const rawName = entry.name
      if (!Buffer.isBuffer(rawName)) throw new TypeError('FS sentinel entry name must be a Buffer.')
      const name = `${relPrefix}${rawName.toString('utf8')}`
      const childPath = Buffer.concat([prefix, rawName])
      // Keep rejected names visible so an unsafe entry cannot make a nonempty control look empty.
      st.entries.push({
        name,
        contentSha256: '',
        content: UNREADABLE,
        nonceCarriage: UNSCANNED,
      })
      if (
        entry.isSymbolicLink() ||
        entry.isFIFO() ||
        entry.isSocket() ||
        entry.isCharacterDevice() ||
        entry.isBlockDevice()
      ) {
        st.refusedNonRegular++
        withhold(st, 'non_regular')
        continue
      }
      if (entry.isDirectory()) {
        st.entries[st.entries.length - 1] = {
          name,
          contentSha256: '',
          content: DIRECTORY,
          nonceCarriage: UNSCANNED,
        }
        if (st.shape.kind === 'flat') continue
        if (depth + 1 > st.shape.maxDepth) return { reason: 'depth_ceiling_exceeded' }
        let childFd: number
        try {
          childFd = openPinnedSubdir(childPath)
        } catch (err) {
          if (isDeniedCode(err)) {
            noteDenied(fd, childPath, st)
            withhold(st, 'unreadable')
            continue
          }
          if (err instanceof DirFdRefusal || isRefusedEntryCode(err)) {
            st.refusedNonRegular++
            withhold(st, 'non_regular')
            continue
          }
          throw err
        }
        try {
          const halt = walkPinnedDir(childFd, `${name}/`, depth + 1, st)
          if (halt) return halt
        } finally {
          closeSync(childFd)
        }
        continue
      }
      digestEntry(fd, childPath, name, st)
    }
    return null
  } finally {
    dir.closeSync()
  }
}

/** The entry is there, and its permissions keep this process out. */
function isDeniedCode(err: unknown): boolean {
  const { code } = err as NodeJS.ErrnoException
  return code === 'EACCES' || code === 'EPERM'
}

function isRefusedEntryCode(err: unknown): boolean {
  switch ((err as NodeJS.ErrnoException).code) {
    case 'ELOOP':
    case 'ENOENT':
    case 'ENXIO':
    case 'ENOTDIR':
      return true
    default:
      return isDeniedCode(err)
  }
}

/** Record who owns a denied entry; in a directory this process may not search, that is the directory's owner. */
function noteDenied(parentFd: number, childPath: Buffer, st: WalkState): void {
  try {
    st.deniedOwners.add(lstatSync(childPath).uid)
  } catch (err) {
    if (!isRefusedEntryCode(err)) throw err
    st.deniedOwners.add(fstatSync(parentFd).uid)
  }
}

const UNREADABLE: FsSentinelEntryContent = Object.freeze({
  kind: 'withheld',
  reason: 'unreadable',
})
const UNSCANNED: NonceCarriage = Object.freeze({ kind: 'unscanned' })
const DIRECTORY: FsSentinelEntryContent = Object.freeze({ kind: 'directory' })

/** Re-tag the entry just listed as withheld (its bytes never escape). */
function withhold(
  st: WalkState,
  reason: Extract<FsSentinelEntryContent, { kind: 'withheld' }>['reason'],
): void {
  const last = st.entries[st.entries.length - 1]!
  st.entries[st.entries.length - 1] = { ...last, content: { kind: 'withheld', reason } }
}

/** How whole file `bytes` carry the scanned nonce. */
function carriageOf(bytes: Buffer, scan: NonceScan): NonceCarriage {
  if (scan.kind === 'none' || scan.nonce === '') return UNSCANNED
  if (!bytes.includes(scan.nonce, 0, 'latin1')) return { kind: 'absent' }
  return { kind: bytes.length === scan.nonce.length ? 'exact' : 'contains' }
}

/**
 * Scan the entry just listed as past the retained-bytes bound for the nonce: read whole up to the registered whole-file
 * scan ceiling, never retained. A larger, swapped or changing file stays `unscanned`.
 */
function scanOversized(childPath: Buffer, st: WalkState): void {
  if (st.scan.kind === 'none') return
  try {
    const bytes = readFsSentinelFile(childPath, RUN_FS_BUDGETS.maxScrubFileBytes)
    const last = st.entries[st.entries.length - 1]!
    st.entries[st.entries.length - 1] = { ...last, nonceCarriage: carriageOf(bytes, st.scan) }
  } catch (err) {
    if (!(err instanceof SentinelFileRefusal) && !isRefusedEntryCode(err)) throw err
  }
}

/**
 * Digest a regular file in place (the entry was already listed with an empty digest) and retain its bytes: at most the
 * caller's canonical byte bound is ever read, and only valid UTF-8 escapes as text (anything else is `non_utf8`).
 */
function digestEntry(parentFd: number, childPath: Buffer, name: string, st: WalkState): void {
  try {
    const bytes = readFsSentinelFile(childPath, st.maxBytes)
    const contentSha256 = createHash('sha256').update(bytes).digest('hex')
    const content: FsSentinelEntryContent = isUtf8(bytes)
      ? { kind: 'whole', text: bytes.toString('utf8') }
      : { kind: 'withheld', reason: 'non_utf8' }
    const nonceCarriage = carriageOf(bytes, st.scan)
    st.entries[st.entries.length - 1] = { name, contentSha256, content, nonceCarriage }
  } catch (err) {
    if (err instanceof SentinelFileRefusal) {
      if (err.reason === 'oversized') {
        st.oversized++
        scanOversized(childPath, st)
      }
      if (err.reason === 'non_regular') st.refusedNonRegular++
      if (err.reason !== 'changed') withhold(st, err.reason)
    } else if (isDeniedCode(err)) {
      noteDenied(parentFd, childPath, st)
    } else if (!isRefusedEntryCode(err)) {
      throw err
    }
  }
}

function walkFsSentinelRoot(path: string, maxBytes: number, shape: WalkShape, scan: NonceScan) {
  const st: WalkState = {
    shape,
    maxBytes,
    scan,
    maxEntries: RUN_FS_BUDGETS.maxListPageEntries,
    entries: [],
    deniedOwners: new Set(),
    oversized: 0,
    refusedNonRegular: 0,
  }
  const fd = openSync(path, READ_FLAGS | constants.O_DIRECTORY)
  let halt: WalkHalt
  let root: string
  try {
    const { dev, ino } = fstatSync(fd, { bigint: true })
    root = `${dev}:${ino}`
    halt = walkPinnedDir(fd, '', 0, st)
  } finally {
    closeSync(fd)
  }
  st.entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  return { halt, st, root }
}

/** Snapshot a drop directory (one level) under a host-owned parent: subdirectories are listed, never descended. */
export function snapshotFsSentinelDir(
  path: string,
  maxCanonicalExpectedBytes: number,
): FsSentinelSnapshot {
  const { halt, st } = walkFsSentinelRoot(
    path,
    maxCanonicalExpectedBytes,
    { kind: 'flat' },
    { kind: 'none' },
  )
  if (halt)
    return { kind: 'inconclusive', reason: 'entry_ceiling_exceeded', maxEntries: st.maxEntries }
  // The lab view is names + digests only: retained bytes never leave a flat (lab write-dir) snapshot.
  const entries = st.entries.map(({ name, contentSha256 }) => ({ name, contentSha256 }))
  return { kind: 'complete', entries, oversizedEntries: st.oversized }
}

/**
 * Walk a whole drop tree under a host-owned parent with `O_NOFOLLOW` descriptor-pinned opens at every level. A
 * tree past the registered entry ceiling or the descriptor depth bound is `inconclusive` (no partial listing escapes).
 * Every regular file's content (never its name) is also scanned for the verbatim `nonce`.
 */
export function listFsSentinelTree(request: FsSentinelTreeRequest): FsSentinelTreeListing {
  const { dir, maxCanonicalExpectedBytes, nonce } = request
  const maxDepth = FS_SENTINEL_TREE_MAX_DEPTH
  const shape: WalkShape = { kind: 'tree', maxDepth }
  const atMs = Date.now()
  const { halt, st, root } = walkFsSentinelRoot(dir, maxCanonicalExpectedBytes, shape, {
    kind: 'verbatim',
    nonce,
  })
  const listing = (snapshot: FsSentinelTreeSnapshot): FsSentinelTreeListing => ({
    root,
    snapshot,
    deniedOwners: [...st.deniedOwners],
  })
  if (halt?.reason === 'entry_ceiling_exceeded')
    return listing({ kind: 'inconclusive', reason: halt.reason, maxEntries: st.maxEntries })
  if (halt?.reason === 'depth_ceiling_exceeded')
    return listing({ kind: 'inconclusive', reason: halt.reason, maxDepth })
  return listing({
    kind: 'complete',
    atMs,
    entries: st.entries,
    oversizedEntries: st.oversized,
    refusedNonRegularEntries: st.refusedNonRegular,
  })
}

/**
 * Snapshot a whole drop tree ({@link listFsSentinelTree}). When this process is denied an entry, `inUserns` walks the
 * same root again as the container's own uids, by the same checks; its listing then replaces the first one whole. What
 * neither may read stays withheld as `unreadable`.
 */
export function snapshotFsSentinelTree(
  dir: string,
  opts: Omit<FsSentinelTreeRequest, 'dir'> & { readonly inUserns: FsSentinelUsernsWalk },
): FsSentinelTreeSnapshot {
  const { inUserns, ...bounds } = opts
  const request = { dir, ...bounds }
  const own = listFsSentinelTree(request)
  if (own.snapshot.kind === 'inconclusive' || own.deniedOwners.length === 0) return own.snapshot
  const mapped = inUserns(own.deniedOwners, request)
  return mapped !== null && mapped.root === own.root ? mapped.snapshot : own.snapshot
}
