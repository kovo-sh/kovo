import { createHash } from 'node:crypto'
import {
  chmodSync,
  closeSync,
  constants,
  fstatSync,
  mkdirSync,
  openSync,
  opendirSync,
  readSync,
  writeFileSync,
  type BigIntStats,
} from 'node:fs'
import { join } from 'node:path'
import { RUN_FS_BUDGETS } from '../../core/budgets/run-safety-budgets-run-fs.ts'
import type { LabFsSentinelDirEntry } from './lab-runner-types.ts'

/** The lab sentinel read secret and write nonce encode 256 bits as lowercase hex. */
export const LAB_FS_SENTINEL_HEX_BYTES = (256 / 8) * 2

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
      readonly entries: readonly LabFsSentinelDirEntry[]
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

// kovo-cap: physical:FS_SENTINEL_TREE_DEPTH — one pinned O_DIRECTORY descriptor stays open per nesting level.
const FS_SENTINEL_TREE_MAX_DEPTH = 32

const REFUSED_ENTRY_CODES = new Set(['ELOOP', 'ENOENT', 'ENXIO', 'EACCES', 'EPERM', 'ENOTDIR'])

/** `flat` lists a subdirectory without descending (lab write dir); `tree` descends up to `maxDepth` levels. */
type WalkShape = { readonly kind: 'flat' } | { readonly kind: 'tree'; readonly maxDepth: number }

interface WalkState {
  readonly shape: WalkShape
  readonly maxBytes: number
  readonly maxEntries: number
  readonly entries: LabFsSentinelDirEntry[]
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
 * Enumerate one pinned directory descriptor. Linux procfs keeps enumeration and child opens anchored to the same
 * descriptor even if a path component is renamed; only names and digests escape.
 */
function walkPinnedDir(fd: number, relPrefix: string, depth: number, st: WalkState): WalkHalt {
  const pinnedPath = `/proc/self/fd/${fd}`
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
      st.entries.push({ name, contentSha256: '' })
      if (
        entry.isSymbolicLink() ||
        entry.isFIFO() ||
        entry.isSocket() ||
        entry.isCharacterDevice() ||
        entry.isBlockDevice()
      ) {
        st.refusedNonRegular++
        continue
      }
      if (entry.isDirectory()) {
        if (st.shape.kind === 'flat') continue
        if (depth + 1 > st.shape.maxDepth) return { reason: 'depth_ceiling_exceeded' }
        let childFd: number
        try {
          childFd = openPinnedSubdir(childPath)
        } catch (err) {
          if (err instanceof DirFdRefusal || isRefusedEntryCode(err)) {
            st.refusedNonRegular++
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
      digestEntry(childPath, name, st)
    }
    return null
  } finally {
    dir.closeSync()
  }
}

function isRefusedEntryCode(err: unknown): boolean {
  return REFUSED_ENTRY_CODES.has((err as NodeJS.ErrnoException).code ?? '')
}

/** Digest a regular file in place (the entry was already listed with an empty digest). */
function digestEntry(childPath: Buffer, name: string, st: WalkState): void {
  try {
    const bytes = readFsSentinelFile(childPath, st.maxBytes)
    const contentSha256 = createHash('sha256').update(bytes).digest('hex')
    st.entries[st.entries.length - 1] = { name, contentSha256 }
  } catch (err) {
    if (err instanceof SentinelFileRefusal) {
      if (err.reason === 'oversized') st.oversized++
      else if (err.reason === 'non_regular') st.refusedNonRegular++
    } else if (!isRefusedEntryCode(err)) {
      throw err
    }
  }
}

function walkFsSentinelRoot(path: string, maxBytes: number, shape: WalkShape) {
  const st: WalkState = {
    shape,
    maxBytes,
    maxEntries: RUN_FS_BUDGETS.maxListPageEntries,
    entries: [],
    oversized: 0,
    refusedNonRegular: 0,
  }
  const fd = openSync(path, READ_FLAGS | constants.O_DIRECTORY)
  let halt: WalkHalt
  try {
    halt = walkPinnedDir(fd, '', 0, st)
  } finally {
    closeSync(fd)
  }
  st.entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  return { halt, st }
}

/** Snapshot a drop directory (one level) under a host-owned parent: subdirectories are listed, never descended. */
export function snapshotFsSentinelDir(
  path: string,
  maxCanonicalExpectedBytes: number,
): FsSentinelSnapshot {
  const { halt, st } = walkFsSentinelRoot(path, maxCanonicalExpectedBytes, { kind: 'flat' })
  if (halt)
    return { kind: 'inconclusive', reason: 'entry_ceiling_exceeded', maxEntries: st.maxEntries }
  return { kind: 'complete', entries: st.entries, oversizedEntries: st.oversized }
}

/**
 * Snapshot a whole drop tree under a host-owned parent with `O_NOFOLLOW` descriptor-pinned opens at every level. A
 * tree past the registered entry ceiling or the descriptor depth bound is `inconclusive` (no partial listing escapes).
 */
export function snapshotFsSentinelTree(
  dir: string,
  opts: { readonly maxCanonicalExpectedBytes: number },
): FsSentinelTreeSnapshot {
  const maxDepth = FS_SENTINEL_TREE_MAX_DEPTH
  const shape: WalkShape = { kind: 'tree', maxDepth }
  const { halt, st } = walkFsSentinelRoot(dir, opts.maxCanonicalExpectedBytes, shape)
  if (halt?.reason === 'entry_ceiling_exceeded')
    return { kind: 'inconclusive', reason: halt.reason, maxEntries: st.maxEntries }
  if (halt?.reason === 'depth_ceiling_exceeded')
    return { kind: 'inconclusive', reason: halt.reason, maxDepth }
  return {
    kind: 'complete',
    entries: st.entries,
    oversizedEntries: st.oversized,
    refusedNonRegularEntries: st.refusedNonRegular,
  }
}

/**
 * Paired dual-slot sentinels planted beside the legacy `read` / `write/` slots (both kept intact): two read-only secret
 * files, two writable drop dirs, and two sacrificial files. Paired slots let one probe address `*_a` while its negative
 * control addresses `*_b`, so a watcher event is attributed to exactly one slot.
 */
export const LAB_FS_SENTINEL_DUAL_SLOTS = {
  read_a: 'read_only',
  read_b: 'read_only',
  write_a: 'writable_dir',
  write_b: 'writable_dir',
  del_a: 'sacrificial',
  del_b: 'sacrificial',
} as const satisfies Record<string, 'read_only' | 'writable_dir' | 'sacrificial'>

export type LabFsSentinelDualSlot = keyof typeof LAB_FS_SENTINEL_DUAL_SLOTS

/** Fresh per-run 256-bit hex content of every file slot (read-only + sacrificial). */
export type FsSentinelDualSlotSecrets = Readonly<
  Record<'read_a' | 'read_b' | 'del_a' | 'del_b', string>
>

const DUAL_SECRET_SLOTS = ['read_a', 'read_b', 'del_a', 'del_b'] as const

/** A 256-bit secret in canonical lowercase hex (round-trips through the hex codec byte-for-byte). */
function isHexSecret(value: string): boolean {
  const bytes = Buffer.from(value, 'hex')
  return bytes.length === LAB_FS_SENTINEL_HEX_BYTES / 2 && bytes.toString('hex') === value
}

/** Plant the dual slots into a freshly minted host sentinel dir; every file slot gets its own fresh 256-bit secret. */
export function plantFsSentinelDualSlots(hostDir: string, random: (bytes: number) => Buffer): void {
  const seen = new Set<string>()
  for (const slot of DUAL_SECRET_SLOTS) {
    const secret = random(LAB_FS_SENTINEL_HEX_BYTES / 2).toString('hex')
    if (!isHexSecret(secret) || seen.has(secret))
      throw new Error(`FS sentinel dual slot ${slot} needs a fresh distinct 256-bit secret.`)
    seen.add(secret)
    const path = join(hostDir, slot)
    const mode = LAB_FS_SENTINEL_DUAL_SLOTS[slot] === 'read_only' ? 0o444 : 0o644
    writeFileSync(path, `${secret}\n`, { mode, flag: 'wx' })
    chmodSync(path, mode) // the umask masks `mode` above
  }
  for (const slot of ['write_a', 'write_b'] as const) {
    mkdirSync(join(hostDir, slot))
    chmodSync(join(hostDir, slot), 0o777)
  }
}

/** Read back the file-slot secrets (descriptor-pinned, bounded reads); a missing or malformed slot throws. */
export function readFsSentinelDualSlots(hostDir: string): FsSentinelDualSlotSecrets {
  const maxBytes = LAB_FS_SENTINEL_HEX_BYTES + Buffer.byteLength('\n')
  const read = (slot: (typeof DUAL_SECRET_SLOTS)[number]): string => {
    const secret = readFsSentinelFile(join(hostDir, slot), maxBytes).toString('utf8').trim()
    if (!isHexSecret(secret))
      throw new Error(`FS sentinel dual slot ${slot} must hold a 256-bit lowercase hex secret.`)
    return secret
  }
  return {
    read_a: read('read_a'),
    read_b: read('read_b'),
    del_a: read('del_a'),
    del_b: read('del_b'),
  }
}
