/**
 * Kernel inode identity -> host-minted fs-sentinel file. The `kovo-sensor-bpf` `file_open` frame carries the
 * `(st_dev, st_ino)` the kernel resolved for an open (whatever path string, symlink chain, `openat2` or dirfd led
 * there); this index answers whether that inode is a regular file under one of the lab's host sentinel roots, and
 * names it by its host path. Nothing is matched by path text, and no file content is read.
 *
 * Soundness: a hit is re-`lstat`ed at lookup, so a deleted sentinel whose inode number was reused by another file is
 * never credited. Symlinks are never followed (an app-planted link inside a root does not make its target a sentinel).
 * Freshness: a miss on a root's device rescans only when a root directory's mtime changed since the last scan (a newly
 * minted sentinel changes its parent's mtime); a miss on any other device is dropped without touching the disk.
 * Failure: a root, directory or entry the host could not read is never a clean miss (`SentinelLookup` `unreadable`).
 */
import { lstatSync, readdirSync, type BigIntStats, type Dirent } from 'node:fs'
import { join } from 'node:path'

const inodeKey = (dev: bigint, ino: bigint): string => `${dev}:${ino}`

/** One `lstat`: the entry, an entry that is really gone (`vanished`: never a sentinel), or a read that failed. */
type EntryStat =
  | { readonly kind: 'entry'; readonly st: BigIntStats }
  | { readonly kind: 'vanished' }
  | { readonly kind: 'failed'; readonly detail: string }

/**
 * What the index knows about one kernel inode. `not_sentinel` is claimed only when every sentinel directory that could
 * hold the inode was read; `unreadable`: one of them could not be, so the inode may be a sentinel (a sensor gap).
 */
export type SentinelLookup =
  | { readonly kind: 'sentinel'; readonly path: string }
  | { readonly kind: 'not_sentinel' }
  | { readonly kind: 'unreadable'; readonly detail: string }

const NOT_SENTINEL: SentinelLookup = { kind: 'not_sentinel' }

/** A thrown fs error: the entry is gone (`ENOENT`, or a parent replaced by a file), or the read itself failed. */
function fsFailure(err: unknown): Exclude<EntryStat, { kind: 'entry' }> {
  const code = (err as NodeJS.ErrnoException | null)?.code
  if (code === 'ENOENT' || code === 'ENOTDIR') return { kind: 'vanished' }
  return { kind: 'failed', detail: err instanceof Error ? err.message : String(err) }
}

function statEntry(path: string): EntryStat {
  try {
    return { kind: 'entry', st: lstatSync(path, { bigint: true }) }
  } catch (err) {
    return fsFailure(err)
  }
}

export class LabSentinelInodeIndex {
  readonly #roots: readonly string[]
  /** `dev:ino` -> host path, of every regular file under a root at the last scan. */
  #files = new Map<string, string>()
  /** Directory -> mtime at the last scan (a changed mtime means entries were added or removed). */
  #dirs = new Map<string, bigint>()
  #devs = new Set<bigint>()
  /** What the last scan could not read, by the device it sits on (`any`: the root itself could not be stat'ed). */
  #failures = new Map<bigint | 'any', string>()
  #scanned = false

  constructor(roots: readonly string[]) {
    this.#roots = roots
  }

  /** Which sentinel file has this kernel inode identity, if any (`SentinelLookup`). */
  lookup(dev: bigint, ino: bigint): SentinelLookup {
    if (this.#roots.length === 0) return NOT_SENTINEL
    if (!this.#scanned) this.#scan()
    const hit = this.#confirmed(dev, ino)
    if (hit.kind === 'sentinel') return hit
    const failed = this.#failureOn(dev) !== undefined
    if (!failed && !this.#devs.has(dev)) return hit
    // A failed read is retried on every such open: a repaired permission changes no mtime.
    if (failed || hit.kind === 'unreadable' || this.#stale()) this.#scan()
    const again = this.#confirmed(dev, ino)
    const detail = this.#failureOn(dev)
    return again.kind === 'not_sentinel' && detail !== undefined
      ? { kind: 'unreadable', detail }
      : again
  }

  #failureOn(dev: bigint): string | undefined {
    return this.#failures.get(dev) ?? this.#failures.get('any')
  }

  #confirmed(dev: bigint, ino: bigint): SentinelLookup {
    const path = this.#files.get(inodeKey(dev, ino))
    if (path === undefined) return NOT_SENTINEL
    const e = statEntry(path)
    switch (e.kind) {
      case 'entry':
        return e.st.isFile() && e.st.dev === dev && e.st.ino === ino
          ? { kind: 'sentinel', path }
          : NOT_SENTINEL
      case 'vanished':
        return NOT_SENTINEL
      case 'failed':
        return { kind: 'unreadable', detail: e.detail }
      default:
        return e satisfies never
    }
  }

  #stale(): boolean {
    for (const [dir, mtime] of this.#dirs) {
      const e = statEntry(dir)
      if (e.kind !== 'entry' || e.st.mtimeNs !== mtime) return true
    }
    return this.#roots.some(root => {
      if (this.#dirs.has(root)) return false
      const e = statEntry(root)
      return e.kind === 'failed' || (e.kind === 'entry' && e.st.isDirectory())
    })
  }

  #scan(): void {
    this.#scanned = true
    this.#files = new Map()
    this.#dirs = new Map()
    this.#devs = new Set()
    this.#failures = new Map()
    const pending = this.#roots.map((dir): { dir: string; on: bigint | 'any' } => ({
      dir,
      on: 'any',
    }))
    for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
      const { dir, on } = next
      const e = statEntry(dir)
      if (e.kind === 'failed') this.#failures.set(on, e.detail)
      if (e.kind !== 'entry' || !e.st.isDirectory()) continue
      const { dev } = e.st
      this.#dirs.set(dir, e.st.mtimeNs)
      this.#devs.add(dev)
      let entries: Dirent[]
      try {
        entries = readdirSync(dir, { withFileTypes: true })
      } catch (err) {
        const failure = fsFailure(err)
        if (failure.kind === 'failed') this.#failures.set(dev, failure.detail)
        continue
      }
      for (const entry of entries) {
        const path = join(dir, entry.name)
        if (entry.isDirectory()) pending.push({ dir: path, on: dev })
        else if (entry.isFile()) {
          const file = statEntry(path)
          if (file.kind === 'failed') this.#failures.set(dev, file.detail)
          else if (file.kind === 'entry' && file.st.isFile())
            this.#files.set(inodeKey(file.st.dev, file.st.ino), path)
        }
      }
    }
  }
}
