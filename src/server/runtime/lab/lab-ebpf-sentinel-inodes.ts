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
 */
import { lstatSync, readdirSync, type BigIntStats, type Dirent } from 'node:fs'
import { join } from 'node:path'

const inodeKey = (dev: bigint, ino: bigint): string => `${dev}:${ino}`

const lstatOrNull = (path: string): BigIntStats | null => {
  try {
    return lstatSync(path, { bigint: true })
  } catch {
    return null // a vanished entry is not a sentinel
  }
}

export class LabSentinelInodeIndex {
  readonly #roots: readonly string[]
  /** `dev:ino` -> host path, of every regular file under a root at the last scan. */
  #files = new Map<string, string>()
  /** Directory -> mtime at the last scan (a changed mtime means entries were added or removed). */
  #dirs = new Map<string, bigint>()
  #devs = new Set<bigint>()
  #scanned = false

  constructor(roots: readonly string[]) {
    this.#roots = roots
  }

  /** The host path of the sentinel file with this kernel inode identity, else `null`. */
  lookup(dev: bigint, ino: bigint): string | null {
    if (this.#roots.length === 0) return null
    if (!this.#scanned) this.#scan()
    const hit = this.#confirmed(dev, ino)
    if (hit !== null || !this.#devs.has(dev) || !this.#stale()) return hit
    this.#scan()
    return this.#confirmed(dev, ino)
  }

  #confirmed(dev: bigint, ino: bigint): string | null {
    const path = this.#files.get(inodeKey(dev, ino))
    if (path === undefined) return null
    const st = lstatOrNull(path)
    return st !== null && st.isFile() && st.dev === dev && st.ino === ino ? path : null
  }

  #stale(): boolean {
    for (const [dir, mtime] of this.#dirs) {
      const st = lstatOrNull(dir)
      if (st === null || st.mtimeNs !== mtime) return true
    }
    return this.#roots.some(
      root => !this.#dirs.has(root) && lstatOrNull(root)?.isDirectory() === true,
    )
  }

  #scan(): void {
    this.#scanned = true
    this.#files = new Map()
    this.#dirs = new Map()
    this.#devs = new Set()
    const pending = [...this.#roots]
    for (let dir = pending.pop(); dir !== undefined; dir = pending.pop()) {
      const st = lstatOrNull(dir)
      if (st === null || !st.isDirectory()) continue
      this.#dirs.set(dir, st.mtimeNs)
      this.#devs.add(st.dev)
      let entries: Dirent[]
      try {
        entries = readdirSync(dir, { withFileTypes: true })
      } catch {
        continue // unreadable directory: its files can never match (a miss, never a credit)
      }
      for (const entry of entries) {
        const path = join(dir, entry.name)
        if (entry.isDirectory()) pending.push(path)
        else if (entry.isFile()) {
          const file = lstatOrNull(path)
          if (file?.isFile() === true) this.#files.set(inodeKey(file.dev, file.ino), path)
        }
      }
    }
  }
}
