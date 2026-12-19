import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { isAbsolute, join, relative, resolve, sep } from 'node:path'

type Entry = Readonly<{ name: string; kind: 'file' | 'directory' | 'other' }>
type Cached<T> = { stamp: string; value: T }

/** Metadata includes ctime so even a same-size rewrite with a restored mtime invalidates the entry. */
export function diskStamp(path: string, followLinks = true): string | undefined {
  const stat = (followLinks ? statSync : lstatSync)(path, { bigint: true, throwIfNoEntry: false })
  return stat && [stat.dev, stat.ino, stat.mode, stat.size, stat.mtimeNs, stat.ctimeNs].join(':')
}

function list(path: string): readonly Entry[] {
  return Object.freeze(
    readdirSync(path, { withFileTypes: true }).map(entry =>
      Object.freeze({
        name: entry.name,
        kind: entry.isDirectory() ? 'directory' : entry.isFile() ? 'file' : 'other',
      }),
    ),
  )
}

function read(path: string): string {
  return readFileSync(path, 'utf8')
}
const uncached = { readFile: read, readDirectory: list }

/** A worker's live snapshot. Each access revalidates its entry. Failed reads are never memoized. */
function createSnapshot(root: string) {
  const files = new Map<string, Cached<string>>()
  const directories = new Map<string, Cached<readonly Entry[]>>()
  function memo<T>(path: string, entries: Map<string, Cached<T>>, load: (path: string) => T): T {
    if (!isSnapshotPath(root, path)) return load(path)
    const stamp = diskStamp(path, false)
    // A lexical src/scripts path can traverse a symlink. Keep those reads on the ordinary filesystem path.
    if (stamp === undefined || realpathSync.native(path) !== path) {
      entries.delete(path)
      return load(path)
    }
    const previous = entries.get(path)
    if (previous?.stamp === stamp) return previous.value
    const value = load(path)
    if (diskStamp(path, false) === stamp && realpathSync.native(path) === path)
      entries.set(path, { stamp, value })
    else entries.delete(path)
    return value
  }
  return {
    readFile: (path: string) => memo(path, files, read),
    readDirectory: (path: string) => memo(path, directories, list),
  }
}

export function isSnapshotPath(root: string, path: string): boolean {
  if (!isAbsolute(path) || resolve(path) !== path) return false
  const rel = relative(root, path)
  return (
    rel === 'src' ||
    rel === 'scripts' ||
    rel.startsWith(`src${sep}`) ||
    rel.startsWith(`scripts${sep}`)
  )
}

// Only the preload enables retention, for its own worktree. Other roots always read through to disk.
let active: { root: string; snapshot: ReturnType<typeof createSnapshot> } | undefined

export function enableRepoTreeSnapshot(root: string): void {
  const canonical = realpathSync.native(root)
  active = { root: canonical, snapshot: createSnapshot(canonical) }
}

export function readRepoTreeSnapshot(root: string): typeof uncached {
  return active && active.root === resolve(root) ? active.snapshot : uncached
}

/** Keep file/path arguments explicit for repo-guard discovery, which follows calls into shared scanners. */
export function listRepoTree(path: string): readonly Entry[] {
  return active?.snapshot.readDirectory(path) ?? list(path)
}

export function readRepoTreeFile(path: string): string {
  return active?.snapshot.readFile(path) ?? read(path)
}
