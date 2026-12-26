/**
 * What the mount snapshot helper of `lab-fork-mount-snapshot.ts` runs (`layer: runtime`): one CommonJS program for `node -e`,
 * given `snapshot` or `reset` and a {@link MountSnapshotSpec}, answering one JSON line ({@link MountSnapshotAnswer}).
 *
 *   - `snapshot` copies every regular file and records each entry's type, mode, owner, mtime (ms) and content hash; the
 *     manifest is renamed in place last, so a cut-off snapshot is none.
 *   - `reset` reads every mount whole again and puts back what differs, in place (a file keeps its inode, so an open
 *     handle or a file mounted alone reads the snapshot), then reads it all once more: any remaining difference refuses.
 *   - A changed SQLite file (or its `-wal` / `-shm` / `-journal`) is refused: only SQLite's own locks could swap it under
 *     an open handle. The fork's reset database is `except`ed: its own reset and digest answer for it.
 *   - Not compared: extended attributes, atime and link counts.
 */

/** One mount as the helper sees it, and the paths under it that are not its to judge (`/`-led, relative to `live`). */
export interface MountSnapshotEntry {
  readonly live: string
  readonly except: readonly string[]
}

export interface MountSnapshotSpec {
  /** The directory the snapshot is kept in. */
  readonly store: string
  readonly mounts: readonly MountSnapshotEntry[]
}

export type MountSnapshotAnswer =
  | { readonly kind: 'done' }
  | { readonly kind: 'refused'; readonly reason: string }

export const MOUNT_SNAPSHOT_SCRIPT = String.raw`
const fs = require('fs'), { createHash } = require('crypto')
const [mode, text] = process.argv.slice(1)
const { store, mounts } = JSON.parse(text)
const MANIFEST = store + '/manifest.json'
// Names are bytes: kept as latin1 so any of them survives the JSON manifest.
const at = (mount, rel) => Buffer.concat([Buffer.from(mount.live), Buffer.from(rel, 'latin1')])
const stat = path => fs.lstatSync(path, { bigint: true })
const hashOf = path => {
  const hash = createHash('sha256'), chunk = Buffer.alloc(1 << 20), fd = fs.openSync(path, 'r')
  try { for (let n; (n = fs.readSync(fd, chunk)) > 0; ) hash.update(chunk.subarray(0, n)) }
  finally { fs.closeSync(fd) }
  return hash.digest('hex')
}
const entryOf = (path, s, contentOf) => {
  const own = { mode: Number(s.mode), uid: Number(s.uid), gid: Number(s.gid), mtime: Number(s.mtimeNs / 1000000n) }
  if (s.isDirectory()) return { type: 'dir', ...own }
  if (s.isSymbolicLink()) return { type: 'link', ...own, body: fs.readlinkSync(path, 'latin1') }
  if (s.isFile()) return { type: 'file', ...own, body: contentOf(path, s) }
  return { type: 'other', ...own, body: s.ino + ':' + s.rdev }
}
// Every entry of a mount, a directory before what it holds.
const walk = (mount, contentOf) => {
  const except = new Set(mount.except.map(rel => Buffer.from(rel).toString('latin1')))
  const found = new Map()
  const visit = rel => {
    if (except.has(rel)) return
    const path = at(mount, rel), entry = entryOf(path, stat(path), (p, s) => contentOf(p, s, rel))
    found.set(rel, entry)
    if (entry.type !== 'dir') return
    for (const name of fs.readdirSync(path, { encoding: 'buffer' })) visit(rel + '/' + name.toString('latin1'))
  }
  visit('')
  return found
}
const same = (a, b) => a !== undefined && b !== undefined && JSON.stringify(a) === JSON.stringify(b)
const differing = (want, have) =>
  [...new Set([...want.keys(), ...have.keys()])].filter(rel => !same(want.get(rel), have.get(rel)))
const isSqlite = path => {
  let fd
  try { fd = fs.openSync(path, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK) }
  catch (error) { if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return false; throw error }
  try {
    if (!fs.fstatSync(fd).isFile()) return false
    const head = Buffer.alloc(16)
    fs.readSync(fd, head, 0, 16, 0)
    return head.toString('latin1') === 'SQLite format 3\0'
  } finally { fs.closeSync(fd) }
}

const snapshot = () => {
  let blobs = 0
  const kept = mounts.map(mount => {
    const blobOf = {}
    const entries = walk(mount, (path, before, rel) => {
      const blob = store + '/' + blobs++
      fs.copyFileSync(path, blob, fs.constants.COPYFILE_FICLONE)
      const after = stat(path)
      if (after.ctimeNs !== before.ctimeNs || after.size !== before.size)
        throw new Error('a file changed while it was copied: ' + mount.live + rel)
      blobOf[rel] = blob
      return hashOf(blob)
    })
    return { entries: [...entries], blobOf }
  })
  fs.writeFileSync(MANIFEST + '.partial', JSON.stringify(kept))
  fs.renameSync(MANIFEST + '.partial', MANIFEST)
}

const resetMount = (mount, { entries, blobOf }) => {
  const want = new Map(entries), have = walk(mount, hashOf), changed = differing(want, have)
  if (changed.length === 0) return
  for (const rel of changed) {
    if (want.get(rel)?.type !== 'file' && have.get(rel)?.type !== 'file') continue
    const owner = rel.replace(/-(?:wal|shm|journal)$/, '')
    if (isSqlite(at(mount, rel)) || isSqlite(at(mount, owner)) || (blobOf[rel] && isSqlite(blobOf[rel])))
      throw new Error('a SQLite file changed: ' + mount.live + rel)
  }
  for (const [rel, entry] of [...have].reverse()) {
    if (want.get(rel)?.type === entry.type) continue
    if (entry.type === 'dir') fs.rmdirSync(at(mount, rel))
    else fs.unlinkSync(at(mount, rel))
    have.delete(rel)
  }
  for (const [rel, entry] of want) {
    const path = at(mount, rel), now = have.get(rel)
    if (now !== undefined && now.body === entry.body) continue
    if (entry.type === 'dir') fs.mkdirSync(path)
    else if (entry.type === 'link') {
      if (now !== undefined) fs.unlinkSync(path)
      fs.symlinkSync(Buffer.from(entry.body, 'latin1'), path)
    } else if (entry.type === 'file') {
      if (now !== undefined) fs.chmodSync(path, (now.mode & 0o7777) | 0o600)
      fs.copyFileSync(blobOf[rel], path, fs.constants.COPYFILE_FICLONE)
    } else throw new Error('a special file changed: ' + mount.live + rel)
  }
  // What a directory holds comes before the directory itself, whose mtime every change above moved.
  for (const [rel, entry] of [...want].reverse()) {
    const path = at(mount, rel), s = stat(path)
    if (entry.type !== 'link' && Number(s.mode) !== entry.mode) fs.chmodSync(path, entry.mode & 0o7777)
    if (Number(s.mtimeNs / 1000000n) === entry.mtime) continue
    const seconds = (entry.mtime + 0.5) / 1000
    fs.lutimesSync(path, seconds, seconds)
  }
  const left = differing(want, walk(mount, hashOf))
  if (left.length > 0) throw new Error(left.length + ' path(s) still differ under ' + mount.live)
}

let answer = { kind: 'done' }
try {
  if (mode === 'snapshot') snapshot()
  else {
    const kept = JSON.parse(fs.readFileSync(MANIFEST, 'utf8'))
    mounts.forEach((mount, i) => resetMount(mount, kept[i]))
  }
} catch (error) { answer = { kind: 'refused', reason: String(error && error.message) } }
console.log(JSON.stringify(answer))
`
