// Brings the engine's copy of the app folder up to date in place, so a lab that runs on it keeps its mounted folders and
// what it wrote there. Runs as a throwaway container of the Kovo server image (`src/lab-copy.mjs`) that sees three folders
// and nothing else: a link the lab left in the copy leads nowhere outside it.
//
//   <next>   the app as it is now    <copy>   what the engine reads    <state>   the app's files at the last refresh
//
// Only the app's own changes are applied. A file is replaced when the app's version of it changed since the last refresh
// (or when it is gone), and deleted when the app dropped it and the lab did not write to it. Everything else in the copy is
// the lab's. A copy an older Kovo made has no <state>: the app's files replace the ones that differ, and nothing is deleted.
// The app's files and folders have the owner they have in <next>, as with an engine that reads the app folder itself.
// `fresh` (after `kovo lab down`, when no container is left) starts from an empty copy instead.
import { createHash } from 'node:crypto'
import {
  chmodSync, closeSync, copyFileSync, lchownSync, lstatSync, lutimesSync, mkdirSync, openSync, readdirSync, readFileSync,
  readlinkSync, readSync, renameSync, rmdirSync, rmSync, symlinkSync, writeFileSync,
} from 'node:fs'
import { basename, dirname, join } from 'node:path'

const [mode, next, copy, state] = process.argv.slice(-4)
const seenFile = join(state, 'files.json')
const ownersFile = join(state, 'owners-set')
const piece = Buffer.alloc(1024 * 1024)

/** What is at `path` itself (a link is not followed), or null. */
function at(path) {
  try {
    return lstatSync(path)
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return null
    throw error
  }
}

/** Changes when the file's bytes, its executable bit or the link's target do; null for anything else (a folder, a socket). */
function stampOf(path, stat) {
  if (stat.isSymbolicLink()) return `link ${readlinkSync(path)}`
  if (!stat.isFile()) return null
  const hash = createHash('sha256')
  const fd = openSync(path, 'r')
  try {
    for (let got; (got = readSync(fd, piece, 0, piece.length, null)) > 0; ) hash.update(piece.subarray(0, got))
  } finally {
    closeSync(fd)
  }
  return `${stat.mode & 0o111 ? 'executable' : 'file'} ${hash.digest('hex')}`
}

/** The app's folders (each before what is in it) and its files and links with their stamps. */
function readApp(dir = '', app = { dirs: [], files: new Map() }) {
  for (const { name } of readdirSync(join(next, dir), { withFileTypes: true })) {
    const rel = dir === '' ? name : `${dir}/${name}`
    const stat = lstatSync(join(next, rel))
    if (stat.isDirectory()) {
      app.dirs.push(rel)
      readApp(rel, app)
      continue
    }
    const stamp = stampOf(join(next, rel), stat)
    if (stamp !== null) app.files.set(rel, stamp)
  }
  return app
}

function readSeen() {
  if (at(seenFile) === null) return new Map()
  return new Map(JSON.parse(readFileSync(seenFile, 'utf8')))
}

/** Every folder above `rel` is a real one in the copy, not a link the lab put there. */
function reachable(rel) {
  for (let dir = dirname(rel); dir !== '.'; dir = dirname(dir)) if (!at(join(copy, dir))?.isDirectory()) return false
  return true
}

const clash = (rel, what) =>
  new Error(`The lab wrote "${rel}" in its copy of the app, and the app now has a ${what} of that name. Rename the app's ${what}, or run ` +
    '`kovo lab down --json` to delete all lab data. Then retry.')

function sameOwner(from, to) {
  const { uid, gid } = lstatSync(from)
  lchownSync(to, uid, gid)
}

function makeDir(rel) {
  const target = join(copy, rel)
  const there = at(target)
  if (there?.isDirectory()) return
  if (there !== null) throw clash(rel, 'folder')
  mkdirSync(target)
  sameOwner(join(next, rel), target)
  chmodSync(target, lstatSync(join(next, rel)).mode & 0o7777)
}

/**
 * An older Kovo gave everything it copied to root. Once per copy, and only the owner of what is the app's: what the lab gives to
 * root later stays root's.
 */
function giveFromRoot(app) {
  if (at(ownersFile) !== null) return
  for (const rel of ['', ...app.dirs, ...app.files.keys()]) {
    const { uid, gid } = lstatSync(join(copy, rel))
    if (uid === 0 && gid === 0) sameOwner(join(next, rel), join(copy, rel))
  }
  writeFileSync(ownersFile, '')
}

/** Removes a folder that holds no file. */
function dropEmpty(rel) {
  for (const entry of readdirSync(join(copy, rel), { withFileTypes: true })) {
    if (!entry.isDirectory()) throw clash(rel, 'file')
    dropEmpty(`${rel}/${entry.name}`)
  }
  rmdirSync(join(copy, rel))
}

/** Puts the app's file in place in one step: a reader sees the old one or the new one, never half of it. */
function putFile(rel) {
  const from = join(next, rel)
  const target = join(copy, rel)
  const made = join(dirname(target), `.${basename(rel).slice(0, 64)}.kovo-new`)
  const stat = lstatSync(from)
  rmSync(made, { force: true })
  if (stat.isSymbolicLink()) symlinkSync(readlinkSync(from), made)
  else copyFileSync(from, made)
  sameOwner(from, made)
  if (!stat.isSymbolicLink()) chmodSync(made, stat.mode & 0o7777)
  lutimesSync(made, stat.atime, stat.mtime)
  renameSync(made, target)
}

function merge() {
  if (mode === 'fresh') for (const name of readdirSync(copy)) rmSync(join(copy, name), { recursive: true, force: true })
  const seen = mode === 'fresh' ? new Map() : readSeen()
  const app = readApp()
  // Docker made the folder itself, for root.
  if (readdirSync(copy).length === 0) sameOwner(next, copy)
  for (const [rel, stamp] of seen) {
    if (app.files.has(rel) || !reachable(rel)) continue
    const there = at(join(copy, rel))
    if (there !== null && stampOf(join(copy, rel), there) === stamp) rmSync(join(copy, rel))
  }
  for (const rel of app.dirs) makeDir(rel)
  for (const [rel, stamp] of app.files) {
    const there = at(join(copy, rel))
    if (there !== null && (seen.get(rel) === stamp || stampOf(join(copy, rel), there) === stamp)) continue
    if (there?.isDirectory()) dropEmpty(rel)
    putFile(rel)
  }
  giveFromRoot(app)
  // Last: a refresh that stopped halfway is done again.
  writeFileSync(`${seenFile}.new`, JSON.stringify([...app.files]), { flush: true })
  renameSync(`${seenFile}.new`, seenFile)
}

try {
  merge()
} catch (error) {
  console.error(String(error.message))
  process.exitCode = 1
}
