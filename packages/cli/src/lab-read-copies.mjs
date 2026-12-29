// Copies of the files that Compose reads for the lab, in the Kovo home, where nothing of the lab can write. Each file of the app is
// opened once, and the opened file itself is judged. What was read from it is what Compose gets, whatever becomes of its path.
import { randomUUID } from 'node:crypto'
import { closeSync, constants, fstatSync, mkdirSync, openSync, readFileSync, realpathSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, posix, relative, resolve, win32 } from 'node:path'
import { heldFolder } from './lab-held-files.mjs'
import { canonicalPath, containment, pathWithin } from './path-containment.mjs'

/**
 * Where an open file is; null when it is not (or no longer) at `path`. Linux says it of the open file itself.
 * @param {number} fd @param {string} border @param {string} path
 */
function placeOf(fd, border, path) {
  if (process.platform === 'linux') return realpathOfOpen(fd)
  const at = containment(border, path, process.platform)
  if (at.kind !== 'inside') return null
  const [open, there] = [fstatSync(fd, { bigint: true }), statSync(at.real, { bigint: true, throwIfNoEntry: false })]
  return there !== undefined && open.dev === there.dev && open.ino === there.ino ? at.real : null
}

/** @param {number} fd @returns {string | null} null: it has no place any more */
function realpathOfOpen(fd) {
  try {
    return realpathSync.native(`/proc/self/fd/${fd}`)
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}

/**
 * Open a file, judge the opened one, and read it. A pipe that takes the place of a file is not waited for.
 * @param {string} border @param {string} path
 * @returns {{ kind: 'read', bytes: Buffer } | { kind: 'no_file' } | { kind: 'elsewhere' }} `elsewhere`: what was opened is not in `border`
 */
export function readOpened(border, path) {
  let fd
  try {
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0))
  } catch (error) {
    // `EISDIR`: Windows opens no folder. Compose says itself which file it may not read.
    if (['ENOENT', 'ENOTDIR', 'EISDIR', 'ENXIO', 'EACCES', 'EPERM'].includes(error?.code)) return { kind: 'no_file' }
    throw error
  }
  try {
    const [real, place] = [canonicalPath(border), placeOf(fd, border, path)]
    if (real.kind !== 'resolved' || place === null || !pathWithin(real.path, place, process.platform)) return { kind: 'elsewhere' }
    return fstatSync(fd).isFile() ? { kind: 'read', bytes: readFileSync(fd) } : { kind: 'no_file' }
  } finally {
    closeSync(fd)
  }
}

/** A path that says the same in every kind of YAML text and in an env file. */
const PLAIN_PATH = /^\/[\w./-]+$/

/**
 * A new folder for copies in the one of this start, which goes with its end. It has the files as the app's repository has them.
 * @param {{ home: string, project: string, repo: string, border: string, root: string }} lab `root`: the app's folder as the engine sees it
 */
export function copyFolder({ home, project, repo, border, root }) {
  const name = `read-${randomUUID()}`
  const folder = join(heldFolder(home, project), name)
  const app = relative(realpathSync.native(border), realpathSync.native(repo))
  const at = (/** @type {string} */ path) => join(folder, app, relative(repo, path))
  const api = /^[A-Za-z]:[\\/]/.test(root) ? win32 : posix
  // Compose writes each `$` of a path twice.
  const doubled = (/** @type {string} */ path) => path.replaceAll('$', '$$$$')
  const appCopy = at(repo)
  const appInCopy = api.join(api.sep, doubled(app.split(/[\\/]/).join(api.sep)))
  /** A path that Compose made from the place of a copy, as it is in the app. @param {any} value @returns {any} */
  const inApp = value => {
    if (Array.isArray(value)) return value.map(inApp)
    if (value !== null && typeof value === 'object')
      return Object.fromEntries(Object.entries(value).map(([key, one]) => [inApp(key), inApp(one)]))
    if (typeof value !== 'string') return value
    // The exact reverse of `standIn`: the path can be anywhere in a text, and more than once.
    const back = value.replaceAll(appCopy, () => doubled(root))
    const start = back.indexOf(name)
    return start === -1 ? back : api.join(doubled(root), api.relative(appInCopy, back.slice(start + name.length) || api.sep))
  }
  /** @type {string[]} */
  const files = []
  return {
    at,
    inApp,
    gives: { folder, files },
    /** Whether the folder can have a file: a path that only a link keeps in the repository has no place in it. @param {string} path */
    has: path => pathWithin(folder, resolve(at(path)), process.platform),
    /** @param {string} path @param {Buffer} bytes */
    put: (path, bytes) => {
      const copy = at(path)
      mkdirSync(dirname(copy), { recursive: true, mode: 0o700 })
      writeFileSync(copy, bytes, { mode: 0o600 })
      files.push(copy)
    },
    /**
     * Let the copies stand in for files that are named by an absolute path in the app: in each copy, the app's folder becomes its copy.
     * @returns {boolean} false: the path of the copy has a character that could mean something else in YAML or in an env file
     */
    standIn: () => {
      if (!PLAIN_PATH.test(appCopy)) return false
      for (const copy of files) writeFileSync(copy, readFileSync(copy, 'utf8').replaceAll(repo, () => appCopy))
      return true
    },
  }
}
