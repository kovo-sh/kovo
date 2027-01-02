// The files a lab is made of, as they are on this computer: `kovo lab boot` sees by them whether anything changed since the last
// start (`lab-standing.mjs`), and which services have to start again because a file they mount did (`lab-mounted-files.mjs`).
//
// Files are compared by what changes when one is written, not by their content, and no change is guessed to be harmless: at
// worst the lab starts once more. The files count as they are right before the engine gets them, so an edit made while the lab
// starts is a change too.
//
// A link counts as itself and as what it leads to, since a start follows it. A folder outside the app is not walked: a start
// reads only the files there that the lab file names, so those count, and the folder can be as large as a whole home folder.
import { createHash } from 'node:crypto'
import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { generatedEmulateFiles } from './lab-emulate-layer.mjs'
import { pathWithin } from './path-containment.mjs'

/** @typedef {[name: string, state: string][]} AppFiles `name`: its path in the app folder, `/` between folders; a link has two rows */

/** Never part of a lab: git's own files, and packages that are installed again from the files that name them. */
export const NOT_THE_APP = new Set(['.git', 'node_modules'])
const MANIFEST = '.kovo/lab.json'
/** What Kovo writes at other times than a start; its own build files change only with its version. */
const kovoWrites = () => new Set([MANIFEST, '.kovo/.gitignore', '.kovo/runs', ...generatedEmulateFiles()])

/** What changes when the file is written, replaced or given other rights. @param {import('node:fs').BigIntStats} stats */
const stampOf = ({ ino, size, mode, mtimeNs, ctimeNs }) => [ino, size, mode, mtimeNs, ctimeNs].join(' ')

/** The code of a file system error, which is then all that Kovo can say about a path. @param {any} error */
function codeOf(error) {
  if (typeof error?.code !== 'string') throw error
  return /** @type {string} */ (error.code)
}

/**
 * Where a path leads with every link followed. `nowhere`: a link that is broken or leads back to itself, or a path that is not there.
 * @param {string} path
 * @returns {{ kind: 'there', real: string, stats: import('node:fs').BigIntStats } | { kind: 'nowhere', code: string }}
 */
function follow(path) {
  try {
    const real = realpathSync(path)
    return { kind: 'there', real, stats: statSync(real, { bigint: true }) }
  } catch (error) {
    return { kind: 'nowhere', code: codeOf(error) }
  }
}

/** Every value in a YAML text that can be a path, and some that are none. @param {string} text */
const yamlValues = text => new Set(text.split(/:\s|-\s|\s#|[\n"'[\]{},]/).map(value => value.trim()).filter(Boolean))

/**
 * The files outside the app that the lab file names, or a file it includes: through a link out of the app, a start reads these.
 * @param {string} root the app folder, links followed @param {string} composeFile host path @returns {[string, string][]}
 */
function namedOutside(root, composeFile) {
  /** @type {[string, string][]} */
  const found = []
  // A set visits what is added to it meanwhile.
  const paths = new Set([composeFile])
  for (const path of paths) {
    const at = follow(path)
    if (at.kind === 'nowhere' || !at.stats.isFile()) continue
    if (!pathWithin(root, at.real, process.platform)) found.push([path, `${at.real} ${stampOf(at.stats)}`])
    if (path !== composeFile && !/\.ya?ml$/.test(path)) continue
    try {
      const names = [...yamlValues(readFileSync(at.real, 'utf8'))].filter(name => !isAbsolute(name))
      for (const name of names) paths.add(resolve(dirname(path), name))
    } catch (error) {
      found.push([path, codeOf(error)])
    }
  }
  return found
}

/** @param {AppFiles} files */
export function filesHash(files) {
  const hash = createHash('sha256')
  for (const [name, state] of files) hash.update(`${name}\0${state}\0`)
  return hash.digest('hex')
}

/**
 * Every file of the app folder, and what its links lead to. @param {string} repo @param {string} composeFile host path
 * @returns {AppFiles}
 */
export function appFiles(repo, composeFile) {
  /** @type {AppFiles} */
  const files = []
  /** @param {string} name @param {string} state */
  const count = (name, state) => void files.push([name, state])
  const root = realpathSync(repo)
  const labLink = join(root, '.kovo')
  const lab = follow(labLink)
  const labDir = lab.kind === 'there' ? lab.real : labLink
  const skipped = new Set([...kovoWrites()].map(rel => join(labDir, relative('.kovo', rel))))
  const visited = new Set()

  /** What a link leads to, unless that is counted where it lies. @param {string} path @param {string} name */
  const visitTarget = (path, name) => {
    const to = follow(path)
    if (to.kind === 'nowhere') return count(name, to.code)
    count(name, to.real)
    if ([...skipped].some(own => to.real === own || to.real.startsWith(own + sep))) return
    if (to.stats.isFile()) return count(name, stampOf(to.stats))
    if (!to.stats.isDirectory()) return
    const inApp = pathWithin(root, to.real, process.platform)
    const walkedAnyway = inApp && !relative(root, to.real).split(sep).some(part => NOT_THE_APP.has(part))
    if (!walkedAnyway && (inApp || path === labLink)) visit(to.real, name)
  }
  /** @param {string} dir links followed @param {string} at its name in the app */
  const visit = (dir, at) => {
    if (visited.has(dir)) return
    visited.add(dir)
    const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))
    for (const entry of entries) {
      const path = join(dir, entry.name)
      const name = at === '' ? entry.name : `${at}/${entry.name}`
      if (NOT_THE_APP.has(entry.name) || skipped.has(path)) continue
      try {
        if (entry.isDirectory()) visit(path, name)
        else {
          count(name, stampOf(lstatSync(path, { bigint: true })))
          if (entry.isSymbolicLink()) visitTarget(path, name)
        }
      } catch (error) {
        // Gone meanwhile, or a folder only the lab's containers may read.
        count(name, codeOf(error))
      }
    }
  }
  visit(root, '')
  for (const [name, state] of namedOutside(root, composeFile)) count(name, state)
  return files
}
