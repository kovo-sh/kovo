// A lab that stands as its last start left it. `kovo lab boot` is also how an agent follows a start, so one call too many must
// not start a healthy lab again. A start that ends ready keeps what the lab was made of and what it answered
// (`<kovoHome>/labs/<project>.standing.json`); the next call gives that answer again when
//
//   made of   nothing changed since: the files of the app folder with `.kovo/` in it, the options and the Kovo version
//   runs      every container is as healthy as it was then, and the app answers Kovo, asked at that moment and never taken
//             from the record
//
// Files are compared by what changes when one is written, not by their content, and no change is guessed to be harmless: at
// worst the lab starts once more. The files count as they are right before the engine gets them, so an edit made while the lab
// starts is a change too.
//
// A link counts as itself and as what it leads to, since a start follows it. A folder outside the app is not walked: a start
// reads only the files there that the lab file names, so those count, and the folder can be as large as a whole home folder.
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, rmSync, statSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { peekJob } from './background-job.mjs'
import { writeFileDurable } from './durable-write.mjs'
import { readyServices } from './lab-boot.mjs'
import { generatedEmulateFiles } from './lab-emulate-layer.mjs'
import { labProjectName } from './lab-engine.mjs'
import { readLabRecord } from './lab-record.mjs'
import { labCompose, readManifestObject } from './lab-repo-config.mjs'
import { savedLabEntry, saveLabEntry } from './lab-state.mjs'
import { serviceStates } from './lab-up-failure.mjs'
import { pathWithin } from './path-containment.mjs'
import { serverOutdated } from './server-pin.mjs'
import { labJobName } from './setup-job-poll.mjs'
import { CLI_VERSION, installSource } from './version.mjs'

/**
 * @typedef {Extract<import('./setup-jobs.mjs').LabJobResult, { kind: 'ready' }>} ReadyLab
 * @typedef {Extract<import('./setup-jobs.mjs').JobTask, { kind: 'lab_boot' }>} BootTask
 * @typedef {{ kovo: string, composeFile: string, files: string, manifest: string, buildHosts: string }} MadeOf `files`: a hash;
 *   `manifest`, `buildHosts`: `.kovo/lab.json`, whose build hosts Kovo itself adds while a start runs
 * @typedef {{ madeOf: MadeOf, entry: string, result: ReadyLab }} Standing `entry`: the saved choice of service and port
 */

/** Never part of a lab: git's own files, and packages that are installed again from the files that name them. */
const NOT_THE_APP = new Set(['.git', 'node_modules'])
const MANIFEST = '.kovo/lab.json'
/** What Kovo writes at other times than a start; its own build files change only with its version. */
const kovoWrites = () => new Set([MANIFEST, '.kovo/.gitignore', '.kovo/runs', ...generatedEmulateFiles()])

/** @param {string} home @param {string} project */
const standingFile = (home, project) => join(home, 'labs', `${project}.standing.json`)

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

/** A hash over every file of the app folder, and what its links lead to. @param {string} repo @param {string} composeFile host path */
function filesHash(repo, composeFile) {
  const hash = createHash('sha256')
  /** @param {string} name @param {string} state */
  const count = (name, state) => hash.update(`${name}\0${state}\0`)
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
  return hash.digest('hex')
}

/**
 * What a start of this lab is made of now. Call it once Kovo's own writes to `.kovo/` are done, before the engine reads the files.
 * @param {{ installSource?: typeof installSource }} ctx @param {BootTask} task @returns {MadeOf}
 */
export function labMadeOf(ctx, { repo, composeFile }) {
  const manifest = readManifestObject(repo)
  const { buildHosts = null, ...rest } = manifest.kind === 'object' ? manifest.value : { invalid: manifest.reason }
  const labFile = resolve(repo, composeFile)
  return {
    kovo: JSON.stringify([CLI_VERSION, (ctx.installSource ?? installSource)()]),
    composeFile: relative(repo, labFile),
    files: filesHash(repo, labFile),
    manifest: JSON.stringify(rest),
    buildHosts: JSON.stringify(buildHosts),
  }
}

/** A start begins: whatever stood before is no answer any more. @param {string} home @param {string} repo */
export const forgetStanding = (home, repo) => rmSync(standingFile(home, labProjectName(repo)), { force: true })

/** @param {string} home @param {string} project */
const entryNow = (home, project) => JSON.stringify(savedLabEntry(home, project))

/** Keep a start that ended ready. @param {string} home @param {string} repo @param {MadeOf} madeOf @param {ReadyLab} result */
export function recordStanding(home, repo, madeOf, result) {
  const project = labProjectName(repo)
  const { buildHosts } = result
  const hosts = buildHosts.kind === 'learned' ? JSON.stringify(buildHosts.hosts) : madeOf.buildHosts
  /** @type {Standing} */
  const standing = { madeOf: { ...madeOf, buildHosts: hosts }, entry: entryNow(home, project), result }
  writeFileDurable(standingFile(home, project), `${JSON.stringify(standing)}\n`, 0o600)
}

/**
 * The answer of the last start, when the lab stands as that start left it; null when the lab has to be started.
 * @param {import('./setup-jobs.mjs').JobCtx} ctx @param {string} home @param {BootTask} task
 * @param {Pick<import('./setup-jobs.mjs').JobDeps, 'labEngine' | 'labLive'>} deps @param {number} deadline
 * @returns {Promise<ReadyLab | null>}
 */
export async function standingLab(ctx, home, task, deps, deadline) {
  const { repo, service, port } = task
  const project = labProjectName(repo)
  const file = standingFile(home, project)
  // A job at work, or an end nobody has read, is what this call is about.
  if (!existsSync(file) || peekJob(home, labJobName(repo), ctx.now()) !== null || serverOutdated(ctx, home)) return null
  const standing = /** @type {Standing} */ (JSON.parse(readFileSync(file, 'utf8')))
  const record = readLabRecord(home, project)
  if (record === null || record.restore === null || record.origin !== standing.result.origin) return null
  const { restore } = record
  const entry = { service: restore.service, port: Number(new URL(record.origin).port || 80) }
  const chosen = service !== null || port !== null
  const sameEntry = chosen
    ? (service ?? entry.service) === entry.service && (port ?? entry.port) === entry.port
    : entryNow(home, project) === standing.entry
  if (!sameEntry || JSON.stringify(labMadeOf(ctx, task)) !== JSON.stringify(standing.madeOf)) return null

  const engine = deps.labEngine(ctx, home)
  const services = readyServices(await serviceStates(labCompose(engine, { repo, project, args: restore.args, env: {} })))
  const isHealthy = name => services.some(s => s.name === name && s.healthy)
  if (services.length === 0 || !standing.result.services.every(s => !s.healthy || isHealthy(s.name))) return null
  if ((await deps.labLive(ctx, engine, home, repo, deadline)).kind !== 'live') return null
  if (chosen) saveLabEntry(home, project, entry)
  return { ...standing.result, services }
}
