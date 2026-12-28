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
import { existsSync, lstatSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { createHash } from 'node:crypto'
import { join, relative, resolve } from 'node:path'
import { peekJob } from './background-job.mjs'
import { writeFileDurable } from './durable-write.mjs'
import { readyServices } from './lab-boot.mjs'
import { generatedEmulateFiles } from './lab-emulate-layer.mjs'
import { labProjectName } from './lab-engine.mjs'
import { readLabRecord } from './lab-record.mjs'
import { readManifestObject } from './lab-repo-config.mjs'
import { savedLabEntry, saveLabEntry } from './lab-state.mjs'
import { serviceStates } from './lab-up-failure.mjs'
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

/** What changes when the file is written, replaced or given other rights. @param {string} path */
function stampOf(path) {
  const { ino, size, mode, mtimeNs, ctimeNs } = lstatSync(path, { bigint: true })
  return [ino, size, mode, mtimeNs, ctimeNs].join(' ')
}

/** A hash over every file of the app folder. @param {string} repo */
function filesHash(repo) {
  const hash = createHash('sha256')
  const skipped = kovoWrites()
  /** @param {string} at */
  const visit = at => {
    const entries = readdirSync(join(repo, at), { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))
    for (const entry of entries) {
      const rel = at === '' ? entry.name : `${at}/${entry.name}`
      if (NOT_THE_APP.has(entry.name) || skipped.has(rel)) continue
      try {
        if (entry.isDirectory()) visit(rel)
        else hash.update(`${rel}\0${stampOf(join(repo, rel))}\0`)
      } catch (error) {
        // Gone meanwhile, or a folder only the lab's containers may read: that is what Kovo can say about it.
        if (typeof (/** @type {any} */ (error).code) !== 'string') throw error
        hash.update(`${rel}\0${/** @type {any} */ (error).code}\0`)
      }
    }
  }
  visit('')
  return hash.digest('hex')
}

/**
 * What a start of this lab is made of now. Call it once Kovo's own writes to `.kovo/` are done, before the engine reads the files.
 * @param {{ installSource?: typeof installSource }} ctx @param {BootTask} task @returns {MadeOf}
 */
export function labMadeOf(ctx, { repo, composeFile }) {
  const manifest = readManifestObject(repo)
  const { buildHosts = null, ...rest } = manifest.kind === 'object' ? manifest.value : { invalid: manifest.reason }
  return {
    kovo: JSON.stringify([CLI_VERSION, (ctx.installSource ?? installSource)()]),
    composeFile: relative(repo, resolve(repo, composeFile)),
    files: filesHash(repo),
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
  const services = readyServices(await serviceStates((args, options) => engine.compose([...restore.args, ...args], options)))
  const isHealthy = name => services.some(s => s.name === name && s.healthy)
  if (services.length === 0 || !standing.result.services.every(s => !s.healthy || isHealthy(s.name))) return null
  if ((await deps.labLive(ctx, engine, home, repo, deadline)).kind !== 'live') return null
  if (chosen) saveLabEntry(home, project, entry)
  return { ...standing.result, services }
}
