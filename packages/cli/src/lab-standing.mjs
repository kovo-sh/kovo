// A lab that stands as its last start left it. `kovo lab boot` is also how an agent follows a start, so one call too many must
// not start a healthy lab again. A start that ends ready keeps what the lab was made of and what it answered
// (`<kovoHome>/labs/<project>.standing.json`); the next call gives that answer again when
//
//   made of   nothing changed since: the files of the app folder with `.kovo/` in it, the options and the Kovo version
//   runs      every container is as healthy as it was then, and the app and each helper of Kovo's answer, asked at that moment and
//             never taken from the record
import { existsSync, readFileSync } from 'node:fs'
import { relative, resolve } from 'node:path'
import { peekJob } from './background-job.mjs'
import { writeFileDurable } from './durable-write.mjs'
import { appFiles, filesHash } from './lab-app-files.mjs'
import { readyServices } from './lab-boot.mjs'
import { forgottenUsersNow, withoutForgottenUsers } from './lab-clerk-events.mjs'
import { readOverride } from './lab-egress.mjs'
import { labProjectName } from './lab-engine.mjs'
import { recordedLab } from './lab-own-names.mjs'
import { readLabRecord } from './lab-record.mjs'
import { labCompose, readManifestObject } from './lab-repo-config.mjs'
import { PROJECT_CHANGED } from './lab-register.mjs'
import { savedLabEntry, saveLabEntry, standingFile } from './lab-state.mjs'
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
    files: filesHash(appFiles(repo, labFile)),
    manifest: JSON.stringify(rest),
    buildHosts: JSON.stringify(buildHosts),
  }
}

/** @param {string} home @param {string} project */
const entryNow = (home, project) => JSON.stringify(savedLabEntry(home, project))

/** Keep a start that ended ready. @param {string} home @param {string} repo @param {MadeOf} madeOf @param {ReadyLab} result */
export function recordStanding(home, repo, madeOf, result) {
  const project = labProjectName(repo)
  const { buildHosts } = result
  const hosts = buildHosts.kind === 'learned' ? JSON.stringify(buildHosts.hosts) : madeOf.buildHosts
  // The start itself said that the project is another one.
  const warnings = withoutForgottenUsers(result.warnings).filter(({ code }) => code !== PROJECT_CHANGED)
  const kept = { ...result, warnings }
  /** @type {Standing} */
  const standing = { madeOf: { ...madeOf, buildHosts: hosts }, entry: entryNow(home, project), result: kept }
  writeFileDurable(standingFile(home, project), `${JSON.stringify(standing)}\n`, 0o600)
}

/**
 * Whether every helper of Kovo's answers its own health check now. Docker asks one that runs every 10 s and calls it unhealthy after the
 * third failure (`HELPER_HEALTH_TIMING`), so one that hangs is still `healthy` there for about 30 s.
 * @param {import('./lab-network.mjs').LabEngine} engine @param {string} override the lab record's
 * @param {Awaited<ReturnType<typeof serviceStates>>} states @param {number} timeoutMs what is left of the command's time
 */
async function helpersAnswer(engine, override, states, timeoutMs) {
  const { services } = readOverride(override)
  const asked = states.flatMap(({ service, name }) => {
    const check = services[service]?.healthcheck
    return check === undefined ? [] : [engine.docker(['exec', name, ...check.test.slice(1)], { timeoutMs })]
  })
  return (await Promise.all(asked)).every(said => said.code === 0)
}

/**
 * The answer of the last start, when the lab stands as that start left it; null when the lab has to be started.
 * @param {import('./setup-jobs.mjs').JobCtx} ctx @param {string} home @param {BootTask} task
 * @param {import('./setup-jobs.mjs').JobDeps} deps @param {number} deadline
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
  const states = await serviceStates(labCompose(engine, recordedLab(repo, { origin: record.origin, restore })))
  const services = readyServices(states)
  const isHealthy = name => services.some(s => s.name === name && s.healthy)
  if (services.length === 0 || !standing.result.services.every(s => !s.healthy || isHealthy(s.name))) return null
  if ((await deps.labLive(ctx, engine, home, repo, deadline)).kind !== 'live') return null
  if (!(await helpersAnswer(engine, restore.override, states, Math.max(1, deadline - ctx.now())))) return null
  if (chosen) saveLabEntry(home, project, entry)
  // Asked now, like the containers: the app may have been told of its users since.
  const forgotten = await forgottenUsersNow(ctx, home, repo, deps.labRpc(ctx, home, deps))
  return { ...standing.result, services, warnings: [...standing.result.warnings, ...forgotten] }
}
