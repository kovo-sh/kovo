// A lab that stands as its last start left it. `kovo lab boot` is also how an agent follows a start, so one call too many must
// not start a healthy lab again. A start that ends ready keeps what the lab was made of and what it answered
// (`<kovoHome>/labs/<project>.standing.json`); the next call gives that answer again when
//
//   made of   nothing changed since: the files of the app folder with `.kovo/` in it, the options and the Kovo version
//   runs      every container is as healthy as it was then, and the app and each helper of Kovo's answer, asked at that moment and
//             never taken from the record
//
// The answer of a boot that ended while nobody waited for it is held to the same: `filesSince` says whether the files of the app are
// still those that this start had read.
import { existsSync, readFileSync } from 'node:fs'
import { relative, resolve } from 'node:path'
import { peekJob, readJob } from './background-job.mjs'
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
import { dropOutdatedReady, labJobName } from './setup-job-poll.mjs'
import { CLI_VERSION, installSource } from './version.mjs'

/**
 * @typedef {Extract<import('./setup-jobs.mjs').LabJobResult, { kind: 'ready' }>} ReadyLab
 * @typedef {Extract<import('./setup-jobs.mjs').JobTask, { kind: 'lab_boot' }>} BootTask
 * @typedef {{ kovo: string, composeFile: string, files: string, manifest: string, buildHosts: string }} MadeOf `files`: a hash;
 *   `manifest`, `buildHosts`: `.kovo/lab.json`, whose build hosts Kovo itself adds while a start runs
 * @typedef {import('./lab-app-files.mjs').AppFiles} AppFiles
 * @typedef {{ names: string[], others: string }} Meanwhile the app files that changed while the start ran, written by somebody or by the
 *   lab itself, and the hash of all others
 * @typedef {{ madeOf: MadeOf, entry: string, result: ReadyLab, meanwhile?: Meanwhile }} Standing `entry`: the saved choice of service
 *   and port
 * @typedef {'same' | 'changed_meanwhile' | 'changed_since' | 'not_known'} FilesSince `changed_meanwhile`: only files that changed while
 *   the start ran are others now; `not_known`: no start wrote down what it had read
 */

/** The app files of a lab as they are now. @param {Pick<BootTask, 'repo' | 'composeFile'>} task */
export const labFilesNow = ({ repo, composeFile }) => appFiles(repo, resolve(repo, composeFile))

/**
 * What a start of this lab is made of now. Call it once Kovo's own writes to `.kovo/` are done, before the engine reads the files.
 * @param {{ installSource?: typeof installSource }} ctx @param {Pick<BootTask, 'repo' | 'composeFile'>} task @param {AppFiles} files
 * @returns {MadeOf}
 */
export function labMadeOf(ctx, { repo, composeFile }, files) {
  const manifest = readManifestObject(repo)
  const { buildHosts = null, ...rest } = manifest.kind === 'object' ? manifest.value : { invalid: manifest.reason }
  return {
    kovo: JSON.stringify([CLI_VERSION, (ctx.installSource ?? installSource)()]),
    composeFile: relative(repo, resolve(repo, composeFile)),
    files: filesHash(files),
    manifest: JSON.stringify(rest),
    buildHosts: JSON.stringify(buildHosts),
  }
}

/** What each path is; a link has two rows. @param {AppFiles} files */
function statesOf(files) {
  /** @type {Map<string, string>} */
  const states = new Map()
  for (const [name, state] of files) states.set(name, `${states.get(name) ?? ''}${state}\0`)
  return states
}

/** @param {AppFiles} files @param {string[]} names */
function othersHash(files, names) {
  const left = new Set(names)
  return filesHash(files.filter(([name]) => !left.has(name)))
}

/** @param {AppFiles} before as the start read them @param {AppFiles} after once it has ended @returns {Meanwhile} */
export function changedMeanwhile(before, after) {
  const [then, now] = [statesOf(before), statesOf(after)]
  const names = [...new Set([...then.keys(), ...now.keys()])].filter(name => then.get(name) !== now.get(name))
  return { names, others: othersHash(before, names) }
}

/** @param {string} home @param {string} project */
const entryNow = (home, project) => JSON.stringify(savedLabEntry(home, project))

/**
 * Keep a start that ended ready. @param {string} home @param {string} repo @param {MadeOf} madeOf @param {ReadyLab} result
 * @param {Meanwhile} meanwhile
 */
export function recordStanding(home, repo, madeOf, result, meanwhile) {
  const project = labProjectName(repo)
  const { buildHosts } = result
  const hosts = buildHosts.kind === 'learned' ? JSON.stringify(buildHosts.hosts) : madeOf.buildHosts
  // The start itself said that the project is another one.
  const warnings = withoutForgottenUsers(result.warnings).filter(({ code }) => code !== PROJECT_CHANGED)
  const kept = { ...result, warnings }
  /** @type {Standing} */
  const standing = { madeOf: { ...madeOf, buildHosts: hosts }, entry: entryNow(home, project), result: kept, meanwhile }
  writeFileDurable(standingFile(home, project), `${JSON.stringify(standing)}\n`, 0o600)
}

/**
 * What became of the files that the last start of this lab had read. A lab may write into the app folder all the time, so files that
 * changed while the start ran say nothing about who changed them.
 * @param {{ installSource?: typeof installSource }} ctx @param {string} home @param {string} repo @returns {FilesSince}
 */
export function filesSince(ctx, home, repo) {
  const file = standingFile(home, labProjectName(repo))
  if (!existsSync(file)) return 'not_known'
  if (!existsSync(repo)) return 'changed_since'
  const { madeOf, meanwhile } = /** @type {Standing} */ (JSON.parse(readFileSync(file, 'utf8')))
  const task = { repo, composeFile: madeOf.composeFile }
  const files = labFilesNow(task)
  const now = labMadeOf(ctx, task, files)
  if (JSON.stringify(now) === JSON.stringify(madeOf)) return 'same'
  // Another Kovo made this lab, or its options are others. An older Kovo wrote no `meanwhile`.
  if (JSON.stringify({ ...now, files: madeOf.files }) !== JSON.stringify(madeOf) || meanwhile === undefined) return 'changed_since'
  return othersHash(files, meanwhile.names) === meanwhile.others ? 'changed_meanwhile' : 'changed_since'
}

/** Why the answer of a start that had read other files is not about the app as it is now. */
export const OLDER_FILES = "The app's files changed after this start had read them, so the lab runs the app as it was before."

/**
 * {@link OLDER_FILES} for the answer of a boot that ended ready, else null. @param {Parameters<typeof filesSince>[0]} ctx
 * @param {string} home @param {string} repo
 */
export const olderFiles = (ctx, home, repo) =>
  (['changed_meanwhile', 'changed_since'].includes(filesSince(ctx, home, repo)) ? OLDER_FILES : null)

/**
 * Before the "ready" of a boot that nobody has read is given out: forget it when the lab is made of something else by now, so the caller
 * boots the app as it is. Not when only files changed that changed while that boot ran, too: a lab that writes into the app folder would
 * never get its answer. That one is given, with {@link olderFiles}. A failure stays: whoever wrote the lab file has to learn why.
 * @param {import('./setup-jobs.mjs').JobCtx} ctx @param {string} home @param {string} repo @returns {boolean} whether it is forgotten
 */
export function dropReadyOfOlderFiles(ctx, home, repo) {
  const job = readJob(home, labJobName(repo))
  if (job?.kind !== 'finished' || job.task.kind !== 'lab_boot' || job.result.kind !== 'ready') return false
  if (!['changed_since', 'not_known'].includes(filesSince(ctx, home, repo))) return false
  return dropOutdatedReady(ctx, home, labJobName(repo)) !== null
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
  if (!sameEntry || JSON.stringify(labMadeOf(ctx, task, labFilesNow(task))) !== JSON.stringify(standing.madeOf)) return null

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
