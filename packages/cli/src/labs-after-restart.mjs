// @ts-check
// After a restart of the computer, or of Docker alone, Docker starts the containers of a lab that have a restart policy. What Kovo adds to
// each lab has none on purpose, because a lab must not run before Kovo has looked at its folder: so the lab runs by halves, and its calls
// to the stand-ins and to the allowed hosts fail. A lab without any policy is off as a whole.
//
//   every start of Kovo   notes each lab that ran before as one that has to come back, and `startStoppedLabs` (`setup-jobs.mjs`) restores
//                         those, one after the other. One that Kovo may not start stops, when Docker started a part of it
//                         ({@link settleRestarted})
//   after each restore    a lab that did not come back whole stops ({@link stopHalfLab}), and when the memory was not enough for one, the
//                         labs still waiting stay off ({@link leaveOthersOff})
//   until then            `kovo status` and `kovo doctor` name a lab that runs by halves ({@link halfLabs})
//
// What Docker reports decides, and nothing else says that there was a restart: a lab that somebody stopped with `docker stop` looks the same
// as one that a shutdown ended.
import { publishJob, readJob, runningJobs, takeJob } from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { labProjectName } from './lab-engine.mjs'
import {
  clearStoppedByDown, hasNoStartRecord, heldRestarts, isKeptByUninstall, isOwnFolder, isStoppedByDown, isStoppedByUser, markComesBack,
} from './lab-folders.mjs'
import { labJobOf } from './lab-held-files.mjs'
import { labRunning } from './lab-helpers.mjs'
import { tellLabNews } from './lab-news.mjs'
import { readLabRecord, recordedLabs } from './lab-record.mjs'
import { labFileOf, namedLabBoot } from './lab-state.mjs'
import { isOn, labContainers, labFolder, runningLabJobs, startsOnlyThroughKovo, stopAndHold } from './lab-stop.mjs'
import { reasonOf, stopCommand } from './nested-labs.mjs'
import { appRepo } from './setup-job-poll.mjs'
import { loadSetupState } from './setup-state.mjs'
import { assertNever, CliError, isQuestion } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string, labNews: import('./lab-news.mjs').LabNews[] }} Ctx
 * @typedef {{ kind: 'half', off: string[] } | { kind: 'off' } | { kind: 'nothing_to_do' } | { kind: 'unknown', reason: string }} Stand
 *   `half`: something of the lab runs, and these helpers of Kovo's do not; `off`: nothing of it runs, and nobody holds it;
 *   `nothing_to_do`: it is whole, its app ended by itself, Kovo holds it, or Docker has nothing of it
 */

/**
 * Setup's own app, and the apps whose labs it still has to stop, as folders; none from a damaged setup file, which setup itself reports.
 * @param {Pick<Ctx, 'now'>} ctx @param {string} home @returns {{ app: string | null, left: string[] }}
 */
export function setupLabs(ctx, home) {
  try {
    const state = loadSetupState(home, ctx.now())
    return { app: appRepo(state), left: state.leftLabs ?? [] }
  } catch (error) {
    if (error instanceof CliError) return { app: null, left: [] }
    throw error
  }
}

/** The labs that Kovo knows how to start, but for the one of `skip`. @param {string} home @param {string | null} skip its app folder */
const startedLabs = (home, skip) =>
  recordedLabs(home).filter(project => !project.includes('.') && (skip === null || project !== labProjectName(skip)))

/**
 * @param {Pick<LabEngine, 'docker'>} engine @param {string} home @param {string} project
 * @returns {Promise<Exclude<Stand, { kind: 'off' }> | { kind: 'none_runs' }>}
 */
async function runsOf(engine, home, project) {
  const restore = readLabRecord(home, project)?.restore ?? null
  // Nobody wrote down what the lab is made of.
  if (restore === null) return { kind: 'nothing_to_do' }
  const running = await labRunning(engine, project, restore)
  switch (running.kind) {
    case 'whole':
      return { kind: 'nothing_to_do' }
    case 'part_off':
      return { kind: 'half', off: running.off }
    case 'app_off':
      if (running.ids.length === 0) return { kind: 'none_runs' }
      return running.off.length === 0 ? { kind: 'nothing_to_do' } : { kind: 'half', off: running.off }
    case 'unknown':
      return running
    default:
      return assertNever(running, 'what runs of a lab')
  }
}

/** @param {Pick<LabEngine, 'docker'>} engine @param {string} home @param {string} project @returns {Promise<Stand>} */
async function standOf(engine, home, project) {
  try {
    const runs = await runsOf(engine, home, project)
    if (runs.kind !== 'none_runs') return runs
    const containers = await labContainers(engine, project)
    const policies = heldRestarts(home, project)
    const isHeld = containers.some(one => startsOnlyThroughKovo(one) || Object.hasOwn(policies, one.id))
    // One that has started since the first look is on its way.
    return containers.length === 0 || isHeld || containers.some(isOn) ? { kind: 'nothing_to_do' } : { kind: 'off' }
  } catch (error) {
    if (isQuestion(error)) throw error
    return { kind: 'unknown', reason: reasonOf(error) }
  }
}

/** Did the last job of this lab end without the lab? @param {string} home @param {string} project */
function lastStartFailed(home, project) {
  const job = readJob(home, labJobOf(project))
  return job?.kind === 'finished' && job.result.kind !== 'ready'
}

/** @param {Ctx} ctx @param {string | null} repo @param {string} home */
const startText = (ctx, repo, home) =>
  (repo === null ? '`kovo lab boot --json` in its app folder' : `\`${namedLabBoot(ctx, repo, labFileOf(home, repo))}\``)

/** @param {string | null} repo @param {string} project */
const nameOf = (repo, project) => `the lab of ${repo ?? project}`

/**
 * Stop a lab of which a part runs. Kovo starts it again when it is noted as one that has to come back, and nothing else does.
 * @param {Ctx} ctx @param {LabEngine} engine @param {string} home @param {string} project @param {string[]} off
 * @param {string} next how it starts again, for the user; '' when another part of the answer says it
 */
async function stopHalf(ctx, engine, home, project, off, next) {
  const repo = labFolder(ctx, home, project)
  const half = `${nameOf(repo, project)}, which ran without what Kovo runs beside its app (${off.join(', ')})`
  const stop = await stopAndHold(engine, home, project)
  if (stop.kind !== 'failed')
    return tellLabNews(ctx, [{ code: 'lab_stopped', message: `Kovo stopped ${half}. Its data stays.${next}` }])
  const command = repo === null ? '' : ` Run \`${stopCommand(ctx, repo)}\`.`
  const message = `Kovo could not stop for certain ${half}: ${redactText(stop.reason)}.${command}`
  tellLabNews(ctx, [{ code: 'lab_may_start', message }])
}

/**
 * A start of Kovo: each lab that ran before, and does not run whole now, has to come back from here on (`labsComingBack`, which also says
 * of which ones the folder is another one now). Not one that the user stopped or moved on from, and not one whose last start failed: of
 * those nothing stays on. The lab of `chosen` is brought back by the caller, and only stops here when Kovo may not start it.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home
 * @param {{ chosen: string | null, left: string[] }} apps app folders. `left`: those that setup still has to stop
 */
export async function settleRestarted(ctx, engineOf, home, { chosen, left }) {
  for (const project of startedLabs(home, null)) {
    if (runningJobs(home, ctx.now()).includes(labJobOf(project))) continue
    const repo = labFolder(ctx, home, project)
    const isChosen = repo !== null && repo === chosen
    const engine = engineOf()
    const isUsers = isStoppedByUser(home, project) || isKeptByUninstall(home, project) || (repo !== null && left.includes(repo))
    // How the last start of setup's own lab ended, setup tells, and starts it again.
    const staysOff = isUsers || (!isChosen && lastStartFailed(home, project))
    const isOwn = repo !== null && !hasNoStartRecord(home, project) && isOwnFolder(home, project, repo)
    const mayStart = !staysOff && isOwn
    // Or it has to come back already, whatever runs of it.
    if (mayStart && (isChosen || isStoppedByDown(home, project))) continue
    const stand = await standOf(engine, home, project)
    if (stand.kind === 'nothing_to_do') continue
    if (stand.kind === 'unknown') {
      const message = `Kovo could not check whether ${nameOf(repo, project)} runs as a whole: ${redactText(stand.reason)}.`
      tellLabNews(ctx, [{ code: 'lab_may_start', message }])
      continue
    }
    if (!staysOff && repo !== null && !isChosen) markComesBack(home, project, repo)
    if (stand.kind === 'half' && !mayStart)
      await stopHalf(ctx, engine, home, project, stand.off, staysOff || repo === null ? ` ${startText(ctx, repo, home)} starts it.` : '')
  }
}

/**
 * A restore did not end ready: what runs of its lab by halves stops, and of a lab that is not setup's own anything does that is not whole,
 * or that the memory was not enough for. Setup's own app that runs whole goes on, so that one can look at it.
 * @param {Ctx} ctx @param {LabEngine} engine @param {string} home @param {string} repo
 * @param {{ isChosen: boolean, isOutOfMemory: boolean }} how
 */
export async function stopHalfLab(ctx, engine, home, repo, { isChosen, isOutOfMemory }) {
  const project = labProjectName(repo)
  const stand = await standOf(engine, home, project)
  if (stand.kind === 'half') return stopHalf(ctx, engine, home, project, stand.off, '')
  // Nothing of it starts with Docker any more.
  if (!isChosen && (isOutOfMemory || stand.kind === 'off')) await stopAndHold(engine, home, project)
}

/**
 * The sandbox had not enough memory for the lab of `full`, so there is none for these either. Each ends like a restore that failed: it
 * stays off, and `kovo status` and `kovo setup` name it with the command that starts it (`labsLeftOffWarnings`).
 * @param {Ctx} ctx @param {LabEngine} engine @param {string} home @param {string} full @param {string[]} repos
 */
export async function leaveOthersOff(ctx, engine, home, full, repos) {
  const reason = `the sandbox ran out of memory when Kovo started the lab of ${full}, so Kovo did not start this one.`
  for (const repo of repos) {
    const [project, startedAt] = [labProjectName(repo), ctx.now()]
    /** @type {import('./setup-jobs.mjs').JobTask} */
    const task = { kind: 'lab_restore', repo, sameApp: null }
    // Somebody else starts it, or has still to read how its last start ended.
    if (!takeJob(home, labJobOf(project), task, startedAt)) continue
    const stop = await stopAndHold(engine, home, project)
    const open = stop.kind === 'failed' ? ` Kovo could not stop for certain what runs of it: ${redactText(stop.reason)}.` : ''
    const record = readJob(home, labJobOf(project))
    if (record === null) continue
    const { schema, pid, identity } = record
    const result = { kind: /** @type {const} */ ('error'), reason: `${reason}${open}`, fixes: [] }
    publishJob(home, labJobOf(project), { schema, pid, identity, task, startedAt, kind: 'finished', result, finishedAt: ctx.now() })
    clearStoppedByDown(home, project)
  }
}

/**
 * The labs that run without the helpers Kovo adds to them, with the command that starts each as a whole. Not one that a restore at work
 * comes to. It changes nothing.
 * @param {Ctx} ctx @param {() => Pick<LabEngine, 'docker'>} engineOf @param {string} home
 * @param {string | null} skip the app folder of the lab of which the answer speaks itself
 * @returns {Promise<{ what: string, next: string }[]>}
 */
export async function halfLabs(ctx, engineOf, home, skip) {
  const jobs = runningLabJobs(home, ctx.now())
  const isRestoring = jobs.some(name => readJob(home, name)?.task.kind === 'lab_restore')
  const waits = (/** @type {string} */ project) => jobs.includes(labJobOf(project)) || (isRestoring && isStoppedByDown(home, project))
  const found = await Promise.all(startedLabs(home, skip).filter(project => !waits(project)).map(async project => {
    const stand = await standOf(engineOf(), home, project)
    if (stand.kind !== 'half') return []
    const repo = labFolder(ctx, home, project)
    const what = `${nameOf(repo, project)} runs without ${stand.off.join(', ')}, which Kovo runs beside its app (for example since a ` +
      'restart of the computer). Its calls to stand-ins and to allowed hosts fail'
    return [{ what, next: `${startText(ctx, repo, home)} starts it as a whole.` }]
  }))
  return found.flat()
}
