// @ts-check
// After a restart of the computer, or of Docker alone, Docker starts the containers of a lab that have a restart policy. What Kovo adds to
// each lab has none on purpose, because a lab must not run before Kovo has looked at its folder: so the lab runs by halves, and its calls
// to the stand-ins and to the allowed hosts fail. A lab of which nothing runs is none of this: nobody can tell a shutdown from a
// `docker stop` or from a restart weeks ago, so it stays off, unless it is noted as one that has to come back.
//
//   every start of Kovo   notes each lab that runs by halves as one that has to come back, and `startStoppedLabs` (`setup-jobs.mjs`) lets
//                         each of those wait for its turn. One that Kovo may not start stops ({@link settleRestarted})
//   before each restore   a lab waits until the one before it has started, or failed to ({@link labBefore}): one at a time, so that each
//                         finds the memory that those before it left. That it waits is a note in its own record (`giveTurn`) and no job, as
//                         nothing of it is at work: what somebody does with the lab meanwhile goes first, and ends the wait. One job
//                         starts each at its turn ({@link startInTurn}). A wait can be long, and outlives a restart of the computer: so
//                         whether the lab may start, and whether it runs already, is asked again when its turn comes ({@link takeTurn})
//   after each restore    a lab that did not come back whole stops ({@link stopHalfLab}), and when the memory was not enough for one, the
//                         labs still waiting stay off ({@link leaveOthersOff})
//   until then            `kovo status` and `kovo doctor` name a lab that runs by halves ({@link halfLabs})
import {
  dropCrashed, JOB_POLL_MS, leaveJob, publishJob, readJob, runningJobs, startJob, takeJob, unreadableJob,
} from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { saidOf } from './full-disk.mjs'
import { labProjectName } from './lab-engine.mjs'
import {
  clearStoppedByDown, endTurn, hasNoStartRecord, hasTurn, isKeptByUninstall, isOwnFolder, isStoppedByDown, isStoppedByUser, labsInLine,
  markComesBack, unreadableLab,
} from './lab-folders.mjs'
import { labJobOf, LABS_JOB } from './lab-held-files.mjs'
import { labRunning } from './lab-helpers.mjs'
import { tellLabNews } from './lab-news.mjs'
import { readLabRecord, recordedLabs } from './lab-record.mjs'
import { labFileOf, namedLabBoot } from './lab-state.mjs'
import { labFolder, letStart, runningLabJobs, stopAndHold } from './lab-stop.mjs'
import { inOrder, reasonOf, stopCommand, whyNotNow } from './nested-labs.mjs'
import { appRepo, labJobName } from './setup-job-poll.mjs'
import { appendSetupLog } from './setup-log.mjs'
import { loadSetupState } from './setup-state.mjs'
import { assertNever, CliError, isQuestion } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string, labNews: import('./lab-news.mjs').LabNews[] }} Ctx
 * @typedef {{ kind: 'half', off: string[] } | { kind: 'off' } | { kind: 'whole' } | { kind: 'app_ended' } | { kind: 'not_known' }
 *   | { kind: 'unknown', reason: string }} Stand `half`: something of the lab runs, and these helpers of Kovo's do not; `off`: nothing of
 *   it runs; `app_ended`: all helpers run, and the app ended by itself; `not_known`: nobody wrote down what the lab is made of; `unknown`:
 *   Docker did not say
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

/** @param {Pick<LabEngine, 'docker'>} engine @param {string} home @param {string} project @returns {Promise<Stand>} */
async function standOf(engine, home, project) {
  try {
    const restore = readLabRecord(home, project)?.restore ?? null
    if (restore === null) return { kind: 'not_known' }
    const running = await labRunning(engine, project, restore)
    switch (running.kind) {
      case 'whole':
        return { kind: 'whole' }
      case 'part_off':
        return { kind: 'half', off: running.off }
      case 'app_off':
        if (running.ids.length === 0) return { kind: 'off' }
        return running.off.length === 0 ? { kind: 'app_ended' } : { kind: 'half', off: running.off }
      case 'unknown':
        return running
      default:
        return assertNever(running, 'what runs of a lab')
    }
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
    return tellLabNews(ctx, [
      { code: 'lab_stopped', message: `Kovo stopped ${half}. Its data stays.${next}`, past: `Kovo stopped ${half}, and kept its data.` },
    ])
  const command = repo === null ? '' : ` Run \`${stopCommand(ctx, repo)}\`.`
  const message = `Kovo could not stop for certain ${half}: ${redactText(stop.reason)}.${command}`
  tellLabNews(ctx, [{ code: 'lab_may_start', message }])
}

/**
 * A start of Kovo: each lab that runs by halves has to come back from here on (`labsComingBack`, which also says of which ones the folder
 * is another one now). Not one that the user stopped or moved on from, and not one whose last start failed: of
 * those nothing stays on. The lab of `chosen` is brought back by the caller, and only stops here when Kovo may not start it.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home
 * @param {{ chosen: string | null, left: string[] }} apps app folders. `left`: those that setup still has to stop
 */
export async function settleRestarted(ctx, engineOf, home, { chosen, left }) {
  for (const project of startedLabs(home, null)) {
    if (runningJobs(home, ctx.now()).includes(labJobOf(project))) continue
    // Another user may be starting it: nobody here can say.
    if ((unreadableJob(home, labJobOf(project)) ?? unreadableLab(home, project)) !== null) continue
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
    if (stand.kind === 'unknown') {
      const message = `Kovo could not check whether ${nameOf(repo, project)} runs as a whole: ${redactText(stand.reason)}.`
      tellLabNews(ctx, [{ code: 'lab_may_start', message }])
    }
    if (stand.kind !== 'half') continue
    if (!staysOff && repo !== null && !isChosen) markComesBack(home, project, repo)
    if (!mayStart)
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
 * The app folders of these labs in the order in which they come back: setup's own app first. @param {string | null} app
 * @param {string[]} repos in the order of `inOrder`
 */
export const ownFirst = (app, repos) => [...repos.filter(repo => repo === app), ...repos.filter(repo => repo !== app)]

/**
 * The lab whose start the one of `repo` waits for: setup's own app, or one that is being restored. Setup's own app waits for nobody, and
 * nobody waits for the boot of another app.
 * @param {Ctx} ctx @param {string} home @param {string} repo @returns {string | null} its app folder; null: this one can start
 */
function labBefore(ctx, home, repo) {
  const { app } = setupLabs(ctx, home)
  if (repo === app) return null
  for (const name of runningLabJobs(home, ctx.now())) {
    const task = readJob(home, name)?.task
    if (task?.kind === 'lab_restore' || (task?.kind === 'lab_boot' && task.repo === app)) return task.repo
  }
  return null
}

/**
 * Does this lab run as a whole already, so that there is nothing to start? Docker may start its containers by themselves again then, as
 * after every start. Where Docker does not say, the start that follows meets the same, and tells it.
 * @param {() => LabEngine} engineOf @param {string} home @param {string} project
 */
async function runsAlready(engineOf, home, project) {
  try {
    const engine = engineOf()
    return (await standOf(engine, home, project)).kind === 'whole' && (await letStart(engine, home, project)).kind === 'begun'
  } catch (error) {
    if (error instanceof CliError) return false
    throw error
  }
}

/** One line of the log about the labs that wait. @param {string} home @param {string} what @param {string} reason */
const logTurn = (home, what, reason) => appendSetupLog(home, `lab_turn=${what} reason=${JSON.stringify(reason)}`)

/**
 * The turn of this lab has come, and Kovo may not start it by itself any more, for example because another folder is at its path now. It
 * waits no more, and still has to come back: `kovo status` and the next start of Kovo say why it stays off (`labsComingBack`). What Docker
 * has started of it stops, as with every start of Kovo ({@link settleRestarted}), but not when nobody here can say whose start that was, or
 * somebody has just asked for it.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home @param {string} project
 * @param {NonNullable<ReturnType<typeof whyNotNow>>} why
 */
async function passOver(ctx, engineOf, home, project, { kind, reason }) {
  endTurn(home, project)
  logTurn(home, 'stays_off', reason)
  if (kind === 'unreadable' || runningLabJobs(home, ctx.now()).includes(labJobOf(project))) return
  const stop = await stopAndHold(engineOf(), home, project)
  if (stop.kind === 'failed') logTurn(home, 'may_run', `${project}: ${redactText(stop.reason)}`)
}

/**
 * Start the next lab that waits, if it is its turn. The look at who waits comes before the look at who starts, and a lab waits until its
 * job is recorded: so two that do this at once start one lab. Only now counts whether it may start and whether it runs already, and not how
 * that was when the lab began to wait.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home @param {import('./background-job.mjs').SpawnJob} spawnJob
 * @returns {Promise<'taken' | 'not_yet' | 'nobody_waits'>} `taken`: that one waits no more
 */
export async function takeTurn(ctx, engineOf, home, spawnJob) {
  const [repo] = ownFirst(setupLabs(ctx, home).app, inOrder(home, labsInLine(home).map(lab => lab.repo)))
  if (repo === undefined) return 'nobody_waits'
  if (labBefore(ctx, home, repo) !== null) return 'not_yet'
  const project = labProjectName(repo)
  try {
    const why = whyNotNow(ctx, home, repo)
    if (why !== null) {
      await passOver(ctx, engineOf, home, project, why)
      return 'taken'
    }
    if (await runsAlready(engineOf, home, project)) {
      // Unless somebody has started or stopped it meanwhile.
      if (hasTurn(home, project)) clearStoppedByDown(home, project)
      return 'taken'
    }
    // Docker took its time to answer.
    const isDue = () => hasTurn(home, project) && whyNotNow(ctx, home, repo) === null
    const { kind } = await startJob(ctx, home, labJobOf(project), { kind: 'lab_restore', repo, sameApp: null }, spawnJob, isDue)
    // The next look says why it is not due, if it still waits.
    if (kind === 'busy' || kind === 'not_due') return 'not_yet'
  } catch (error) {
    // The others do not wait for one that cannot be started.
    endTurn(home, project)
    throw error
  }
  endTurn(home, project)
  return 'taken'
}

/** What Node names a file by that it writes before it takes the place of another one: a new name at every try. */
const TRY_NAME = /\.[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/g

/**
 * The background job that starts the labs that wait, each at its turn. It ends once none waits any more. Those that start have jobs of
 * their own, so whatever becomes of one of them, the next one follows. Whatever happens at a look, the next one comes a pause later; and
 * what goes wrong at every look is in the log once.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home @param {number} startedAt of this job
 * @param {import('./background-job.mjs').SpawnJob} spawnJob
 */
export async function startInTurn(ctx, engineOf, home, startedAt, spawnJob) {
  const own = { pid: process.pid, startedAt }
  const nobodyWaits = () => labsInLine(home).length === 0
  let logged = ''
  for (;;) {
    try {
      const turn = await takeTurn(ctx, engineOf, home, spawnJob)
      if (turn === 'nobody_waits' && leaveJob(home, LABS_JOB, own, ctx.now(), nobodyWaits)) return
    } catch (error) {
      const reason = redactText(saidOf(error, () => home), { max: Number.POSITIVE_INFINITY }).replace(TRY_NAME, '')
      if (reason !== logged && logTurn(home, 'error', reason).kind === 'logged') logged = reason
    }
    await ctx.sleep(JOB_POLL_MS)
  }
}

/**
 * The turns have been given: start the first one here, if nobody is before it, and the job for the rest.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home @param {import('./background-job.mjs').SpawnJob} spawnJob
 */
export async function beginTurns(ctx, engineOf, home, spawnJob) {
  await takeTurn(ctx, engineOf, home, spawnJob)
  const isDue = () => labsInLine(home).length > 0
  while (isDue()) {
    dropCrashed(home, LABS_JOB, ctx.now())
    const { kind } = await startJob(ctx, home, LABS_JOB, { kind: 'labs' }, spawnJob, isDue)
    if (kind !== 'busy') return
    await ctx.sleep(JOB_POLL_MS)
  }
}

/**
 * The labs that wait for their turn. Kovo has started nothing of them yet; Docker may have ({@link waitingWarnings}). Not one that Kovo
 * would not start as things are now (`labsComingBack` says why).
 * @typedef {{ kind: 'waits', repo: string, before: string | null } | { kind: 'left', repo: string }} WaitingLab `before`: the lab that it
 *   waits for, as an app folder; `left`: the job that would start it was killed, for example by a restart of the computer
 * @param {Ctx} ctx @param {string} home @returns {WaitingLab[]}
 */
export function waitingLabs(ctx, home) {
  const isAtWork = runningJobs(home, ctx.now()).includes(LABS_JOB)
  const repos = labsInLine(home).map(({ repo }) => repo).filter(repo => whyNotNow(ctx, home, repo) === null)
  return ownFirst(setupLabs(ctx, home).app, inOrder(home, repos))
    .map(repo => (isAtWork ? { kind: 'waits', repo, before: labBefore(ctx, home, repo) } : { kind: 'left', repo }))
}

/** What a lab waits for, as a clause. @param {Extract<WaitingLab, { kind: 'waits' }>} lab */
export const waitsText = ({ before }) =>
  (before === null ? 'it waits for its turn' : `it waits until the lab of ${before} has started`)

/**
 * How a lab that waits stands until its turn: what runs of it, Docker says. Null for one that runs as a whole, which has nothing to wait for.
 * @param {Extract<WaitingLab, { kind: 'waits' }>} lab @param {Stand} stand @returns {string | null}
 */
function untilTurn(lab, stand) {
  const then = `${waitsText(lab)}. Kovo starts it by itself then.`
  const name = `The lab of ${lab.repo}`
  switch (stand.kind) {
    case 'whole':
      return null
    case 'off':
      return `${name} has not started yet: ${then}`
    case 'half':
      return `${name} runs without ${stand.off.join(', ')}, which Kovo runs beside its app, until its turn: ` +
        `${waitsText(lab)}. Kovo starts it as a whole by itself then. Before that, its calls to stand-ins and to allowed hosts fail.`
    case 'app_ended':
      return `${name} runs without its app, which has ended, until its turn: ${then}`
    case 'not_known':
      return `${name} still has to come back: ${then}`
    case 'unknown':
      return `${name} still has to come back: ${then} Docker did not say what runs of it now: ${redactText(stand.reason)}.`
    default:
      return assertNever(stand, 'what runs of a lab that waits')
  }
}

/**
 * What `kovo status` and `kovo setup` say of each. @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home
 * @returns {Promise<{ code: string, message: string }[]>}
 */
export async function waitingWarnings(ctx, engineOf, home) {
  const said = await Promise.all(waitingLabs(ctx, home).map(async lab => (lab.kind === 'waits'
    ? untilTurn(lab, await standOf(engineOf(), home, labProjectName(lab.repo)))
    : `The lab of ${lab.repo} still has to come back. The next \`kovo setup --json\` starts it.`)))
  return said.flatMap(message => (message === null ? [] : [{ code: 'lab_waits', message }]))
}

/**
 * The sandbox had not enough memory for the lab of `full`, so there is none for these either. Each ends like a restore that failed: it
 * stays off, and `kovo status` and `kovo setup` name it with the command that starts it (`labsLeftOffWarnings`). Call it while the job of
 * `full` is still at work: until that ends, the others wait ({@link labBefore}).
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
 * The labs that run without the helpers Kovo adds to them, with the command that starts each as a whole. Not one that has a job, or that
 * Kovo starts at its turn. It changes nothing.
 * @param {Ctx} ctx @param {() => Pick<LabEngine, 'docker'>} engineOf @param {string} home
 * @param {string | null} skip the app folder of the lab of which the answer speaks itself
 * @returns {Promise<{ what: string, next: string }[]>}
 */
export async function halfLabs(ctx, engineOf, home, skip) {
  const waiting = waitingLabs(ctx, home).flatMap(({ kind, repo }) => (kind === 'waits' ? [labJobName(repo)] : []))
  const jobs = [...runningLabJobs(home, ctx.now()), ...waiting]
  const found = await Promise.all(startedLabs(home, skip).filter(project => !jobs.includes(labJobOf(project))).map(async project => {
    const stand = await standOf(engineOf(), home, project)
    if (stand.kind !== 'half') return []
    const repo = labFolder(ctx, home, project)
    const what = `${nameOf(repo, project)} runs without ${stand.off.join(', ')}, which Kovo runs beside its app (for example since a ` +
      'restart of the computer). Its calls to stand-ins and to allowed hosts fail'
    return [{ what, next: `${startText(ctx, repo, home)} starts it as a whole.` }]
  }))
  return found.flat()
}
