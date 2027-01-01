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
//                         whether the lab may start, and whether it runs already, is asked again when its turn comes ({@link takeTurn}),
//                         of `lab-now.mjs`, as every command that says how a lab is does
//   after each restore    a lab that did not come back whole stops ({@link stopHalfLab}), and when the memory was not enough for one, the
//                         labs still waiting stay off ({@link leaveOthersOff})
//   until then            `kovo status` and `kovo doctor` name a lab that runs by halves (`lab-now.mjs`)
import {
  dropCrashed, JOB_POLL_MS, leaveJob, publishJob, readJob, runningJobs, startJob, takeJob, unreadableJob,
} from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { saidOf } from './full-disk.mjs'
import { labProjectName } from './lab-engine.mjs'
import {
  clearStoppedByDown, endTurn, hasTurn, isKeptByUninstall, isStoppedByDown, isStoppedByUser, labsInLine, markComesBack,
} from './lab-folders.mjs'
import { labJobOf, LABS_JOB } from './lab-held-files.mjs'
import { tellLabNews } from './lab-news.mjs'
import { labBefore, labNow, ownFirst, setupLabs, standOf } from './lab-now.mjs'
import { unreadableLab } from './lab-own-files.mjs'
import { recordedLabs } from './lab-record.mjs'
import { labFileOf, namedLabBoot } from './lab-state.mjs'
import { labFolder, letStart, runningLabJobs, stopAndHold } from './lab-stop.mjs'
import { inOrder, stopCommand, whyNotNow } from './nested-labs.mjs'
import { appendSetupLog } from './setup-log.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string, labNews: import('./lab-news.mjs').LabNews[] }} Ctx
 * @typedef {import('./lab-now.mjs').Look} Look
 */

/** The labs that Kovo knows how to start. @param {string} home */
const startedLabs = home => recordedLabs(home).filter(project => !project.includes('.'))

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
  for (const project of startedLabs(home)) {
    if (runningJobs(home, ctx.now()).includes(labJobOf(project))) continue
    // Another user may be starting it: nobody here can say.
    if ((unreadableJob(home, labJobOf(project)) ?? unreadableLab(home, project)) !== null) continue
    const repo = labFolder(ctx, home, project)
    const isChosen = repo !== null && repo === chosen
    const engine = engineOf()
    const isUsers = isStoppedByUser(home, project) || isKeptByUninstall(home, project) || (repo !== null && left.includes(repo))
    // How the last start of setup's own lab ended, setup tells, and starts it again.
    const staysOff = isUsers || (!isChosen && lastStartFailed(home, project))
    const mayStart = !staysOff && repo !== null && whyNotNow(ctx, home, repo) === null
    // Or it has to come back already, whatever runs of it.
    if (mayStart && (isChosen || isStoppedByDown(home, project))) continue
    const stand = await standOf(engineOf, home, project)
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
  const stand = await standOf(() => engine, home, project)
  if (stand.kind === 'half') return stopHalf(ctx, engine, home, project, stand.off, '')
  // Nothing of it starts with Docker any more.
  if (!isChosen && (isOutOfMemory || stand.kind === 'off')) await stopAndHold(engine, home, project)
}

/** One line of the log about the labs that wait. @param {string} home @param {string} what @param {string} reason */
const logTurn = (home, what, reason) => appendSetupLog(home, `lab_turn=${what} reason=${JSON.stringify(reason)}`)

/**
 * The turn of this lab has come, and Kovo may not start it by itself any more, for example because another folder is at its path now. It
 * waits no more, and still has to come back: `kovo status` and the next start of Kovo say why it stays off (`labsComingBack`). What Docker
 * has started of it stops, as with every start of Kovo ({@link settleRestarted}), but not when nobody here can say whose start that was, or
 * somebody has just asked for it.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home @param {string} project
 * @param {Extract<import('./lab-now.mjs').Plan, { kind: 'held' }>} plan
 */
async function passOver(ctx, engineOf, home, project, { why, reason }) {
  endTurn(home, project)
  logTurn(home, 'stays_off', reason)
  if (why === 'unreadable' || runningLabJobs(home, ctx.now()).includes(labJobOf(project))) return
  const stop = await stopAndHold(engineOf(), home, project)
  if (stop.kind === 'failed') logTurn(home, 'may_run', `${project}: ${redactText(stop.reason)}`)
}

/**
 * Start the next lab that waits, if it is its turn. The look at who waits comes before the look at who starts, and a lab waits until its
 * job is recorded: so two that do this at once start one lab. Only now counts whether it may start and whether it runs already, and not how
 * that was when the lab began to wait. One that Kovo cannot use is started, also when all of it runs.
 * @param {Ctx} ctx @param {Look} look @param {string} home @param {import('./background-job.mjs').SpawnJob} spawnJob
 * @returns {Promise<'taken' | 'not_yet' | 'nobody_waits'>} `taken`: that one waits no more
 */
export async function takeTurn(ctx, look, home, spawnJob) {
  const [repo] = ownFirst(setupLabs(ctx, home).app, inOrder(home, labsInLine(home).map(lab => lab.repo)))
  if (repo === undefined) return 'nobody_waits'
  if (labBefore(ctx, home, repo) !== null) return 'not_yet'
  const project = labProjectName(repo)
  try {
    const now = await labNow(ctx, look, home, repo)
    if (now.kind === 'held') {
      await passOver(ctx, look.engineOf, home, project, now)
      return 'taken'
    }
    // Docker may start its containers by themselves again then, as after every start. Where that fails, the start meets the same, and tells
    // it.
    if (now.kind === 'runs' && (await letStart(look.engineOf(), home, project)).kind === 'begun') {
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
 * @param {Ctx} ctx @param {Look} look @param {string} home @param {number} startedAt of this job
 * @param {import('./background-job.mjs').SpawnJob} spawnJob
 */
export async function startInTurn(ctx, look, home, startedAt, spawnJob) {
  const own = { pid: process.pid, startedAt }
  const nobodyWaits = () => labsInLine(home).length === 0
  let logged = ''
  for (;;) {
    try {
      const turn = await takeTurn(ctx, look, home, spawnJob)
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
 * @param {Ctx} ctx @param {Look} look @param {string} home @param {import('./background-job.mjs').SpawnJob} spawnJob
 */
export async function beginTurns(ctx, look, home, spawnJob) {
  await takeTurn(ctx, look, home, spawnJob)
  const isDue = () => labsInLine(home).length > 0
  while (isDue()) {
    dropCrashed(home, LABS_JOB, ctx.now())
    const { kind } = await startJob(ctx, home, LABS_JOB, { kind: 'labs' }, spawnJob, isDue)
    if (kind !== 'busy') return
    await ctx.sleep(JOB_POLL_MS)
  }
}

/**
 * The sandbox had not enough memory for the lab of `full`, so there is none for these either. Each ends like a restore that failed: it
 * stays off, and `kovo status` and `kovo setup` name it with the command that starts it (`labsNowWarnings`). Call it while the job of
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

