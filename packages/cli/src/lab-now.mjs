// @ts-check
// Does this lab run, does it wait, does it stay off, or does it come back? The one answer, from what is so now: `kovo up`, `kovo setup`,
// `kovo status`, `kovo down`, `kovo doctor`, `kovo lab boot`, `kovo lab stop` and the background job that starts labs all ask here, and
// none of them decides it by itself.
//
//   planOf   what Kovo does with it next, as far as its own files and jobs tell: no Docker is asked
//   labNow   the same, and how the lab stands in Docker. It runs only when Kovo can use it, by the check that setup makes of its own
//            app's (`labLive`): a lab whose containers run may be one that Kovo does not reach
//   sayings  what status and setup say of each lab: one sentence of one lab
import { labFolders } from './app-folder.mjs'
import { markRead, peekJob, readJob, runningJobs } from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { labProjectName } from './lab-engine.mjs'
import { hasNoStartRecord, hasTurn, isStoppedByUser, labsInLine, labsToBringBack, stoppedByDownAt, wasStarted } from './lab-folders.mjs'
import { labJobOf, LABS_JOB } from './lab-held-files.mjs'
import { labRunning } from './lab-helpers.mjs'
import { mayNotRead, unreadableLabs } from './lab-own-files.mjs'
import { readLabRecord, recordedLabs } from './lab-record.mjs'
import { labFileOf, namedLabBoot } from './lab-state.mjs'
import { labFolder, runningLabJobs, setupFolders } from './lab-stop.mjs'
import { offSinceBoot } from './labs-off.mjs'
import { inOrder, reasonOf, whyHeld, whyNotNow, whyUnreadable } from './nested-labs.mjs'
import { appRepo, keptStart } from './setup-job-poll.mjs'
import { loadSetupState } from './setup-state.mjs'
import { assertNever, capital, CliError, isQuestion } from './util.mjs'

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<void>, platform: string }} Ctx
 * @typedef {{ engineOf: () => LabEngine, labLive: import('./setup-jobs.mjs').LabLive }} Look how Docker is asked
 * @typedef {{ kind: 'half', off: string[] } | { kind: 'off' } | { kind: 'whole' } | { kind: 'app_ended' } | { kind: 'not_known' }
 *   | { kind: 'unreached', reason: string } | { kind: 'unknown', reason: string }} Stand what runs of a lab. `half`: something, and these
 *   helpers of Kovo's do not; `off`: nothing; `app_ended`: all helpers, and the app ended by itself; `whole`: all of it, and nobody asked
 *   whether Kovo can use it; `unreached`: all of it, and Kovo cannot use it; `not_known`: nobody wrote down what the lab is made of;
 *   `unknown`: Docker did not say
 * @typedef {{ kind: 'starting' } | { kind: 'held', why: 'folder' | 'unreadable', reason: string }} Certain `starting`: its boot or restore
 *   is at work; `held`: Kovo may not start it, whatever runs of it
 * @typedef {{ kind: 'waits', before: string | null } | { kind: 'comes_back' }
 *   | { kind: 'failed', start: 'restore' | 'boot', isDue: boolean, reason: string } | { kind: 'left_alone', byUser: boolean }} Open what
 *   counts while Kovo cannot use the lab. `waits`: Kovo starts it at its turn. `before`: the lab that it waits for, as an app folder;
 *   `comes_back`: the next start of Kovo starts it; `failed`: its last start did not end well. After a `restore` only `kovo up` makes
 *   another one, and a `boot` is somebody's work. `isDue`: it still has to come back; `left_alone`: nobody asked Kovo to bring it back.
 *   `byUser`: the user stopped it
 * @typedef {Certain | Open} Plan
 * @typedef {{ kind: 'runs' } | Certain | Open & { stand: Stand }} Now `runs`: Kovo can use it
 * @typedef {{ project: string, repo: string | null }} Lab `repo`: its app folder, when Kovo knows it
 */

/** @param {Ctx} ctx @param {string} home @param {Pick<import('./setup-jobs.mjs').JobDeps, 'labEngine' | 'labLive'>} deps @returns {Look} */
export const lookOf = (ctx, home, deps) => ({ engineOf: () => deps.labEngine(ctx, home), labLive: deps.labLive })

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
export function labBefore(ctx, home, repo) {
  const { app } = setupLabs(ctx, home)
  if (repo === app) return null
  for (const name of runningLabJobs(home, ctx.now())) {
    const task = readJob(home, name)?.task
    if (task?.kind === 'lab_restore' || (task?.kind === 'lab_boot' && task.repo === app)) return task.repo
  }
  return null
}

/**
 * Why the last restore of this lab, since it has to come back, did not bring it back; null when it did, when there was none, or when it was
 * given up on purpose and that has been said. @param {string} home @param {string} project
 */
function whyNotBack(home, project) {
  const job = readJob(home, labJobOf(project))
  if (job?.kind !== 'finished' || job.task.kind !== 'lab_restore' || job.result.kind === 'ready') return null
  if (job.result.kind === 'cancelled' && job.read === true) return null
  if ((job.finishedAt ?? job.startedAt) < stoppedByDownAt(home, project)) return null
  const result = /** @type {{ hint?: string, reason?: string }} */ (job.result)
  return result.hint ?? result.reason ?? null
}

/**
 * How a boot of this lab ended that did not get it to run, for who would start it by itself.
 * @param {Ctx} ctx @param {string} home @param {string} repo
 */
function whyNotBooted(ctx, home, repo) {
  const name = labJobOf(labProjectName(repo))
  const end = peekJob(home, name, ctx.now())
  if (end === null || end.kind === 'running' || readJob(home, name)?.task.kind !== 'lab_boot' || keptStart(home, repo) !== null) return null
  if (end.kind === 'finished' && end.result.kind === 'ready') return null
  return offSinceBoot(/** @type {any} */ (ctx), home, repo, /** @type {Parameters<typeof offSinceBoot>[3]} */ (end)).reason
}

/** What Kovo does next with the lab of this app folder. @param {Ctx} ctx @param {string} home @param {string} repo @returns {Plan} */
export function planOf(ctx, home, repo) {
  const project = labProjectName(repo)
  const isDue = labsToBringBack(home).some(lab => lab.project === project)
  const not = whyNotNow(ctx, home, repo)
  if (not?.kind === 'unreadable') return { kind: 'held', why: not.kind, reason: not.reason }
  const jobs = runningJobs(home, ctx.now())
  if (jobs.includes(labJobOf(project))) return { kind: 'starting' }
  if (isDue && not !== null) return { kind: 'held', why: not.kind, reason: not.reason }
  if (isDue && hasTurn(home, project))
    return jobs.includes(LABS_JOB) ? { kind: 'waits', before: labBefore(ctx, home, repo) } : { kind: 'comes_back' }
  const byUser = isStoppedByUser(home, project)
  // Of one that the user stopped, or that Kovo does not start by itself, Kovo speaks in other words.
  const failure = !byUser && wasStarted(home, project) && whyHeld(ctx, home, repo) === null ? whyNotBack(home, project) : null
  if (failure !== null) return { kind: 'failed', start: 'restore', isDue, reason: failure }
  const boot = isDue ? whyNotBooted(ctx, home, repo) : null
  if (boot !== null) return { kind: 'failed', start: 'boot', isDue, reason: boot }
  return isDue ? { kind: 'comes_back' } : { kind: 'left_alone', byUser }
}

/** Does the next `kovo up` start a lab with this plan? @param {Plan} plan */
export const isStartedByUp = plan =>
  ['starting', 'waits', 'comes_back'].includes(plan.kind) || (plan.kind === 'failed' && plan.start === 'restore' && plan.isDue)

/**
 * The labs that have to come back, each with its plan, in the order in which they start; also those of which this user may not read
 * everything, as nobody can say it of them. @param {Ctx} ctx @param {string} home @returns {{ repo: string, plan: Plan }[]}
 */
export function labsComingBack(ctx, home) {
  const unread = everyLab(ctx, home).flatMap(({ repo }) => (repo !== null && whyUnreadable(home, repo) !== null ? [repo] : []))
  const repos = [...new Set([...labsToBringBack(home).map(({ repo }) => repo), ...unread])]
  return ownFirst(setupLabs(ctx, home).app, inOrder(home, repos)).map(repo => ({ repo, plan: planOf(ctx, home, repo) }))
}

/** The labs that wait for their turn. Docker may run something of them already. @param {Ctx} ctx @param {string} home */
export const waitingLabs = (ctx, home) =>
  (labsInLine(home).length === 0 ? [] : labsComingBack(ctx, home))
    .flatMap(({ repo, plan }) => (plan.kind === 'waits' ? [{ repo, ...plan }] : []))

/** What a lab waits for, as a clause. @param {Pick<Extract<Plan, { kind: 'waits' }>, 'before'>} plan */
export const waitsText = ({ before }) =>
  (before === null ? 'it waits for its turn' : `it waits until the lab of ${before} has started`)

/**
 * What runs of it, as Docker says.
 * @param {() => Pick<LabEngine, 'docker'>} engineOf @param {string} home @param {string} project @returns {Promise<Stand>}
 */
export async function standOf(engineOf, home, project) {
  try {
    const restore = readLabRecord(home, project)?.restore ?? null
    if (restore === null) return { kind: 'not_known' }
    const running = await labRunning(engineOf(), project, restore)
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

/**
 * {@link standOf}, and for a lab of which all runs, whether Kovo can use it.
 * @param {Ctx} ctx @param {Look} look @param {string} home @param {string} repo @param {number} deadline
 * @returns {Promise<Stand | { kind: 'runs' }>}
 */
async function useOf(ctx, { engineOf, labLive }, home, repo, deadline) {
  const stand = await standOf(engineOf, home, labProjectName(repo))
  if (stand.kind !== 'whole') return stand
  try {
    const live = await labLive(/** @type {any} */ (ctx), engineOf(), home, repo, deadline)
    switch (live.kind) {
      case 'live':
        return { kind: 'runs' }
      case 'part_off':
        return { kind: 'half', off: live.off }
      case 'unrecorded':
        return { kind: 'not_known' }
      case 'down':
        return { kind: 'unreached', reason: redactText(live.reason).replace(/\.$/, '') }
      default:
        return assertNever(live, 'whether a lab is live')
    }
  } catch (error) {
    if (isQuestion(error)) throw error
    return { kind: 'unknown', reason: reasonOf(error) }
  }
}

/**
 * How the lab of this app is now.
 * @param {Ctx} ctx @param {Look} look @param {string} home @param {string} repo
 * @param {{ deadline?: number, reach?: 'always' | 'when_due' }} [how] `deadline`: until when it may answer Kovo; without it, once.
 *   `reach`: whether Kovo can use a lab takes many questions, so by default nobody asks it of one that is left alone
 * @returns {Promise<Now>}
 */
export async function labNow(ctx, look, home, repo, { deadline = ctx.now(), reach = 'when_due' } = {}) {
  const plan = planOf(ctx, home, repo)
  if (plan.kind === 'starting' || plan.kind === 'held') return plan
  const stand = plan.kind === 'left_alone' && reach === 'when_due'
    ? await standOf(look.engineOf, home, labProjectName(repo))
    : await useOf(ctx, look, home, repo, deadline)
  return stand.kind === 'runs' ? stand : { ...plan, stand }
}

/** Every lab that Kovo knows of, those that have to come back first. @param {Ctx} ctx @param {string} home @returns {Lab[]} */
function everyLab(ctx, home) {
  /** @type {Map<string, string | null>} */
  const labs = new Map()
  const due = inOrder(home, labsToBringBack(home).map(({ repo }) => repo))
  for (const repo of [...ownFirst(setupLabs(ctx, home).app, due), ...labFolders(home), ...(setupFolders(ctx, home) ?? [])])
    if (!labs.has(labProjectName(repo))) labs.set(labProjectName(repo), repo)
  for (const project of [...recordedLabs(home).filter(name => !name.includes('.')), ...unreadableLabs(home).map(lab => lab.project)])
    if (!labs.has(project)) labs.set(project, labFolder(ctx, home, project))
  return [...labs].map(([project, repo]) => ({ project, repo }))
}

/** What runs without these, and what that means. @param {string} name @param {string[]} off */
const halfText = (name, off) =>
  `${name} runs without ${off.join(', ')}, which Kovo runs beside its app (for example since a restart of the computer). Its calls to ` +
  'stand-ins and to allowed hosts fail'

/** A lab of which a part runs, or that Kovo cannot use or look at, and what helps. @typedef {{ what: string, next: string }} Fault */

/**
 * @typedef {{ kind: 'nothing' } | { kind: 'fault', code: string, what: string, next: string }
 *   | { kind: 'said', code: string, message: string, isEnd?: true }} Saying `nothing`: it is as it should be, or as the user left it;
 *   `isEnd`: it tells how the lab's job ended
 */

/** @type {Saying} */
const NOTHING = { kind: 'nothing' }

/**
 * What there is to say of a lab that is so now: one thing. @param {Ctx} ctx @param {string} home @param {Lab} lab @param {Now} now
 * @returns {Saying}
 */
function sayingOf(ctx, home, { project, repo }, now) {
  const name = `the lab of ${repo ?? project}`
  // The lab file that it names is one more that this user may not be allowed to read.
  const start = () => (repo === null ? '`kovo lab boot --json` in its app folder' : `\`${namedLabBoot(ctx, repo, labFileOf(home, repo))}\``)
  const waits = (/** @type {string} */ text) => /** @type {Saying} */ ({ kind: 'said', code: 'lab_waits', message: capital(text) })
  /** @param {string} code @param {string} what @param {string} next @returns {Saying} */
  const fault = (code, what, next) => ({ kind: 'fault', code, what, next })
  const setupStarts = 'The next `kovo setup --json` starts it'
  switch (now.kind) {
    case 'runs':
    case 'starting':
      return NOTHING
    case 'waits': {
      const { stand } = now
      const then = `${waitsText(now)}. Kovo starts it by itself then.`
      switch (stand.kind) {
        case 'off':
          return waits(`${name} has not started yet: ${then}`)
        case 'half':
          return waits(`${name} runs without ${stand.off.join(', ')}, which Kovo runs beside its app, until its turn: ${waitsText(now)}. ` +
            'Kovo starts it as a whole by itself then. Before that, its calls to stand-ins and to allowed hosts fail.')
        case 'app_ended':
          return waits(`${name} runs without its app, which has ended, until its turn: ${then}`)
        case 'unreached':
          return waits(`Kovo cannot use ${name} until its turn, although its containers run (${stand.reason}): ${then}`)
        case 'whole':
        case 'not_known':
          return waits(`${name} still has to come back: ${then}`)
        case 'unknown':
          return waits(`${name} still has to come back: ${then} Docker did not say what runs of it now: ${redactText(stand.reason)}.`)
        default:
          return assertNever(stand, 'what runs of a lab that waits')
      }
    }
    case 'comes_back': {
      const { stand } = now
      if (stand.kind === 'half') return fault('lab_waits', halfText(name, stand.off), `${setupStarts} as a whole.`)
      if (stand.kind === 'unreached')
        return fault('lab_waits', `Kovo cannot use ${name}, although its containers run: ${stand.reason}`, `${setupStarts} again.`)
      return waits(`${name} still has to come back. ${setupStarts}.`)
    }
    case 'held':
      return { kind: 'said', code: 'lab_stays_off', message: now.reason }
    case 'failed': {
      const { start: last, stand, reason } = now
      const code = 'lab_stays_off'
      if (last === 'boot') return { kind: 'said', code, message: reason, isEnd: true }
      if (stand.kind === 'half') return fault('lab_part_off', halfText(name, stand.off), `${start()} starts it as a whole.`)
      if (stand.kind === 'unknown')
        return { kind: 'said', code, message: `Kovo could not check which labs run: ${redactText(stand.reason)}.` }
      const rest = ['off', 'not_known'].includes(stand.kind)
        ? 'which stays off until it is started with'
        : 'of which something still runs. To start it again, use'
      return { kind: 'said', code, message: `Kovo could not bring back ${name}, ${rest} ${start()}: ${reason}`, isEnd: true }
    }
    case 'left_alone':
      return now.stand.kind === 'half'
        ? fault('lab_part_off', halfText(name, now.stand.off), `${start()} starts it as a whole.`)
        : NOTHING
    default:
      return assertNever(now, 'how a lab is now')
  }
}

/**
 * The labs whose app folder Kovo does not know, because this user may not read which one it is. Kovo starts none of them.
 * @param {Ctx} ctx @param {string} home @returns {{ project: string, reason: string }[]}
 */
export const unreadWithoutFolder = (ctx, home) =>
  unreadableLabs(home).filter(({ project }) => labFolder(ctx, home, project) === null)
    .map(({ project, unread }) => ({ project, reason: `Kovo does not start the lab ${project} by itself: ${mayNotRead(unread)}.` }))

/**
 * A lab whose app folder Kovo does not know.
 * @param {Ctx} ctx @param {() => LabEngine} engineOf @param {string} home @param {string} project @returns {Promise<Now>}
 */
async function nowOfUnknown(ctx, engineOf, home, project) {
  const unread = unreadWithoutFolder(ctx, home).find(lab => lab.project === project)
  return unread === undefined
    ? { kind: 'left_alone', byUser: false, stand: await standOf(engineOf, home, project) }
    : { kind: 'held', why: 'unreadable', reason: unread.reason }
}

/**
 * {@link sayingOf} for every lab, at the same moment.
 * @param {Ctx} ctx @param {Look} look @param {string} home @param {(lab: Lab) => boolean} isMeant
 * @returns {Promise<{ lab: Lab, now: Now, saying: Exclude<Saying, { kind: 'nothing' }> }[]>}
 */
async function sayingsOf(ctx, look, home, isMeant) {
  const found = await Promise.all(everyLab(ctx, home).filter(isMeant).map(async lab => {
    const now = await (lab.repo === null ? nowOfUnknown(ctx, look.engineOf, home, lab.project) : labNow(ctx, look, home, lab.repo))
    return { lab, now, saying: sayingOf(ctx, home, lab, now) }
  }))
  return /** @type {any} */ (found.filter(({ saying }) => saying.kind !== 'nothing'))
}

/**
 * What `kovo status` and `kovo setup` say of the labs, about each at most one thing. Not of one without a start record that stays off:
 * `labsOffWarnings` asks whose it is. How a job ended counts as read then, so that the command named here starts the lab, and does not only
 * tell the same again.
 * @param {Ctx & import('./told.mjs').Names} ctx @param {Look} look @param {string} home
 * @param {{ skip: (string | null)[], own?: string | null, isStarting?: boolean }} about `skip`: the app folders of the labs of which the
 *   answer speaks itself; `own`: of this one it does too, but not why Kovo could not bring it back; `isStarting`: a start of Kovo is
 *   under way, which brings back those that have to
 * @returns {Promise<{ code: string, message: string }[]>} warnings
 */
export async function labsNowWarnings(ctx, look, home, { skip, own = null, isStarting = false }) {
  const isMeant = (/** @type {Lab} */ { repo }) =>
    repo === null || (!skip.includes(repo) && (repo !== own || planOf(ctx, home, repo).kind === 'failed'))
  const said = (await sayingsOf(ctx, look, home, isMeant)).filter(({ lab, now }) => {
    if (isStarting && now.kind === 'comes_back') return false
    return !(now.kind === 'held' && now.why === 'folder' && hasNoStartRecord(home, lab.project))
  })
  return said.map(({ lab, saying }) => {
    if (saying.kind === 'fault') return { code: saying.code, message: `${capital(saying.what)}. ${saying.next}` }
    if (saying.isEnd) markRead(ctx, home, labJobOf(lab.project), () => true)
    return { code: saying.code, message: saying.message }
  })
}

/**
 * The labs of which a part runs, that Kovo cannot use although they run, or that it may not look at, for `kovo doctor`. It changes nothing.
 * @param {Ctx} ctx @param {Look} look @param {string} home @returns {Promise<Fault[]>}
 */
export async function labFaults(ctx, look, home) {
  return (await sayingsOf(ctx, look, home, () => true)).flatMap(({ now, saying }) => {
    if (saying.kind === 'fault') return [{ what: saying.what, next: saying.next }]
    const isUnread = now.kind === 'held' && now.why === 'unreadable'
    return isUnread ? [{ what: saying.message, next: 'Let this user read that file.' }] : []
  })
}
