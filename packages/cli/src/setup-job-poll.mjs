// @ts-check
// Setup's background jobs as their callers see them: the name and the task of each, and the calls that start or poll one until
// it ends or the caller's budget is spent. The work itself is in `setup-jobs.mjs`, what a poll says to the user in
// `setup-job-report.mjs`.
import { awaitJob, isStop, JOB_SCHEMA, markRead, peekJob, publishJob, readJob, takeOutdatedReady } from './background-job.mjs'
import { labProjectName } from './lab-engine.mjs'
import { isYesFor } from './lab-folders.mjs'
import { LAB_PROJECT_PREFIX } from './lab-network.mjs'
import { newsOf, tellLabNews } from './lab-news.mjs'
import { namedLabBoot } from './lab-state.mjs'
import { whyOff } from './nested-labs.mjs'
import * as windows from './runtime/windows.mjs'
import { assertNever, CliError } from './util.mjs'

/**
 * @typedef {import('./setup-jobs.mjs').JobCtx} JobCtx
 * @typedef {import('./setup-jobs.mjs').JobDeps} JobDeps
 * @typedef {import('./setup-jobs.mjs').JobTask} JobTask
 * @typedef {import('./setup-jobs.mjs').JobResult} JobResult
 * @typedef {import('./setup-jobs.mjs').BootSource} BootSource
 * @typedef {import('./setup-jobs.mjs').LabJobResult} LabJobResult
 * @typedef {import('./setup-jobs.mjs').RuntimeJobResult} RuntimeJobResult
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 */

/**
 * @template {JobTask} T
 * @typedef {import('./setup-jobs.mjs').JobResultOf<T>} JobResultOf
 */

/**
 * @template {JobResult} [R=JobResult]
 * @typedef {import('./background-job.mjs').JobPoll<R>} JobPoll
 */

export const SETUP_AGAIN = 'kovo setup --json'

export const START_JOB = 'start'
export const RUNTIME_JOB = 'runtime'

/** Job name of a repo's lab: `lab-<slug>` (state in `<kovoHome>/run/lab-<slug>.json`). @param {string} repo */
export const labJobName = repo => `lab-${labProjectName(repo).slice(LAB_PROJECT_PREFIX.length)}`

/**
 * The task of the lab boot already under way for `repo` (its job is running, or finished with a result not yet handed
 * out); null when a poll must start one.
 * @param {string} home @param {string} repo @param {number} now
 * @returns {Extract<JobTask, { kind: 'lab_boot' }> | null}
 */
export function liveLabBoot(home, repo, now) {
  const name = labJobName(repo)
  const poll = peekJob(home, name, now)
  if (poll === null || poll.kind === 'crashed') return null
  const task = readJob(home, name)?.task
  return task?.kind === 'lab_boot' && task.repo === repo ? task : null
}

/**
 * The user's yes to the folder of this lab, while its path still leads where it led then: that of this call, or the one in the task of the
 * lab's job, as long as that job is at work, was killed, ended with a question ({@link keepYes}), or ended and nobody has read how. Else
 * null: nobody has said it, or a start has to be asked for anew. An older Kovo wrote no yes into a task.
 * @param {Pick<JobCtx, 'sameApp'>} ctx @param {string} home @param {string} repo @returns {import('./lab-folders.mjs').SameApp | null}
 */
export function yesFor(ctx, home, repo) {
  const job = readJob(home, labJobName(repo))
  const isOver = job === null || (job.kind === 'finished' && job.read === true && !isAsking(job.result))
  const left = isOver ? null : taskYes(job.task)
  return [ctx.sameApp ?? null, left].find(yes => isYesFor(yes, repo)) ?? null
}

/**
 * A boot with the user's yes that starts nothing, because Kovo has to ask about another lab first: the yes counts ({@link yesFor}) when the
 * user has answered that too, so that several labs can be answered for one after the other. A job at work has its own.
 * @param {JobCtx} ctx @param {string} home @param {Extract<JobTask, { kind: 'lab_boot' }>} task
 * @returns {string} what to add to that question
 */
export function keepYes(ctx, home, task) {
  const [name, now] = [labJobName(task.repo), ctx.now()]
  if (peekJob(home, name, now)?.kind === 'running') return ''
  const command = namedLabBoot(ctx, task.repo, task.composeFile, '--same-app')
  const why = 'because it had to ask about another lab first'
  const reason = `Kovo did not start the lab of ${task.repo} yet, ${why}. Start it with \`${command}\`.`
  const fixes = [{ text: 'Start the lab', command }]
  publishJob(home, name, {
    ...{ schema: JOB_SCHEMA, pid: process.pid, identity: null, task, startedAt: now, kind: 'finished' },
    result: { kind: 'error', status: 'needs_human', reason, fixes },
  })
  return ` Kovo keeps the user's yes for the lab of ${task.repo}. After the answer, \`${command}\` starts that lab.`
}

/** @param {JobTask | undefined} task */
const taskYes = task => (task?.kind === 'lab_boot' || task?.kind === 'lab_restore' ? task.sameApp ?? null : null)

/** @type {BootSource} */
const NOT_COPIED = Object.freeze({ kind: 'not_copied' })

/**
 * A new boot of `repo`. The boot itself copies the repo into the sandbox (`labSource`), so starting it copies nothing.
 * @param {string} repo
 * @param {Omit<Extract<JobTask, { kind: 'lab_boot' }>, 'kind' | 'repo' | 'source'>} options
 * @returns {Extract<JobTask, { kind: 'lab_boot' }>}
 */
export const labBootTask = (repo, options) => ({ kind: 'lab_boot', repo, source: NOT_COPIED, ...options })

/**
 * Where the boot behind `poll` reads the repo, for its envelope: a running job's record says so once the copy is made, a
 * finished one's result does.
 * @param {string} home @param {string} repo @param {number} now @param {JobPoll<LabJobResult>} poll
 * @returns {BootSource}
 */
export const bootSource = (home, repo, now, poll) =>
  (poll.kind === 'running' ? liveLabBoot(home, repo, now)?.source : poll.kind === 'finished' ? poll.result.source : null) ?? NOT_COPIED

/** The folder of the app setup tests; null for a running URL, or before one is chosen. @param {SetupState} state */
export const appRepo = state => (state.app === null || state.app.kind === 'url' ? null : state.app.path)

/** The runtime job is blocked on the Windows permission (UAC) dialog: only the person at the computer can go on. */
export const waitsOnHuman = progress => progress.label === windows.UAC_WAITING

/**
 * Start or poll the Windows sandbox job (setup's runtime step). A crashed job becomes a blocked install result.
 * @param {JobCtx} local @param {string} home @param {JobDeps} deps @param {number} deadline @param {JobReader} reader
 * @returns {Promise<{ kind: 'running', poll: Extract<JobPoll, { kind: 'running' }> }
 *   | { kind: 'finished', result: RuntimeJobResult }>}
 */
export async function installRuntimeJob(local, home, deps, deadline, reader) {
  const poll = await pollTask(local, home, { kind: 'runtime' }, deps, deadline, reader)
  switch (poll.kind) {
    case 'running':
      return { kind: 'running', poll }
    case 'finished':
      return { kind: 'finished', result: poll.result }
    case 'crashed':
      return {
        kind: 'finished',
        result: { kind: 'blocked', reason: poll.reason, remediation: [{ title: 'Retry Kovo setup', command: SETUP_AGAIN }] },
      }
    default:
      return assertNever(poll, 'job poll')
  }
}

/**
 * {@link takeOutdatedReady}, with what that job did to other labs in the answer of this command.
 * @param {Pick<JobCtx, 'now' | 'labNews'>} ctx @param {string} home @param {string} name
 */
export function dropOutdatedReady(ctx, home, name) {
  const result = takeOutdatedReady(home, name, ctx.now())
  if (result !== null) tellLabNews(ctx, newsOf(result))
  return result
}

/**
 * The sandbox is missing or lacks something, so an install's "ready" nobody read is from before.
 * @param {Pick<JobCtx, 'now' | 'labNews'>} ctx @param {string} home
 */
export const dropRuntimeReady = (ctx, home) => void dropOutdatedReady(ctx, home, RUNTIME_JOB)

/**
 * {@link awaitJob} for `kovo setup`: a job that was killed did not fail, so the call that finds out starts it again and tells the
 * user. Only once: a job killed again after that is reported, or setup would start it for ever. Not at all when `toStart` says null.
 * @template {JobTask} T
 * @param {JobCtx} ctx @param {string} home @param {string} name @param {T} task @param {Parameters<typeof awaitJob>[4]} options
 * @param {(killed: JobTask | null) => Promise<T | null>} toStart what to start again; `killed`: the task of the job that was there before
 *   this call @returns {Promise<JobPoll<JobResultOf<T>>>}
 */
async function awaitOrRestart(ctx, home, name, task, options, toStart) {
  const killed = readJob(home, name)?.task ?? null
  const poll = await awaitJob(ctx, home, name, task, options)
  if (poll.kind !== 'crashed' || killed?.again === true || ctx.onJobRestarted === undefined) return poll
  const next = await toStart(killed)
  if (next === null) return poll
  ctx.onJobRestarted(poll.reason.replace(/\.$/, ', so setup started it again.'))
  return awaitJob(ctx, home, name, { ...next, again: true }, options)
}

/**
 * Start or poll setup's own `start` or `runtime` job until it finishes or the call's `deadline` (the caller consumes
 * its end: only one `kovo setup` runs at a time).
 * @template {Extract<JobTask, { kind: 'start' | 'runtime' }>} T
 * @param {JobCtx} ctx @param {string} home @param {T} task
 * @param {JobDeps} deps @param {number} deadline @param {JobReader} reader @returns {Promise<JobPoll<JobResultOf<T>>>}
 */
export async function pollTask(ctx, home, task, deps, deadline, reader) {
  const name = task.kind === 'start' ? START_JOB : RUNTIME_JOB
  const options = { spawnJob: deps.spawnJob(ctx, deps), deadline, yieldOn: waitsOnHuman, keep: () => false, onRunning: onRunning(reader) }
  const poll = await awaitOrRestart(ctx, home, name, task, options, async () => task)
  if (poll.kind === 'finished') {
    tellLabNews(ctx, newsOf(poll.result))
    throwQuestion(poll.result)
  }
  return poll
}

/** Did the job end with a question to the user? @param {JobResult} result @returns {result is import('./setup-jobs.mjs').JobError} */
export const isAsking = result => result.kind === 'error' && result.status !== undefined

/**
 * A question that came up in a job is a question of the command that reads the end of that job, as if it had come up there.
 * @param {JobResult} result
 */
export function throwQuestion(result) {
  if (!isAsking(result)) return
  const remediation = result.fixes.map(({ text, command }) => ({ code: 'next_step', message: text, command }))
  throw new CliError(result.reason, { status: result.status, remediation })
}

/**
 * Who polls a job. An agent's call reports a job already under way at once; the window waits on it (it re-polls in a
 * loop). Who reads a lab job's end: The per-lab job is shared by the agent (`kovo setup --json`, `kovo lab boot`) and the
 * Windows resume `window`: the window shows a failed boot but leaves it for the agent, so the agent's next call
 * reports that failure instead of silently starting a second boot. A ready lab is consumed by either reader. With no agent in
 * setup the reader is the `person` in the window or a terminal: their setup waits like the window, and they read every end.
 * @typedef {'agent' | 'window' | 'person'} JobReader
 */

/** @param {JobReader} reader @returns {'report' | 'wait'} */
const onRunning = reader => (reader === 'agent' ? 'report' : 'wait')

/**
 * The window leaves every end the agent must read; a ready lab or a lab file not written yet is none.
 * @param {Exclude<JobPoll, { kind: 'running' }>} end
 */
const leftForAgent = end => end.kind === 'crashed' || !['ready', 'lab_file_missing'].includes(end.result?.kind)

/**
 * Start or poll the per-lab job for `task` (a boot or a restore) until it finishes or the call's `deadline`.
 *
 * A restore that failed counts as read once the window has shown it, like a failure `kovo status` has shown: Kovo restores
 * a lab by itself, so an old failure of that answers no `kovo lab boot`, which boots instead. A failed boot stays unread, because
 * the agent that wrote the lab file has to learn why. What `kovo lab down` stopped stays stopped until the agent has heard it.
 * @param {JobCtx} ctx @param {string} home @param {Extract<JobTask, { kind: 'lab_boot' | 'lab_restore' }>} task
 * @param {JobDeps} deps @param {number} deadline @param {JobReader} reader @returns {Promise<JobPoll<LabJobResult>>}
 */
export async function pollLabTask(ctx, home, task, deps, deadline, reader) {
  const name = labJobName(task.repo)
  const keep = reader === 'window' ? leftForAgent : () => false
  const options = { spawnJob: deps.spawnJob(ctx, deps), deadline, yieldOn: waitsOnHuman, keep, onRunning: onRunning(reader) }
  /** With the user's yes it is the same start again, and not what setup would start: only that one is what they said yes to. */
  const toStart = async (/** @type {JobTask | null} */ killed) => {
    const isAnswered = (killed?.kind === 'lab_boot' || killed?.kind === 'lab_restore') && isYesFor(taskYes(killed), task.repo)
    const same = isAnswered && killed.kind === 'lab_boot' ? { ...killed, source: NOT_COPIED } : isAnswered ? killed : task
    const off = await whyOff(ctx, () => deps.labEngine(ctx, home), home, task.repo, { sameApp: taskYes(same) })
    return off === null ? same : null
  }
  // The window leaves a killed job for the agent, like a failed one.
  const poll = await (reader === 'window'
    ? awaitJob(ctx, home, name, task, options)
    : awaitOrRestart(ctx, home, name, task, options, toStart))
  if (reader === 'window' && poll.kind !== 'running' && readJob(home, name)?.task?.kind === 'lab_restore')
    markRead(home, name, ctx.now(), end => !isStop(end))
  if (poll.kind === 'finished') throwQuestion(poll.result)
  return poll
}
