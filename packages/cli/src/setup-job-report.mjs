// @ts-check
// What setup's background jobs report: a running job's progress, a crashed or finished one's outcome with the commands that help,
// and the envelope data of both. `kovo setup`, `kovo status` and `kovo lab boot` all take their words from here.
import { WAIT_COMMAND, WAIT_UNTIL_OVER } from './agent-wait.mjs'
import { dropRead, isStop, markRead, peekJob, readJob } from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { blockedHostsSummary } from './lab-egress.mjs'
import { clock } from './runtime/stop-wait.mjs'
import {
  appRepo, isAsking, labJobName, readQuestion, RUNTIME_JOB, SETUP_AGAIN, START_JOB, throwQuestion, waitsOnHuman, yesFor,
} from './setup-job-poll.mjs'
import { bootOnce, isPast } from './reports.mjs'
import { completed, failed, needsHuman, remediation, WAIT_FIX } from './setup-recovery.mjs'
import { applyOutcome, isPassed, isOfOther, nextStep, stoppedData } from './setup-state.mjs'
import { percentOf } from './terminal-progress.mjs'
import { kovoCommand, THIS_COMPUTER } from './user-command.mjs'
import { assertNever } from './util.mjs'

/**
 * @typedef {import('./background-job.mjs').JobProgress} JobProgress
 * @typedef {import('./setup-jobs.mjs').JobResult} JobResult
 * @typedef {import('./setup-jobs.mjs').LabJobResult} LabJobResult
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 * @typedef {Parameters<typeof markRead>[0]} Teller the context of a command, whose answer tells an end
 */

/**
 * @template {JobResult} [R=JobResult]
 * @typedef {import('./background-job.mjs').JobPoll<R>} JobPoll
 */

export const LAB_BOOT = 'kovo lab boot --json'
/**
 * {@link LAB_BOOT} for one entry service, whose name comes from the tested app's lab file.
 * @param {{ service: string, port: number }} entry @param {{ platform: NodeJS.Platform }} ctx
 */
export const labBootEntry = ({ service, port }, ctx) =>
  kovoCommand(['lab', 'boot', '--json', '--service', service, '--port', String(port)], ctx)

/** @typedef {'runtime' | 'start' | 'lab_boot'} JobStep */
const RUNNING_WHAT = { runtime: 'Preparing the sandbox', start: 'Starting Kovo', lab_boot: 'Starting the app in the lab' }

/** What every command says of a start of the lab that ended well. */
export const LAB_STARTED = `${RUNNING_WHAT.lab_boot} is done.`

/**
 * Why a job ended without what it was for; null when it asks something, or has what it was for.
 * @param {JobResult | import('./setup-recovery.mjs').RuntimeIssue} result @returns {string | null}
 */
function failureOf(result) {
  switch (result.kind) {
    case 'runtime_issue':
      return failureOf(result.result)
    case 'failed':
      return result.hint
    case 'missing':
      return result.plan
    case 'error':
      return result.status === undefined ? result.reason : null
    case 'blocked':
    case 'cancelled':
      return result.reason
    case 'ready':
    case 'needs_human':
    case 'vendor_choice':
    case 'restart_required':
    case 'lab_file_missing':
      return null
    default:
      return assertNever(result, 'job result')
  }
}

/**
 * Whose turn it is with a job: what `kovo setup`, `kovo status`, `kovo lab boot` and `kovo wait` say of it.
 * @typedef {{ kind: 'working', what: string, onUser: boolean } | { kind: 'done' | 'failed' | 'asks', said: string }} JobTurn `onUser`: it
 *   waits for the Windows permission, which only the person at the computer can give; `asks`: the command that reads its end says what
 * @param {JobStep} step what the job is for @param {JobPoll} poll @returns {JobTurn}
 */
export function jobTurn(step, poll) {
  const what = RUNNING_WHAT[step]
  switch (poll.kind) {
    case 'running': {
      const onUser = waitsOnHuman(poll.progress)
      return { kind: 'working', what: onUser ? poll.progress.label : `${what}: ${progressText(poll.progress)}`, onUser }
    }
    case 'crashed':
      return { kind: 'failed', said: poll.reason }
    case 'finished': {
      if (poll.result.kind === 'ready') return { kind: 'done', said: `${what} is done.` }
      if (poll.result.kind === 'cancelled') return { kind: 'failed', said: poll.result.reason }
      const reason = failureOf(poll.result)
      if (reason === null) return { kind: 'asks', said: `${what} has stopped: the next command says what it needs.` }
      return { kind: 'failed', said: `${what} failed: ${redactText(reason, { max: Number.POSITIVE_INFINITY })}` }
    }
    default:
      return assertNever(poll, 'job poll')
  }
}

/**
 * What a job is for. @param {Exclude<import('./setup-jobs.mjs').JobTask, { kind: 'labs' }>} task
 * @returns {{ step: JobStep, repo: string | null, isBoot: boolean }} `isBoot`: `kovo lab boot` reads its end
 */
export function jobAim(task) {
  if (task.kind === 'start' || task.kind === 'runtime') return { step: task.kind, repo: null, isBoot: false }
  return { step: 'lab_boot', repo: task.repo, isBoot: task.kind === 'lab_boot' }
}

/** What goes on, for the user. @param {JobStep} step @param {Extract<JobPoll, { kind: 'running' }>} poll */
export function runningText(step, poll) {
  const { what, onUser } = /** @type {Extract<JobTurn, { kind: 'working' }>} */ (jobTurn(step, poll))
  return onUser ? `${what} on this computer. ${UAC_THEN}` : `Setup in progress: ${what}.`
}

/**
 * A setup step's background job is still running: its progress, and the command that waits for its end. A job waiting on the
 * Windows permission dialog is needs_human (only the person at the computer can approve it); anything else is ok.
 * @param {Function} emit @param {import('./setup-state.mjs').SetupState} state
 * @param {JobStep} step @param {Extract<JobPoll, { kind: 'running' }>} poll
 */
export function emitRunning(emit, state, step, poll) {
  const human = waitsOnHuman(poll.progress)
  return emit(
    human ? 'needs_human' : 'ok',
    human ? runningText(step, poll) : `${runningText(step, poll)} ${WAIT_UNTIL_OVER}`,
    { ...stoppedData(state, { kind: 'running', step, command: WAIT_COMMAND }), job: runningJobData(poll) },
    [WAIT_FIX],
  )
}

/** A lab job poll as a finished lab result (a crash becomes an error result).
 * @param {JobPoll<LabJobResult>} poll @returns {LabJobResult}
 */
export const labJobResult = poll =>
  poll.kind === 'finished'
    ? poll.result
    : { kind: 'error', reason: poll.kind === 'crashed' ? poll.reason : 'The lab job is still running.', fixes: [] }

/**
 * Setup as its last background job left it. A job that prepared the sandbox or started Kovo, and ended well, has done its step, also
 * while no `kovo setup` has read that end yet: the answer that says so names the next step. For the lab see {@link withLastLabStart}.
 * Pure: nothing is written.
 * @param {string} home @param {SetupState} state @returns {ReturnType<typeof withLastLabStart>}
 */
export function withLastStart(home, state) {
  const step = nextStep(state)
  if (step !== 'runtime' && step !== 'start') return withLastLabStart(home, state)
  const job = state.restartPending ? null : readJob(home, step === 'start' ? START_JOB : RUNTIME_JOB)
  const told = state.steps[step]
  if (job?.kind !== 'finished' || job.result.kind !== 'ready' || isOfOther(job, state)) return { state, bootUnread: false }
  if ('at' in told && job.startedAt <= Date.parse(told.at)) return { state, bootUnread: false }
  const done = doneBy(state, step, job)
  // The job that prepares the sandbox goes on with the start, which can have ended too.
  return step === 'runtime' ? withLastStart(home, done) : { state: done, bootUnread: false }
}

/** @param {SetupState} state @param {JobStep} step @param {{ startedAt: number, finishedAt?: number }} job that ended well */
function doneBy(state, step, { startedAt, finishedAt = startedAt }) {
  return applyOutcome(state, step, { kind: 'done', details: {} }, finishedAt, Math.max(0, Math.floor(finishedAt - startedAt)))
}

/**
 * Setup as the last start of its app's lab left it. Until `kovo lab boot` or `kovo setup` reads how a start ended, only the record of its
 * job says so, and what the setup state still has of the lab step is of an earlier start: that one counts for nothing any more. A boot
 * or a restore that ended well has done the step. After any other start it is only open: one at work, or that failed, tells its own end.
 * A start that asked something first has started nothing.
 * @param {string} home @param {SetupState} state
 * @returns {{ state: SetupState, bootUnread: boolean }} `bootUnread`: a boot that ended well did the step, and no command has read its
 *   end yet
 */
function withLastLabStart(home, state) {
  const same = { state, bootUnread: false }
  const repo = appRepo(state)
  if (repo === null || nextStep(state) !== 'lab_boot') return same
  const job = readJob(home, labJobName(repo))
  const { lab_boot: told } = state.steps
  if (job === null || isOfOther(job, state) || ('at' in told && job.startedAt <= Date.parse(told.at))) return same
  if (job.kind === 'finished' && isAsking(job.result)) return same
  if (job.kind !== 'finished' || job.result.kind !== 'ready')
    return { state: applyOutcome(state, 'lab_boot', { kind: 'pending' }, job.startedAt), bootUnread: false }
  return { state: doneBy(state, 'lab_boot', job), bootUnread: job.task.kind === 'lab_boot' }
}

/** "building web (step 3 of 7)" @param {JobProgress} progress */
export function progressText(progress) {
  const of = progress.total === null ? '' : ` of ${progress.total}`
  const stage = progress.step < 1 ? progress.label : `${progress.label} (step ${progress.step}${of})`
  return 'database' in progress ? `${stage}; ${progress.database}` : stage
}

/** The background job of setup step `step`; null when it has none. @param {SetupState} state @param {string} step */
function stepJobName(state, step) {
  if (step === 'start') return START_JOB
  if (step === 'runtime') return RUNTIME_JOB
  const repo = step === 'lab_boot' ? appRepo(state) : null
  return repo === null ? null : labJobName(repo)
}

/**
 * `kovo status` has just shown that step `step` failed: that its job crashed, or `reason`, the failure setup recorded. The
 * job's own record of it counts as read then. A job that ended otherwise, or with another failure, has not been shown.
 * @param {Teller} ctx @param {string} home @param {SetupState} state @param {string} step
 * @param {{ kind: 'crash' } | { kind: 'failure', reason: string }} shown
 */
export function markFailureShown(ctx, home, state, step, shown) {
  const name = stepJobName(state, step)
  if (name === null) return
  markRead(ctx, home, name, end => {
    if (end.kind === 'crashed') return shown.kind === 'crash' || end.reason === shown.reason
    if (shown.kind === 'crash') return false
    // As `labOutcome` puts it in the setup state.
    const { result } = end
    const reason = result.kind === 'failed' ? result.hint : result.kind === 'error' ? result.reason : null
    return reason === shown.reason
  })
}

/**
 * `kovo status` asks what one of setup's jobs, which has ended since the last call, has to ask the user. Once: the next call may find it
 * answered, and setup's own job asks again when it is not. One of before is not asked any more.
 * @param {Teller & Parameters<typeof bootOnce>[0]} ctx @param {string} home @param {SetupState} state
 * @param {Parameters<typeof bootOnce>[1]} deps
 */
export async function askLeftQuestion(ctx, home, state, deps) {
  const here = { setup: state, boot: bootOnce(ctx, deps) }
  for (const step of RESTORED_STEPS) {
    const name = stepJobName(state, step)
    const job = name === null ? null : readJob(home, name)
    if (name !== null && job !== null && !(await isPast(job, here))) throwQuestion(readQuestion(ctx, home, name))
  }
}

/**
 * Failures `kovo status` has shown are not shown again by `kovo setup`: the jobs that ended with them run afresh. What
 * `kovo lab down` stopped stays stopped until setup has said so.
 * @param {string} home @param {SetupState} state @param {number} now
 */
export function dropShownFailures(home, state, now) {
  for (const step of RESTORED_STEPS) {
    const name = stepJobName(state, step)
    const repo = step === 'lab_boot' ? appRepo(state) : null
    // A job that was killed goes on with the user's yes (`pollLabTask`), and one that ended with a question keeps it (`keepYes`).
    const isAnswered = repo !== null && yesFor({}, home, repo) !== null
    if (name !== null) dropRead(home, name, now, end => !isStop(end) && !isAnswered)
  }
}

/**
 * The background job of setup step `step` (runtime: the UAC dialog it waits on; start: image N of M while archived
 * images load; lab_boot) as `kovo status` reports it, or null when the step has none. A job whose process is gone
 * (e.g. after a reboot) is `crashed`, never `running`, so an agent polling status is sent back to `kovo setup`.
 * @param {string} home @param {import('./setup-state.mjs').SetupState} state @param {string} step @param {number} now
 * @returns {{ kind: 'running', message: string, job: ReturnType<typeof runningJobData> }
 *   | { kind: 'crashed', message: string, reason: string, job: { kind: 'crashed' } } | null} `reason`: without the command of `message`
 */
export function stepJobStatus(home, state, step, now) {
  const name = stepJobName(state, step)
  const poll = name ? peekJob(home, name, now) : null
  if (poll === null || poll.kind === 'finished') return null
  const turn = jobTurn(/** @type {JobStep} */ (step), poll)
  if (poll.kind === 'crashed') {
    const message = `${poll.reason} Run \`${SETUP_AGAIN}\` to continue setup.`
    // Why is in the message; an answer says each fact once.
    return { kind: 'crashed', message, reason: poll.reason, job: { kind: 'crashed' } }
  }
  const job = runningJobData(poll)
  if (turn.kind === 'working' && turn.onUser) return { kind: 'running', message: `${turn.what}. ${UAC_THEN}`, job }
  return { kind: 'running', message: `Kovo setup is running (step: ${step}): ${progressText(poll.progress)}.`, job }
}

/** The steps whose job runs again after they passed, to restore the sandbox, Kovo or the lab, in the order setup restores them. */
const RESTORED_STEPS = Object.freeze(/** @type {const} */ (['runtime', 'start', 'lab_boot']))

/**
 * The job `kovo status` reports before it probes anything: a running restore of a step that already passed, else the
 * job of the next step. A crashed restore is not reported here: what it was restoring may run again by now.
 * @param {string} home @param {import('./setup-state.mjs').SetupState} state @param {number} now
 * @returns {(NonNullable<ReturnType<typeof stepJobStatus>> & { step: import('./setup-state.mjs').SetupStep }) | null}
 */
function setupJobStatus(home, state, now) {
  for (const step of RESTORED_STEPS) {
    const restore = isPassed(state.steps[step]) ? stepJobStatus(home, state, step, now) : null
    if (restore?.kind === 'running') return { ...restore, step }
  }
  const step = nextStep(state)
  if (step === null) return null
  const job = stepJobStatus(home, state, step, now)
  return job === null ? null : { ...job, step }
}

/** What follows the UAC waiting line in every surface. */
export const UAC_THEN = 'Setup continues in the background once it is approved.'

/**
 * What a command says that finds another `kovo setup` at work: which one, and the way out when that one hangs.
 * @param {import('./setup-lock.mjs').LockRecord} owner @param {string} step @param {{ platform: NodeJS.Platform, now: number }} at
 */
export function setupRunsText(owner, step, { platform, now }) {
  // An unreadable lock names no process: that one is just starting, or the next command finds the lock to be damage.
  if (owner.pid === 0) return `Kovo setup is already running (it is just starting). ${WAIT_UNTIL_OVER}`
  const began = Date.parse(owner.startedAt)
  const since = Number.isNaN(began) ? '' : ` since ${clock(began, now)}`
  const end = platform === 'win32' ? `taskkill /PID ${owner.pid} /F` : `kill ${owner.pid}`
  return `Kovo setup is already running (step: ${step}) in process ${owner.pid}${since}. ${WAIT_UNTIL_OVER} If nothing moves, ` +
    `close the window it runs in, or end that process with \`${end}\`, and run \`kovo setup\` again.`
}

/**
 * What `kovo status` says about the live `kovo setup` run `owner`: its step's running job, else which process it is and the way
 * out when it hangs (the live run itself reports a job that crashed under it).
 * @param {string} home @param {import('./setup-state.mjs').SetupState} state @param {import('./setup-lock.mjs').LockRecord} owner
 * @param {string} step @param {{ platform: NodeJS.Platform, now: number }} at
 * @returns {{ message: string, job: ReturnType<typeof runningJobData> | null }}
 */
function setupRunStatus(home, state, owner, step, at) {
  const live = stepJobStatus(home, state, step, at.now)
  if (live?.kind === 'running') return { message: live.message, job: live.job }
  return { message: setupRunsText(owner, step, at), job: null }
}

/**
 * What works on setup now, by the files alone: a `kovo setup` that runs, else a job that the last one left; `crashed`: such a job died.
 * @param {string} home @param {SetupState} state @param {import('./setup-lock.mjs').LockRecord | null} run the setup that runs
 * @param {{ platform: NodeJS.Platform, now: number }} at
 */
export function workNow(home, state, run, at) {
  const command = WAIT_COMMAND
  if (run) {
    const next = nextStep(state)
    // The sandbox job goes on with the start, while that setup still asks the user for something.
    const isPast = run.step === 'runtime' && next === 'start' && stepJobStatus(home, state, next, at.now)?.kind === 'running'
    const step = (isPast ? next : run.step) ?? next ?? 'preflight'
    const { message, job } = setupRunStatus(home, state, run, step, at)
    const data = { setupRun: { kind: 'running', ...run, ...(isPast ? { step } : {}) }, ...(job ? { job } : {}), next: { kind: 'running', step, command } }
    return { kind: /** @type {const} */ ('running'), message, data }
  }
  const job = state.restartPending ? null : setupJobStatus(home, state, at.now)
  if (job?.kind !== 'running') return job
  const { message, step } = job
  return { kind: job.kind, message, data: { complete: false, job: job.job, next: { kind: 'running', step, command } } }
}

/**
 * An amount as an agent reads it, with the percentage. The work on the database is in the message ({@link progressText}), and an answer
 * says each fact once. @param {JobProgress} progress
 */
function reportedProgress(progress) {
  if ('database' in progress) return { label: progress.label, step: progress.step, total: progress.total }
  return 'amount' in progress ? { ...progress, amount: { ...progress.amount, percent: percentOf(progress.amount) } } : progress
}

/** The `job` envelope data of a job still running. @param {Extract<JobPoll, { kind: 'running' }>} poll */
export const runningJobData = poll => ({
  kind: 'running',
  progress: reportedProgress(poll.progress),
  startedAt: new Date(poll.startedAt).toISOString(),
})

/** @type {Record<import('./lab-boot-diagnostics.mjs').LabBootFixBy, string>} */
const FIX_THEN_RETRY = {
  compose_file: 'Retry after updating the lab configuration',
  this_computer: 'Retry after the user has done what the message says',
  build_hosts: 'Retry after setting `buildHosts` in .kovo/lab.json as the message says',
  network: 'Retry unchanged: the network fault is usually a passing one',
  sandbox_memory: 'Retry after making the lab build lighter or giving the sandbox more memory',
  kovo: 'Retry once the Kovo problem in the message is resolved',
}

/**
 * The commands a job result says to run first. A record an older CLI wrote before an upgrade has none.
 * @param {{ fixes?: import('./lab-network.mjs').KovoFix[] }} result
 */
export const kovoFixes = result => result.fixes ?? []

/**
 * What boots the lab whose restore found no lab file, else null. A record an older CLI wrote before an upgrade does not say.
 * @param {LabJobResult} result @returns {string | null}
 */
export const goneLabFileBoot = result => (result.kind === 'failed' ? (result.labFileGone?.boot ?? null) : null)

/**
 * The commands that resolve a lab boot failure, then retry advice that matches who can fix it (`LabBootResult.fixBy`), unless they
 * are that retry already.
 */
export const labBootFixes = (result, ctx = THIS_COMPUTER) =>
  result.kind === 'needs_human'
    ? result.candidates.map(c => remediation(`Test ${c.service} on port ${c.port}`, labBootEntry(c, ctx)))
    : result.kind === 'vendor_choice'
      ? // Each option's own command waits in data.vendorQuestions: the fix after the user's choice is a new boot.
        [remediation('Run the command of the option the user picks (data.vendorQuestions), then boot again', LAB_BOOT)]
      : result.kind === 'lab_file_missing'
        ? [remediation('Write the lab file as `kovo guide lab-file` says (read that page once), then boot the lab', LAB_BOOT)]
        : result.kind === 'cancelled'
          ? [remediation('Boot the lab again', LAB_BOOT)]
        : kovoFixes(result).some(fix => fix.command === LAB_BOOT)
          ? kovoFixes(result)
          : [...kovoFixes(result), remediation(FIX_THEN_RETRY[result.kind === 'failed' ? result.fixBy : 'kovo'], LAB_BOOT)]

const VENDOR_OR_ENTRY = {
  needs_human: 'Choose the service and port Kovo should test.',
  vendor_choice: 'Ask the user how the lab should reach each vendor.',
}

/**
 * A finished lab job result as a setup step outcome. A `pending` one (the agent moves next, nothing failed) names the
 * envelope `status` it is reported with.
 * @param {LabJobResult} result @param {object} data @param {{ platform: NodeJS.Platform }} ctx
 */
export function labOutcome(result, data, ctx) {
  switch (result.kind) {
    case 'ready':
      return completed(data)
    case 'needs_human':
    case 'vendor_choice':
      return { ...needsHuman(result.reason, VENDOR_OR_ENTRY[result.kind]), data, fixes: labBootFixes(result, ctx) }
    case 'lab_file_missing':
      return {
        kind: 'pending',
        status: 'lab_file_needed',
        // The record of an older CLI has no `said`.
        reason: `The app is chosen. Next, write its lab file: ${result.path} does not exist yet.${result.said ?? ''}`,
        fixes: labBootFixes(result, ctx),
        data,
      }
    case 'cancelled':
      return { kind: 'pending', status: 'ok', reason: result.reason, fixes: labBootFixes(result, ctx), data }
    case 'failed':
      return { ...failed(result.hint, labBootFixes(result, ctx)), data }
    case 'error':
      return { ...failed(result.reason, labBootFixes(result, ctx)), data }
    default:
      return assertNever(result, 'lab job result')
  }
}

/** Envelope data (health, logs) of a finished lab job. @param {LabJobResult} result */
export function labData(result) {
  switch (result.kind) {
    case 'needs_human':
      return { candidates: result.candidates, buildHosts: result.buildHosts }
    case 'lab_file_missing':
      return { labFile: { kind: 'missing' } }
    case 'cancelled':
      return { job: { kind: 'cancelled' } }
    case 'vendor_choice':
      return { vendorQuestions: result.questions }
    case 'error':
      return { health: { healthy: false, services: [] }, logs: [], stage: 'start', fixBy: 'kovo' }
    case 'ready':
    case 'failed': {
      if (result.kind === 'ready')
        return {
          health: { healthy: true, services: result.services.map(({ name, healthy }) => ({ name, healthy })) },
          logs: [],
          origin: result.origin,
          projectId: result.projectId,
          hostPorts: result.hostPorts,
          externalServices: result.externalServices,
          blockedHosts: result.blockedHosts,
          blockedSummary: blockedHostsSummary(result.blockedHosts, { kind: 'ready' }),
          baseImageRegistries: result.baseImageRegistries,
          credentialChecks: result.credentialChecks,
          vendors: result.vendors,
          database: result.database,
          buildHosts: result.buildHosts,
        }
      return {
        health: {
          healthy: false,
          services: result.services.map(({ name, healthy, check }) => ({ name, healthy, ...(check === undefined ? {} : { check }) })),
        },
        logs: result.services.map(({ name, logTail }) => ({ name, lines: logTail })),
        stage: result.stage,
        fixBy: result.fixBy,
        blockedHosts: result.blockedHosts,
        blockedSummary: blockedHostsSummary(result.blockedHosts, {
          kind: 'failed', stage: result.stage, down: result.services.filter(s => !s.healthy).map(s => s.name),
        }),
        baseImageRegistries: result.baseImageRegistries,
        credentialChecks: result.credentialChecks,
        buildHosts: result.buildHosts,
      }
    }
    default:
      return assertNever(result, 'lab job result')
  }
}
