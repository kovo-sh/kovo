// @ts-check
// What setup's background jobs report: a running job's progress, a crashed or finished one's outcome with the commands that help,
// and the envelope data of both. `kovo setup`, `kovo status` and `kovo lab boot` all take their words from here.
import { dropRead, isStop, markRead, peekJob } from './background-job.mjs'
import { blockedHostsSummary } from './lab-egress.mjs'
import {
  appRepo, labJobName, readQuestion, RUNTIME_JOB, SETUP_AGAIN, START_JOB, throwQuestion, waitsOnHuman, yesFor,
} from './setup-job-poll.mjs'
import { completed, failed, needsHuman, remediation } from './setup-recovery.mjs'
import { setupRunsText } from './setup-lock.mjs'
import { isPassed, nextStep, stoppedData } from './setup-state.mjs'
import { percentOf } from './terminal-progress.mjs'
import { kovoCommand, THIS_COMPUTER } from './user-command.mjs'
import { assertNever } from './util.mjs'

/**
 * @typedef {import('./background-job.mjs').JobProgress} JobProgress
 * @typedef {import('./setup-jobs.mjs').JobResult} JobResult
 * @typedef {import('./setup-jobs.mjs').LabJobResult} LabJobResult
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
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

const RUNNING_WHAT = { runtime: 'Preparing the sandbox', start: 'Starting Kovo', lab_boot: 'Starting the app in the lab' }

/**
 * A setup step's background job is still running: its progress and the command to check again. A job waiting on the
 * Windows permission dialog is needs_human (only the person at the computer can approve it); anything else is ok.
 * @param {Function} emit @param {import('./setup-state.mjs').SetupState} state
 * @param {'runtime' | 'start' | 'lab_boot'} step @param {Extract<JobPoll, { kind: 'running' }>} poll
 */
export function emitRunning(emit, state, step, poll) {
  const human = waitsOnHuman(poll.progress)
  const message = human
    ? `${poll.progress.label} on this computer. ${UAC_THEN} Run \`${SETUP_AGAIN}\` again after approving it.`
    : `Setup in progress: ${RUNNING_WHAT[step]}: ${progressText(poll.progress)}. Run \`${SETUP_AGAIN}\` again in about 30 seconds.`
  const fix = human ? 'Check setup progress after approving the Windows permission prompt' : 'Check setup progress again'
  return emit(
    human ? 'needs_human' : 'ok',
    message,
    { ...stoppedData(state, { kind: 'running', step, command: SETUP_AGAIN }), job: runningJobData(poll) },
    [remediation(fix, SETUP_AGAIN)],
  )
}

/** A lab job poll as a finished lab result (a crash becomes an error result).
 * @param {JobPoll<LabJobResult>} poll @returns {LabJobResult}
 */
export const labJobResult = poll =>
  poll.kind === 'finished'
    ? poll.result
    : { kind: 'error', reason: poll.kind === 'crashed' ? poll.reason : 'The lab job is still running.', fixes: [] }

/** "building web (step 3 of 7)" @param {JobProgress} progress */
export function progressText(progress) {
  if (progress.step < 1) return `${progress.label}`
  return progress.total === null
    ? `${progress.label} (step ${progress.step})`
    : `${progress.label} (step ${progress.step} of ${progress.total})`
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
 * @param {string} home @param {SetupState} state @param {string} step @param {number} now
 * @param {{ kind: 'crash' } | { kind: 'failure', reason: string }} shown
 */
export function markFailureShown(home, state, step, now, shown) {
  const name = stepJobName(state, step)
  if (name === null) return
  markRead(home, name, now, end => {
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
 * answered, and setup's own job asks again when it is not.
 * @param {string} home @param {SetupState} state @param {number} now
 */
export function askLeftQuestion(home, state, now) {
  for (const step of RESTORED_STEPS) {
    const name = stepJobName(state, step)
    if (name !== null) throwQuestion(readQuestion(home, name, now))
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
 *   | { kind: 'crashed', message: string, job: { kind: 'crashed', reason: string } } | null}
 */
export function stepJobStatus(home, state, step, now) {
  const name = stepJobName(state, step)
  const poll = name ? peekJob(home, name, now) : null
  if (poll === null || poll.kind === 'finished') return null
  if (poll.kind === 'crashed') {
    const message = `${poll.reason} Run \`${SETUP_AGAIN}\` to continue setup.`
    return { kind: 'crashed', message, job: { kind: 'crashed', reason: poll.reason } }
  }
  const job = runningJobData(poll)
  if (waitsOnHuman(poll.progress)) return { kind: 'running', message: `${poll.progress.label}. ${UAC_THEN}`, job }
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
  const command = 'kovo status --json'
  if (run) {
    const step = run.step ?? nextStep(state) ?? 'preflight'
    const { message, job } = setupRunStatus(home, state, run, step, at)
    const data = { setupRun: { kind: 'running', ...run }, ...(job ? { job } : {}), next: { kind: 'running', step, command } }
    return { kind: /** @type {const} */ ('running'), message, data }
  }
  const job = state.restartPending ? null : setupJobStatus(home, state, at.now)
  if (job?.kind !== 'running') return job
  const { message, step } = job
  return { kind: job.kind, message, data: { complete: false, job: job.job, next: { kind: 'running', step, command } } }
}

/** An amount as an agent reads it, with the percentage. @param {JobProgress} progress */
const reportedProgress = progress =>
  'amount' in progress ? { ...progress, amount: { ...progress.amount, percent: percentOf(progress.amount) } } : progress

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
      const health = {
        healthy: result.kind === 'ready',
        services: result.services.map(({ name, healthy }) => ({ name, healthy })),
      }
      if (result.kind === 'ready')
        return {
          health,
          logs: [],
          origin: result.origin,
          projectId: result.projectId,
          hostPorts: result.hostPorts,
          externalServices: result.externalServices,
          warnings: result.warnings,
          blockedHosts: result.blockedHosts,
          blockedSummary: blockedHostsSummary(result.blockedHosts, { kind: 'ready' }),
          baseImageRegistries: result.baseImageRegistries,
          credentialChecks: result.credentialChecks,
          vendors: result.vendors,
          database: result.database,
          buildHosts: result.buildHosts,
        }
      return {
        health,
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
