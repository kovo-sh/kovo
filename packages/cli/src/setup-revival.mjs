// @ts-check
// Bringing back what a reboot, an update or `kovo down` took away: is Kovo's stack or the lab setup booted still live, and which
// job (`setup-job-poll.mjs`) restores it. Also the warnings of a restore, which are told once.
import { dropOutdatedReady, peekJob, readJob } from './background-job.mjs'
import { labProjectName } from './lab-boot.mjs'
import { labBootConsent } from './lab-boot-consent.mjs'
import { redactText } from './fix-prompt.mjs'
import { folderNow, isRestorable, isStoppedByUser, keptLabBootedAt } from './lab-folders.mjs'
import { lastLine, PROJECT_LABEL } from './lab-network.mjs'
import { labFileOf } from './lab-state.mjs'
import { machineSetToShare, offSinceDown } from './runtime/index.mjs'
import { restartNotice } from './runtime/sick-vm.mjs'
import { serverOutdated } from './server-pin.mjs'
import {
  appRepo, labBootTask, labJobName, liveLabBoot, pollLabTask, pollTask, START_JOB,
} from './setup-job-poll.mjs'
import { kovoFixes } from './setup-job-report.mjs'
import { localConnection } from './setup-recovery.mjs'
import { isPassed, labBootedAt, labProjectId, lastLabBoot } from './setup-state.mjs'
import { stackFingerprint, startedStackUnchanged } from './stack-fingerprint.mjs'
import { startedEngine } from './stack-started.mjs'
import { assertNever } from './util.mjs'

/**
 * @template {JobResult} [R=JobResult]
 * @typedef {import('./background-job.mjs').JobPoll<R>} JobPoll
 */

/**
 * @typedef {import('./setup-job-poll.mjs').JobReader} JobReader
 * @typedef {import('./setup-jobs.mjs').JobCtx} JobCtx
 * @typedef {import('./setup-jobs.mjs').JobDeps} JobDeps
 * @typedef {import('./setup-jobs.mjs').JobError} JobError
 * @typedef {import('./setup-jobs.mjs').JobResult} JobResult
 * @typedef {import('./setup-jobs.mjs').JobTask} JobTask
 * @typedef {import('./setup-jobs.mjs').LabJobResult} LabJobResult
 * @typedef {import('./setup-jobs.mjs').StartResult} StartResult
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 * @typedef {{ kind: 'live', lab: 'proven' | 'unproven', note: string | null }
 *   | { kind: 'issue', result: import('./setup-recovery.mjs').RuntimeIssue } | { kind: 'running', poll: Extract<JobPoll,
 *   { kind: 'running' }> } | JobError} StackRevival `lab: 'proven'`: the recorded
 *   live proof still holds, so neither the engine nor the lab needs a probe. `note`: what the start that brought it back has to say
 * @typedef {{ code: string, message: string }} Warning an envelope warning
 * @typedef {{ kind: 'live', warnings: Warning[] } | { kind: 'running', poll: Extract<JobPoll, { kind: 'running' }> }
 *   | { kind: 'failed', result: LabJobResult } | Extract<import('./lab-boot-consent.mjs').LabBootConsent, { kind: 'ask' }>
 *   | StoppedLab} LabRevival
 *   `live`: `warnings` of the job that brought it back, for the user; `ask`: the lab has to be booted again, and its files changed since its last boot
 */

/** @typedef {{ kind: 'stopped', repo: string }} StoppedLab Kovo does not start it by itself (`setup-lab-stopped.mjs` says why): the user stopped
 *   it, or its path leads to another folder now, or may do so */
/** @typedef {(step: 'start' | 'lab_boot') => void} Announce called once a revival starts or joins a step's job */

/**
 * "done" is history, not liveness: after a reboot the engine and server are down. When `start` has passed but
 * /health does not answer, or the stack changed (e.g. a CLI upgrade), run the start job again before any later step
 * talks to the server or the engine. A healthy server that is not the image this CLI pins (a reinstall) is moved the
 * same way, unless a lab job is using it right now. A healthy server does not prove the engine a booted lab is probed through (a
 * dockerd that died can leave its containers serving), so with a lab recorded the engine is proven here first; the
 * proven runtime is kept on `local` so the lab probe that follows does not start it a second time. Two cheap signals
 * replace that proof: the containers the last full probe saw still run (`live-proof.mjs`), or a lab job is driving the
 * engine right now.
 * @param {JobCtx} local setup context (KOVO_HOME set) @param {string} home @param {SetupState} state setup state
 * @param {JobDeps} deps @param {number} deadline @param {Announce} announce @param {JobReader} reader
 * @returns {Promise<StackRevival>}
 */
export async function reviveStack(local, home, state, deps, deadline, announce, reader) {
  if (!isPassed(state.steps.start)) return { kind: 'live', lab: 'unproven', note: null }
  const start = async () => startRevival(await pollTask(local, home, { kind: 'start' }, deps, deadline, reader))
  // A start under way owns the whole recovery, also once the server already answers.
  if (peekJob(home, START_JOB, local.now())?.kind === 'running') {
    announce('start')
    return start()
  }
  const recorded = labRecorded(state)
  const repo = appRepo(state)
  const jobRuns = repo !== null && labJobRunning(home, repo, local.now())
  // The start job also moves the sandbox of an older Kovo to one that shares no folders (`sandbox-folders.mjs`).
  const outdated = !jobRuns && (serverOutdated(local, home) || (await machineSetToShare(local, startedEngine(home))))
  const [health, proven] = await Promise.all([
    deps.checkHealth(local, localConnection(local, home)),
    recorded !== null && !jobRuns && !outdated ? deps.liveProof.holds(local, home, recorded) : false,
  ])
  const healthy = health.ok && !outdated
  if (healthy && (recorded === null || jobRuns || proven)) return { kind: 'live', lab: proven ? 'proven' : 'unproven', note: null }
  announce('start')
  if (healthy) {
    const runtime = await deps.runtime(local, false).ensureRunning()
    // The start job would report the same engine issue after the same wait.
    if (runtime.kind !== 'ready') return { kind: 'issue', result: runtime }
    const restarted = restartNotice(runtime)
    // The server answered before the VM was restarted: the start job waits for it, and then brings the lab back.
    if (restarted !== null) local.onJobRestarted?.(restarted)
    else if (startedStackUnchanged(home, stackFingerprint({ ...local, stackRuntime: runtime }, home))) {
      local.stackRuntime = runtime
      return { kind: 'live', lab: 'unproven', note: null }
    }
  }
  dropOutdatedReady(home, START_JOB, local.now())
  return start()
}

/** The repo setup booted a lab from (not a running URL), so reviving it probes the lab through the engine. @param {SetupState} state */
export const labRecorded = state => (isPassed(state.steps.lab_boot) ? appRepo(state) : null)

/** The per-lab job (a boot or a restore) is at work. @param {string} home @param {string} repo @param {number} now */
const labJobRunning = (home, repo, now) => peekJob(home, labJobName(repo), now)?.kind === 'running'

/** Its path leads to another folder than at its last start, and no job is starting it. @param {string} home @param {string} repo @param {number} now */
const leadsAway = (home, repo, now) => !labJobRunning(home, repo, now) && ['elsewhere', 'back'].includes(placeOf(home, repo))

/** @param {string} home @param {string} repo */
const placeOf = (home, repo) => folderNow(home, labProjectName(repo), repo).kind

/**
 * Is the lab setup booted running? The one answer `kovo status` and `kovo setup` share (no booted lab: nothing is down).
 * While a job is still bringing the lab up its answer is known, so nothing is probed; a recorded proof that still holds
 * needs no full probe, and a full probe that finds the lab live records that proof (containers read before the probe:
 * one that restarts meanwhile breaks it).
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {JobDeps} deps @param {number} deadline
 * @returns {Promise<import('./lab-restore.mjs').LabLiveness | { kind: 'job_running' } | StoppedLab>}
 */
export async function labLiveness(ctx, home, state, deps, deadline) {
  const repo = labRecorded(state)
  if (repo === null) return { kind: 'live' }
  if (leadsAway(home, repo, ctx.now())) return { kind: 'stopped', repo }
  const live = await probeLab(ctx, home, repo, deps, deadline)
  const isDown = live.kind === 'down' || live.kind === 'part_off' || live.kind === 'unrecorded'
  // What runs of a lab whose folder is unclear goes on; only a new start has to be asked for.
  return isDown && (isStoppedByUser(home, labProjectName(repo)) || placeOf(home, repo) === 'unclear') ? { kind: 'stopped', repo } : live
}

/**
 * @param {JobCtx} ctx @param {string} home @param {string} repo @param {JobDeps} deps @param {number} deadline
 * @returns {Promise<import('./lab-restore.mjs').LabLiveness | { kind: 'job_running' }>}
 */
async function probeLab(ctx, home, repo, deps, deadline) {
  if (labJobRunning(home, repo, ctx.now())) return { kind: 'job_running' }
  // Asking Docker would start the machine again, for an answer that is known.
  if (await offSinceDown(ctx, home)) return { kind: 'down', reason: 'Kovo is off since `kovo down`' }
  if (await deps.liveProof.holds(ctx, home, repo)) return { kind: 'live' }
  const engine = deps.labEngine(ctx, home)
  const seen = await deps.liveProof.observe(engine, home, repo)
  const live = await deps.labLive(ctx, engine, home, repo, deadline)
  if (live.kind === 'live' && seen.kind === 'observed') await deps.liveProof.save(ctx, home, repo, seen)
  return live
}

/**
 * {@link labLiveness}; when the lab is down, a "ready" its job left unread is from before that and is forgotten.
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {JobDeps} deps @param {number} deadline
 */
async function labLivenessDroppingReady(ctx, home, state, deps, deadline) {
  const live = await labLiveness(ctx, home, state, deps, deadline)
  const repo = labRecorded(state)
  if (repo !== null && ['down', 'part_off', 'unrecorded', 'stopped'].includes(live.kind)) dropOutdatedReady(home, labJobName(repo), ctx.now())
  return live
}

/**
 * Before a lab boot (`kovo lab boot`, or setup's first) takes the "ready" an earlier job left unread: forget it when that
 * lab is down by now (e.g. a reboot), so the caller boots afresh. That "ready" proves `repo`'s lab was booted even where
 * setup recorded no boot of it (another `--repo`, or a first boot nobody polled to its end), so {@link labLiveness} is
 * asked about `repo` as a booted app. Without such a "ready" nothing is probed. The "ready" of a restore nobody polled
 * to its end answers no `kovo lab boot`: the lab files may have changed since. Setup asks about those itself
 * (`labBootConsent`), and its lab step may be waiting on that very restore ({@link setupLabTask}).
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {string} repo @param {JobDeps} deps
 * @param {number} deadline @param {'setup' | 'lab_boot'} caller
 */
export async function dropReadyOfDownLab(ctx, home, state, repo, deps, deadline, caller) {
  const left = peekJob(home, labJobName(repo), ctx.now())
  if (left?.kind !== 'finished' || left.result.kind !== 'ready') return
  if (caller === 'lab_boot' && readJob(home, labJobName(repo))?.task?.kind === 'lab_restore')
    return dropOutdatedReady(home, labJobName(repo), ctx.now())
  /** @type {SetupState['steps']} */
  const steps = { ...state.steps, lab_boot: { status: 'done', at: new Date(ctx.now()).toISOString(), details: {} } }
  await labLivenessDroppingReady(ctx, home, { ...state, app: { kind: 'repo', path: repo }, steps }, deps, deadline)
}

/** A start job poll as a stack revival. @param {JobPoll<StartResult>} poll @returns {StackRevival} */
export function startRevival(poll) {
  switch (poll.kind) {
    case 'running':
      return { kind: 'running', poll }
    case 'crashed':
      return { kind: 'error', reason: poll.reason, fixes: [] }
    case 'finished': {
      const { result } = poll
      switch (result.kind) {
        case 'ready':
          return { kind: 'live', lab: 'unproven', note: result.note ?? null }
        case 'runtime_issue':
          return { kind: 'issue', result: result.result }
        case 'error':
          return { kind: 'error', reason: result.reason, fixes: kovoFixes(result) }
        default:
          return assertNever(result, 'start job result')
      }
    }
    default:
      return assertNever(poll, 'job poll')
  }
}

/** The boot setup itself starts: the app's lab file and the default entry, in the project setup already registered. */
export const setupLabBoot = (home, state, repo) =>
  labBootTask(repo, {
    composeFile: labFileOf(home, repo), service: null, port: null, projectId: labProjectId(state, repo), learnBuildHosts: false,
    force: false,
  })

/** @typedef {Extract<import('./lab-boot-consent.mjs').LabBootConsent, { kind: 'ask' }>} AskFirst its files changed since it last booted */

/**
 * The one rule for the lab of `repo` while it is not known to run, however the user comes back to it (another app before, a new
 * install, `kovo down`): Kovo restores a lab whose record says that a boot completed, because a boot runs the seeds again on the
 * data that was kept, and boots any other. A lab whose files changed since its last boot is somebody's work: only `kovo lab boot`
 * says that it is ready. One that the user stopped waits until somebody asks for it, and one whose path leads to another folder now is
 * the lab of another app. A job at work goes on.
 * @param {string} home @param {SetupState} state @param {string} repo @param {number} now
 * @returns {{ kind: 'restore' } | { kind: 'boot' } | AskFirst | StoppedLab}
 */
function labWay(home, state, repo, now) {
  if (leadsAway(home, repo, now)) return { kind: 'stopped', repo }
  if (liveLabBoot(home, repo, now)) return { kind: 'boot' }
  if (labJobRunning(home, repo, now)) return { kind: 'restore' }
  const project = labProjectName(repo)
  if (isStoppedByUser(home, project) || placeOf(home, repo) === 'unclear') return { kind: 'stopped', repo }
  const bootedAt = labBootedAt(state, repo) ?? keptLabBootedAt(home, project)
  const last = bootedAt === null ? state : lastLabBoot({ ...state, labBootedAt: bootedAt })
  const consent = labBootConsent(last, repo, labFileOf(home, repo))
  if (consent.kind === 'ask') return consent
  return { kind: isRestorable(home, project) ? 'restore' : 'boot' }
}

/**
 * {@link labWay} for the commands setup and status print: while a lab is kept or was just restored, they lead to setup.
 * @param {string} home @param {SetupState} state @param {number} now @returns {import('./setup-state.mjs').LabReturn}
 */
export function labReturn(home, state, now) {
  const repo = appRepo(state)
  if (repo === null) return 'boot'
  const { kind } = labWay(home, state, repo, now)
  return kind === 'ask' ? 'boot' : kind
}

/**
 * What setup's lab step starts, by {@link labWay}. A lab whose containers are gone, with the sandbox for example, is booted; when
 * Docker does not say whether they are, nothing starts. A job that runs or ended unread is what the caller polls, so Docker is
 * not asked.
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {string} repo @param {JobDeps} deps
 * @returns {Promise<Extract<JobTask, { kind: 'lab_boot' | 'lab_restore' }> | AskFirst | StoppedLab | JobError>}
 */
export async function setupLabTask(ctx, home, state, repo, deps) {
  const way = labWay(home, state, repo, ctx.now())
  if (way.kind === 'ask' || way.kind === 'stopped') return way
  if (way.kind === 'boot') return setupLabBoot(home, state, repo)
  const project = labProjectName(repo)
  const job = peekJob(home, labJobName(repo), ctx.now())
  if (job !== null && job.kind !== 'crashed') return { kind: 'lab_restore', repo }
  const there = await deps.labEngine(ctx, home).docker(['ps', '-aq', '--filter', `label=${PROJECT_LABEL}=${project}`])
  if (there.code !== 0) {
    const reason = `Kovo did not start the lab it kept, because Docker did not list its containers: ${redactText(lastLine(there))}`
    return { kind: 'error', reason, fixes: [] }
  }
  return there.stdout.trim() !== '' ? { kind: 'lab_restore', repo } : setupLabBoot(home, state, repo)
}

/**
 * What brings the lab setup booted back: nothing when all of it still runs, the restore of the recorded lab (which starts what is off
 * and leaves the rest running), or, when Kovo has
 * no record of it (`kovo lab down`, a lost write), what {@link labWay} says: a new boot, unless its files changed. The one decision
 * the start job and `kovo setup` share. A "ready" the lab's job left unread before the lab went down is dropped.
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {JobDeps} deps @param {number} deadline
 * @returns {Promise<{ kind: 'live' } | { kind: 'job', task: Extract<JobTask, { kind: 'lab_boot' | 'lab_restore' }> }
 *   | AskFirst | StoppedLab>}
 */
export async function labRecovery(ctx, home, state, deps, deadline) {
  const repo = labRecorded(state)
  if (repo === null) return { kind: 'live' }
  const live = await labLivenessDroppingReady(ctx, home, state, deps, deadline)
  switch (live.kind) {
    case 'live':
      return { kind: 'live' }
    case 'stopped':
      return live
    case 'job_running':
    case 'down':
    case 'part_off':
      return { kind: 'job', task: { kind: 'lab_restore', repo } }
    case 'unrecorded': {
      const way = labWay(home, state, repo, ctx.now())
      return way.kind === 'ask' || way.kind === 'stopped' ? way : { kind: 'job', task: setupLabBoot(home, state, repo) }
    }
    default:
      throw new Error(`unexpected lab liveness ${JSON.stringify(live)}`)
  }
}

/**
 * A booted lab must still answer from Kovo's network (after a reboot its containers have exited): when it does not, start
 * or join the per-lab background job that brings it back before setup reports ready.
 * @param {JobCtx} local @param {string} home @param {SetupState} state @param {JobDeps} deps @param {number} deadline
 * @param {Announce} announce @param {JobReader} reader @returns {Promise<LabRevival>}
 */
export async function reviveLab(local, home, state, deps, deadline, announce, reader) {
  const recovery = await labRecovery(local, home, state, deps, deadline)
  if (recovery.kind === 'live') return { kind: 'live', warnings: takeRestoreWarnings(home, state, local.now()) }
  if (recovery.kind !== 'job') return recovery
  announce('lab_boot')
  return labRevival(await pollLabTask(local, home, recovery.task, deps, deadline, reader))
}

/**
 * What a lab boot or restore that ended ready has to tell the user. A record an older CLI wrote may have none.
 * @param {{ warnings?: Warning[] }} result @returns {Warning[]}
 */
export const labWarnings = result => (result.warnings ?? []).map(({ code, message }) => ({ code, message }))

/**
 * The warnings of a restore that ended while no `kovo setup` call was waiting for it (it took longer than a call waits,
 * or the start job ran it); null without such a restore. Only looks, so `kovo status` can show them on every call. The
 * "ready" of a `kovo lab boot` is for that command. @param {string} home @param {SetupState} state @returns {Warning[] | null}
 */
export function unreadRestoreWarnings(home, state) {
  const repo = labRecorded(state)
  const left = repo === null ? null : readJob(home, labJobName(repo))
  if (left?.kind !== 'finished' || left.task?.kind !== 'lab_restore' || left.result.kind !== 'ready') return null
  return labWarnings(/** @type {Extract<LabJobResult, { kind: 'ready' }>} */ (left.result))
}

/**
 * {@link unreadRestoreWarnings} for `kovo setup`: the restore's "ready" is taken, so they are told once.
 * @param {string} home @param {SetupState} state @param {number} now @returns {Warning[]}
 */
export function takeRestoreWarnings(home, state, now) {
  const warnings = unreadRestoreWarnings(home, state)
  const repo = labRecorded(state)
  if (warnings === null || repo === null) return []
  dropOutdatedReady(home, labJobName(repo), now)
  return warnings
}

/** @param {JobPoll<LabJobResult>} poll @returns {LabRevival} */
function labRevival(poll) {
  switch (poll.kind) {
    case 'running':
      return { kind: 'running', poll }
    case 'crashed':
      return { kind: 'failed', result: { kind: 'error', reason: poll.reason, fixes: [] } }
    case 'finished':
      return poll.result.kind === 'ready' ? { kind: 'live', warnings: labWarnings(poll.result) } : { kind: 'failed', result: poll.result }
    default:
      return assertNever(poll, 'job poll')
  }
}
