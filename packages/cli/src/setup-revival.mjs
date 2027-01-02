// @ts-check
// Bringing back what a reboot, an update or `kovo down` took away: is Kovo's stack or the lab setup booted still live, and which
// job (`setup-job-poll.mjs`) restores it. Also the warnings of a restore, which are told once.
import { askBeforeNewServer, UncheckedScansError } from './active-scans.mjs'
import { markRead, peekJob, readJob, takeEnd } from './background-job.mjs'
import { labProjectName } from './lab-boot.mjs'
import { labBootConsent } from './lab-boot-consent.mjs'
import { redactText } from './fix-prompt.mjs'
import { folderNow, hasNoStartRecord, hasOtherFolder, isRestorable, isStoppedByUser, keptLabBootedAt } from './lab-folders.mjs'
import { lastLine, PROJECT_LABEL } from './lab-network.mjs'
import { isReadyOfOlderFiles } from './lab-standing.mjs'
import { labFileOf } from './lab-state.mjs'
import { whyHeld, whyNoBoot, whyOff, whyUnreadable } from './nested-labs.mjs'
import { machineSetToShare, offSinceDown } from './runtime/index.mjs'
import { restartNotice } from './runtime/sick-vm.mjs'
import { askedLater, forgetEnd, jobReport, sayEnd, settleReport } from './reports.mjs'
import { errorFixes, serverOutdated } from './server-pin.mjs'
import {
  appRepo, labBootTask, labJobName, liveLabBoot, onRunning, pollLabTask, pollTask, SETUP_LINES, START_JOB, yesFor,
} from './setup-job-poll.mjs'
import { kovoFixes } from './setup-job-report.mjs'
import { localConnection } from './setup-recovery.mjs'
import { isPassed, labBootedAt, labProjectId, lastLabBoot } from './setup-state.mjs'
import { stackFingerprint, startedStackUnchanged } from './stack-fingerprint.mjs'
import { onlyLooking, resolveStackConfig } from './stack-engine.mjs'
import { startedEngine } from './stack-started.mjs'
import { assertNever, isQuestion, lookAtState } from './util.mjs'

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
 * @typedef {{ kind: 'live', lab: 'proven' | 'unproven' }
 *   | { kind: 'issue', result: import('./setup-recovery.mjs').RuntimeIssue } | { kind: 'running', poll: Extract<JobPoll,
 *   { kind: 'running' }> } | JobError} StackRevival `lab: 'proven'`: the recorded
 *   live proof still holds, so neither the engine nor the lab needs a probe
 * @typedef {{ code: string, message: string }} Warning an envelope warning
 * @typedef {{ kind: 'live', warnings: Warning[] } | { kind: 'running', poll: Extract<JobPoll, { kind: 'running' }> }
 *   | { kind: 'failed', result: LabJobResult } | Extract<import('./lab-boot-consent.mjs').LabBootConsent, { kind: 'ask' }>
 *   | StoppedLab | JobError} LabRevival
 *   `live`: `warnings` of the job that brought it back, for the user; `ask`: the lab has to be booted again, and its files
 *   changed since its last boot; `error`: Docker did not say whether Kovo may start it
 */

/** @typedef {{ kind: 'stopped', repo: string, off: import('./nested-labs.mjs').Off | null }} StoppedLab Kovo does not start it by itself
 *   (`setup-lab-stopped.mjs` says why). `off`: its folder is another one now, or may be; null: the user stopped it */
/** @typedef {(step: 'start' | 'lab_boot') => void} Announce called once a revival starts or joins a step's job */
/**
 * @typedef {Exclude<StackRevival, { kind: 'live' }> | { kind: 'live', lab: 'unproven', note: string | null }} StartRevival
 *   `note`: what the start has to say to the user
 */
/** @typedef {(text: string | null) => void} Tell gets what a start has to say to the user, as soon as it is read; null: nothing */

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
 * @param {JobDeps} deps @param {number} deadline @param {Announce} announce @param {JobReader} reader @param {Tell} tell
 * @returns {Promise<StackRevival>}
 */
export const reviveStack = async (local, home, state, deps, deadline, announce, reader, tell) =>
  isPassed(state.steps.start)
    ? bringStackUp(local, home, state, deps, deadline, announce, onRunning(reader), tell)
    : { kind: 'live', lab: 'unproven' }

/**
 * {@link reviveStack}, and setup's start step itself. That a start job ended well says only that Kovo was started once, also when nobody
 * has read it yet: whether Kovo runs now, Kovo is asked. When it does, what that start has to say is told as it stands (`reports.mjs`).
 * Else a new start takes its place. Before any such end Kovo is started.
 * @param {JobCtx} local @param {string} home @param {SetupState} state @param {JobDeps} deps @param {number} deadline
 * @param {Announce} announce @param {ReturnType<typeof onRunning>} whileRunning @param {Tell} tell @returns {Promise<StackRevival>}
 */
export async function bringStackUp(local, home, state, deps, deadline, announce, whileRunning, tell) {
  const start = async () => {
    // This one looks for itself. Why one failed is still told.
    await settleReport(local, home, jobReport(START_JOB), deps, async () => 'no')
    // It asked about a scan that can be over by now: the new one asks anew.
    forgetEnd(local, home, START_JOB, end => end.kind === 'finished' && end.result.kind === 'error' && isAboutScan(end.result))
    const task = { kind: /** @type {const} */ ('start'), ...(local.force ? { force: /** @type {const} */ (true) } : {}) }
    let started
    try {
      started = startRevival(await pollTask(local, home, task, deps, deadline, whileRunning))
    } catch (error) {
      const asks = isQuestion(error) ? asQuestion(error) : null
      if (asks === null || !isAboutScan(asks)) throw error
      return asks
    }
    if (started.kind !== 'live') return started
    tell(started.note)
    return { kind: started.kind, lab: started.lab }
  }
  // A start under way owns the whole recovery, also once the server already answers.
  if (peekJob(home, START_JOB, local.now())?.kind === 'running') {
    announce('start')
    return start()
  }
  const isFirst = !isPassed(state.steps.start)
  await settleReport(local, home, jobReport(START_JOB), deps, askedLater)
  const left = readJob(home, START_JOB)
  const job = left?.kind === 'finished' && left.result.kind === 'ready' ? left : null
  /** @param {'proven' | 'unproven'} lab @returns {StackRevival} */
  const live = lab => {
    sayEnd(local, home, START_JOB, tell)
    return { kind: 'live', lab }
  }
  const recorded = labRecorded(state)
  const repo = appRepo(state)
  const jobRuns = repo !== null && labJobRunning(home, repo, local.now())
  const isDamaged = lookAtState(home).kind === 'damaged'
  const isOlder = !isDamaged && !jobRuns && serverOutdated(local, home)
  const asks = isOlder ? await askForServer(local, home) : null
  if (asks !== null) return asks
  if (isFirst && job === null) return start()
  // The step took that long.
  if (isFirst && job?.finishedAt !== undefined) local.onJobEnded?.(Math.max(0, Math.floor(job.finishedAt - job.startedAt)))
  // The start job repairs it, or asks: until then nothing says where the server is.
  if (isDamaged) {
    announce('start')
    return start()
  }
  // The start job also moves the sandbox of an older Kovo to one that shares no folders (`sandbox-folders.mjs`).
  const outdated = isOlder || (!jobRuns && (await machineSetToShare(local, startedEngine(home))))
  const [health, proven] = await Promise.all([
    deps.checkHealth(local, localConnection(local, home)),
    recorded !== null && !jobRuns && !outdated ? deps.liveProof.holds(local, home, recorded) : false,
  ])
  const healthy = health.ok && !outdated
  if (healthy && (recorded === null || jobRuns || proven)) return live(proven ? 'proven' : 'unproven')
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
      return live('unproven')
    }
  }
  return start()
}

/**
 * What setup asks before the start job puts the server of this CLI in the place of an older one; null when the server names no scan in the
 * way. Asked here anew by each call, as the end of a job could be read after the scan. This call only looks: where the server is cut off,
 * the job asks, once it has brought back what is missing, such as Docker or the port of the dashboard. A server that hangs is asked about
 * here: waiting for it takes longer than a call waits for its job.
 * @param {JobCtx} local @param {string} home @returns {Promise<JobError | null>}
 */
async function askForServer(local, home) {
  try {
    await askBeforeNewServer(onlyLooking(local), resolveStackConfig(local, home), { json: true, force: local.force }, SETUP_LINES)
    return null
  } catch (error) {
    if (error instanceof UncheckedScansError && error.isCutOff) return null
    if (!isQuestion(error)) throw error
    return asQuestion(error)
  }
}

/** @param {import('./util.mjs').CliError} error that asks the user something @returns {JobError} */
const asQuestion = error => ({ kind: 'error', reason: error.message, status: 'needs_human', fixes: errorFixes(error) })

/** Is it the question of {@link askBeforeNewServer}? @param {Pick<JobError, 'fixes'>} asks */
const isAboutScan = ({ fixes }) => fixes.some(({ command }) => command === SETUP_LINES.now)

/** The repo setup booted a lab from, so reviving it probes the lab through the engine. @param {SetupState} state */
export const labRecorded = state => (isPassed(state.steps.lab_boot) ? appRepo(state) : null)

/** The per-lab job (a boot or a restore) is at work. @param {string} home @param {string} repo @param {number} now */
const labJobRunning = (home, repo, now) => peekJob(home, labJobName(repo), now)?.kind === 'running'

/** @typedef {Pick<JobCtx, 'now' | 'sameApp'>} Asked */

/**
 * Its path leads to another folder than at its last start, and no job is starting it.
 * @param {Asked} ctx @param {string} home @param {string} repo
 */
const leadsAway = (ctx, home, repo) => !labJobRunning(home, repo, ctx.now()) && ['elsewhere', 'back'].includes(placeOf(ctx, home, repo))

/**
 * As `folderNow` says; `same` too when the user has said that the folder there is the lab's.
 * @param {Asked} ctx @param {string} home @param {string} repo
 */
function placeOf(ctx, home, repo) {
  const { kind } = folderNow(home, labProjectName(repo), repo)
  return (kind === 'back' || kind === 'unclear') && yesFor(ctx, home, repo) !== null ? 'same' : kind
}

/**
 * Only somebody starts it: the user stopped it, or nothing says which folder it was last started with.
 * @param {Asked} ctx @param {string} home @param {string} repo
 */
function waitsForUser(ctx, home, repo) {
  const project = labProjectName(repo)
  return isStoppedByUser(home, project) || placeOf(ctx, home, repo) === 'unclear' ||
    (hasNoStartRecord(home, project) && yesFor(ctx, home, repo) === null)
}

/** @param {JobCtx} ctx @param {string} home @param {string} repo @returns {StoppedLab} */
const stoppedLab = (ctx, home, repo) => ({ kind: 'stopped', repo, off: whyHeld(ctx, home, repo) })

/**
 * The question about a first start that did not end tells how its job ended: when that was killed, the next `kovo lab boot` starts one.
 * @param {JobCtx} ctx @param {string} home @param {string} repo @param {Awaited<ReturnType<typeof whyOff>>} off
 * @returns {StoppedLab | JobError | null}
 */
function heldBy(ctx, home, repo, off) {
  if (off === null) return null
  if (off.kind === 'unfinished') markRead(ctx, home, labJobName(repo), end => end.kind === 'crashed')
  return off.kind === 'unknown' ? { kind: 'error', reason: off.reason, fixes: [] } : { kind: 'stopped', repo, off }
}

/**
 * What keeps Kovo from starting this lab by itself, whatever its job left; null when nothing does. Docker is asked about a lab without any
 * record (`whyOff`), so call it only while Kovo's machine is on. `error`: Docker did not say.
 * @param {JobCtx} ctx @param {string} home @param {string} repo @param {JobDeps} deps @returns {Promise<StoppedLab | JobError | null>}
 */
export const labHeld = async (ctx, home, repo, deps) =>
  heldBy(ctx, home, repo, await whyOff(ctx, () => deps.labEngine(ctx, home), home, repo, { sameApp: yesFor(ctx, home, repo) }))

/** {@link labHeld} for a lab that would be booted (`whyNoBoot`). @type {typeof labHeld} */
const bootHeld = async (ctx, home, repo, deps) =>
  heldBy(ctx, home, repo, await whyNoBoot(ctx, () => deps.labEngine(ctx, home), home, repo, { sameApp: yesFor(ctx, home, repo) }))

/**
 * Is the lab setup booted running? The one answer `kovo status` and `kovo setup` share (no booted lab: nothing is down).
 * While a job is still bringing the lab up its answer is known, so nothing is probed; a recorded proof that still holds
 * needs no full probe, and a full probe that finds the lab live records that proof (containers read before the probe:
 * one that restarts meanwhile breaks it).
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {JobDeps} deps @param {number} deadline
 * @returns {Promise<import('./lab-restore.mjs').LabLiveness | { kind: 'job_running' } | StoppedLab | JobError>}
 */
export async function labLiveness(ctx, home, state, deps, deadline) {
  const repo = labRecorded(state)
  if (repo === null) return { kind: 'live' }
  if (whyUnreadable(home, repo) !== null || leadsAway(ctx, home, repo)) return stoppedLab(ctx, home, repo)
  const live = await probeLab(ctx, home, repo, deps, deadline)
  // How a boot that somebody asked for ended is told first.
  const isTold = liveLabBoot(home, repo, ctx.now()) === null
  const held = live.kind === 'unrecorded' && isTold ? await labHeld(ctx, home, repo, deps) : null
  if (held !== null) return held
  const isDown = live.kind === 'down' || live.kind === 'part_off' || live.kind === 'unrecorded'
  // One that runs is live: whether it may go on, `lab-without-record.mjs` decides. Only a new start has to be asked for.
  if (isDown && waitsForUser(ctx, home, repo)) return stoppedLab(ctx, home, repo)
  // Its data is in Docker, and nobody has said that the folder there now is to go on with it. While Kovo is off nobody asks Docker.
  const mayAsk = isDown && isTold && hasOtherFolder(home, labProjectName(repo), repo) && !(await offSinceDown(ctx, home))
  return (mayAsk ? await labHeld(ctx, home, repo, deps) : null) ?? live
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
 * Does this answer of {@link labLiveness} bear out a "ready" that the lab's job left? @param {Awaited<ReturnType<typeof labLiveness>>} live
 * @returns {import('./reports.mjs').Still} `not_known`: Docker did not say it
 */
function isStillReady({ kind }) {
  if (kind === 'error') return 'not_known'
  return ['down', 'part_off', 'unrecorded', 'stopped'].includes(kind) ? 'no' : 'yes'
}

/**
 * Before a lab boot (`kovo lab boot`, or setup's first) takes the end an earlier job left unread (`settleReport`): forget a "ready" when
 * that lab is down by now (e.g. a reboot) or is made of older files (`isReadyOfOlderFiles`), so the caller boots afresh. That "ready" proves
 * `repo`'s lab was booted even where setup recorded no boot of it (another `--repo`, or a first boot nobody polled to its end), so
 * {@link labLiveness} is asked about `repo` as a booted app. Without such a "ready" nothing is probed. `kovo lab boot` has forgotten the end of a restore
 * by now (`dropEndedRestore`); setup's lab step may be waiting on that very restore ({@link setupLabTask}).
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {string} repo @param {JobDeps} deps
 * @param {number} deadline
 * @returns {Promise<'boot_anew' | 'as_it_is'>} `boot_anew`: it was of older files, which a restore would bring back
 */
export async function dropReadyOfDownLab(ctx, home, state, repo, deps, deadline) {
  let isOlder = false
  const left = await settleReport(ctx, home, jobReport(labJobName(repo)), deps, async () => {
    if ((isOlder = isReadyOfOlderFiles(ctx, home, repo))) return 'no'
    /** @type {SetupState['steps']} */
    const steps = { ...state.steps, lab_boot: { status: 'done', at: new Date(ctx.now()).toISOString(), details: {} } }
    return isStillReady(await labLiveness(ctx, home, { ...state, app: { kind: 'repo', path: repo }, steps }, deps, deadline))
  })
  return isOlder && left.kind === 'over' ? 'boot_anew' : 'as_it_is'
}

/** A start job poll as a stack revival. @param {JobPoll<StartResult>} poll @returns {StartRevival} */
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
          return { kind: 'error', reason: result.reason, fixes: kovoFixes(result), ...(result.status ? { status: result.status } : {}) }
        default:
          return assertNever(result, 'start job result')
      }
    }
    default:
      return assertNever(poll, 'job poll')
  }
}

/** The boot setup itself starts: the app's lab file and the default entry, in the project setup already registered. */
export const setupLabBoot = (home, state, repo, sameApp) =>
  labBootTask(repo, {
    composeFile: labFileOf(home, repo), service: null, port: null, projectId: labProjectId(state, repo), learnBuildHosts: false,
    force: false, sameApp,
  })

/** @typedef {Extract<import('./lab-boot-consent.mjs').LabBootConsent, { kind: 'ask' }>} AskFirst its files changed since it last booted */

/**
 * The one rule for the lab of `repo` while it is not known to run, however the user comes back to it (another app before, a new
 * install, `kovo down`): Kovo restores a lab whose record says that a boot completed, because a boot runs the seeds again on the
 * data that was kept, and boots any other. A lab whose files changed since its last boot is somebody's work: only `kovo lab boot`
 * says that it is ready. One that the user stopped waits until somebody asks for it, and one whose path leads to another folder now is
 * the lab of another app. A job at work goes on. What Docker has of a lab that would be booted is not asked here ({@link setupLabWay}).
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {string} repo @param {number} now
 * @returns {{ kind: 'restore' } | { kind: 'boot' } | AskFirst | StoppedLab}
 */
function labWay(ctx, home, state, repo, now) {
  if (whyUnreadable(home, repo) !== null || leadsAway(ctx, home, repo)) return stoppedLab(ctx, home, repo)
  if (liveLabBoot(home, repo, now)) return { kind: 'boot' }
  if (labJobRunning(home, repo, now)) return { kind: 'restore' }
  const project = labProjectName(repo)
  if (waitsForUser(ctx, home, repo)) return stoppedLab(ctx, home, repo)
  const bootedAt = labBootedAt(state, repo) ?? keptLabBootedAt(home, project)
  const last = bootedAt === null ? state : lastLabBoot({ ...state, labBootedAt: bootedAt })
  const consent = labBootConsent(last, repo, labFileOf(home, repo))
  if (consent.kind === 'ask') return consent
  return { kind: isRestorable(home, project) ? 'restore' : 'boot' }
}

/**
 * {@link labWay} for the commands setup and status print: while a lab is kept or was just restored, they lead to setup.
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {number} now @returns {import('./setup-state.mjs').LabReturn}
 */
export function labReturn(ctx, home, state, now) {
  const repo = appRepo(state)
  if (repo === null) return 'boot'
  const { kind } = labWay(ctx, home, state, repo, now)
  return kind === 'ask' ? 'boot' : kind
}

/**
 * {@link labWay} for setup's lab step, and for `kovo status` before it. A boot runs the app at the path of the lab on the data that is
 * there, so before one Docker says whether something of the lab is there (`whyNoBoot`), and before a restore when another folder is at the
 * path; not while a job is at work or the end of a boot is still to be told.
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {string} repo @param {JobDeps} deps
 * @returns {Promise<ReturnType<typeof labWay> | JobError>}
 */
export async function setupLabWay(ctx, home, state, repo, deps) {
  const way = labWay(ctx, home, state, repo, ctx.now())
  if (labJobRunning(home, repo, ctx.now()) || liveLabBoot(home, repo, ctx.now()) !== null) return way
  if (way.kind === 'ask') return (await labHeld(ctx, home, repo, deps)) ?? way
  return way.kind === 'stopped' ? way : (await bootHeld(ctx, home, repo, deps)) ?? way
}

/**
 * What setup's lab step starts, by {@link setupLabWay}. A lab whose containers are gone, with the sandbox for example, is booted; when
 * Docker does not say whether they are, nothing starts. A job that runs or ended unread is what the caller polls, so Docker is
 * not asked.
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {string} repo @param {JobDeps} deps
 * @param {Awaited<ReturnType<typeof dropReadyOfDownLab>>} left
 * @returns {Promise<Extract<JobTask, { kind: 'lab_boot' | 'lab_restore' }> | AskFirst | StoppedLab | JobError>}
 */
export async function setupLabTask(ctx, home, state, repo, deps, left) {
  const way = await setupLabWay(ctx, home, state, repo, deps)
  if (way.kind === 'ask' || way.kind === 'stopped' || way.kind === 'error') return way
  const sameApp = yesFor(ctx, home, repo)
  if (way.kind === 'boot' || left === 'boot_anew') return setupLabBoot(home, state, repo, sameApp)
  const project = labProjectName(repo)
  const job = peekJob(home, labJobName(repo), ctx.now())
  if (job !== null && job.kind !== 'crashed') return { kind: 'lab_restore', repo, sameApp }
  const there = await deps.labEngine(ctx, home).docker(['ps', '-aq', '--filter', `label=${PROJECT_LABEL}=${project}`])
  if (there.code !== 0) {
    const reason = `Kovo did not start the lab it kept, because Docker did not list its containers: ${redactText(lastLine(there))}`
    return { kind: 'error', reason, fixes: [] }
  }
  // Whose its volumes are, `setupLabWay` has asked.
  return there.stdout.trim() !== '' ? { kind: 'lab_restore', repo, sameApp } : setupLabBoot(home, state, repo, sameApp)
}

/**
 * What brings the lab setup booted back: nothing when all of it still runs, the restore of the recorded lab (which starts what is off
 * and leaves the rest running), or, when Kovo has
 * no record of it (`kovo lab down`, a lost write), what {@link labWay} says: a new boot, unless its files changed. The one decision
 * the start job and `kovo setup` share. A "ready" the lab's job left unread before the lab went down is dropped.
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {JobDeps} deps @param {number} deadline
 * @returns {Promise<{ kind: 'live' } | { kind: 'job', task: Extract<JobTask, { kind: 'lab_boot' | 'lab_restore' }> }
 *   | AskFirst | StoppedLab | JobError>}
 */
export async function labRecovery(ctx, home, state, deps, deadline) {
  const repo = labRecorded(state)
  if (repo === null) return { kind: 'live' }
  const live = await labLiveness(ctx, home, state, deps, deadline)
  await settleReport(ctx, home, jobReport(labJobName(repo)), deps, async () => isStillReady(live))
  switch (live.kind) {
    case 'live':
      return { kind: 'live' }
    case 'stopped':
    case 'error':
      return live
    case 'job_running':
    case 'down':
    case 'part_off':
      return { kind: 'job', task: { kind: 'lab_restore', repo, sameApp: yesFor(ctx, home, repo) } }
    case 'unrecorded': {
      const way = await setupLabWay(ctx, home, state, repo, deps)
      return way.kind === 'ask' || way.kind === 'stopped' || way.kind === 'error'
        ? way
        : { kind: 'job', task: setupLabBoot(home, state, repo, yesFor(ctx, home, repo)) }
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
  const poll = await pollLabTask(local, home, recovery.task, deps, deadline, reader)
  return (poll.kind === 'crashed' ? await labHeld(local, home, recovery.task.repo, deps) : null) ?? labRevival(poll)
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
  takeEnd(home, labJobName(repo), now, end => end.kind === 'finished' && end.result.kind === 'ready')
  return warnings
}

/** @param {JobPoll<LabJobResult>} poll @returns {LabRevival} */
export function labRevival(poll) {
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
