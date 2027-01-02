// @ts-check
// The slow setup work as background jobs (`background-job.mjs`): preparing the Windows sandbox (its UAC dialog),
// starting Kovo, booting a lab and restoring a lab after a reboot. The job that makes the sandbox ready starts the one that starts
// Kovo (`startKovoNext`): the user may be signing in, and no call may come for minutes. That one goes on with a lab that is down
// (`takeLabRecovery`), and the last of them checks that a scan worker starts (`checkScans`), so one call after a reboot or an
// update brings back everything. This file is also the detached job's entry point.
// `kovo setup` and `kovo lab boot` start or poll the SAME job per lab (`lab-<slug>`), so the two entry points never boot one
// lab twice at the same time.
// Its siblings: `setup-job-poll.mjs` starts and polls the jobs, `setup-revival.mjs` decides what has to come back, and
// `setup-job-report.mjs` says what a job reports.
import * as fsp from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import {
  awaitJob, detachedSpawner, JOB_SCHEMA, JOB_STARTING, peekJob, publishJob, readJob, startJob, takeJob,
} from './background-job.mjs'
import { askBeforeNewServer } from './active-scans.mjs'
import { redactText } from './fix-prompt.mjs'
import {
  downloadAmount, downloadLabel, imageDownloadSize, loadPrefetchedImages, missingImages, pullFollower,
} from './image-prefetch.mjs'
import { connectedLabRpc, labBoot, labEngine, labProjectName, recordLabHostPorts } from './lab-boot.mjs'
import { refreshLabCopy } from './lab-copy.mjs'
import { markCopyDue } from './lab-files.mjs'
import {
  clearKeptByUninstall, clearStoppedByDown, endTurn, giveTurn, isStoppedByDown, isStoppedByUser, lastStart, markComesBack,
} from './lab-folders.mjs'
import { newsOf, takeLabNews } from './lab-news.mjs'
import { isStartedByUp, labsComingBack, lookOf, setupLabs } from './lab-now.mjs'
import { labLive, labRestore, loopbackPortOpen } from './lab-restore.mjs'
import { shutdownWarning } from './lab-shutdown-warning.mjs'
import { changedMeanwhile, labFilesNow, labMadeOf, recordStanding } from './lab-standing.mjs'
import { loadVendorServices } from './lab-vendor-catalog.mjs'
import { labVmDeps } from './lab-vm.mjs'
import { holdAndTell, refuseThroughLink } from './lab-without-record.mjs'
import { liveProof } from './live-proof.mjs'
import { whyGivesWay, withSaid } from './nested-labs.mjs'
import { removeOlderImages } from './older-images.mjs'
import { outsideFetch } from './outside-request.mjs'
import { beginTurns, leaveOthersOff, settleRestarted, startInTurn, stopHalfLab } from './labs-after-restart.mjs'
import { recordingPull } from './pulled-image-ids.mjs'
import { checkHealth, describeHealth, loadOffAnswer, resolveHome, writeSession } from './rpc.mjs'
import { identityOf } from './process-identity.mjs'
import { offSinceDown, runtimeCommandContext, runtimeFor } from './runtime/index.mjs'
import { joinNotices, restartNotice } from './runtime/sick-vm.mjs'
import * as windows from './runtime/windows.mjs'
import { bootNow, forgetEnd } from './reports.mjs'
import { closeSandboxFolders } from './sandbox-folders.mjs'
import { engineLimits, sandboxUse } from './sandbox-use.mjs'
import { scanWorkerReady } from './scan-worker.mjs'
import { bootId } from './setup-host.mjs'
import { appendSetupLog } from './setup-log.mjs'
import { bootLine, dropOutdatedReady, dropQuestion, keptStart, labJobName, SETUP_LINES, START_JOB } from './setup-job-poll.mjs'
import { localConnection, normalizeRemediation } from './setup-recovery.mjs'
import { labRecorded, labRecovery } from './setup-revival.mjs'
import { isPassed, loadSetupState } from './setup-state.mjs'
import { labSource } from './setup-windows.mjs'
import {
  restartServer,
  readContainerSessionToken,
  resolveStackConfig,
  runStackDocker,
  startStack,
  stoppedDistroError,
} from './stack.mjs'
import { percentOf, withAmount } from './terminal-progress.mjs'
import { recordStartedStack, startedStackUnchanged, stackFingerprint } from './stack-fingerprint.mjs'
import { saidOf } from './full-disk.mjs'
import { errorFixes, serverOutdated } from './server-pin.mjs'
import { repairState } from './state-repair.mjs'
import { assertNever, createContext, isQuestion } from './util.mjs'

export { JOB_WAIT_MS } from './background-job.mjs'
export {
  bootFlags, bootSource, dropOutdatedReady, dropQuestion, dropRuntimeReady, installRuntimeJob, keepYes, keptStart, labBootTask, labJobName,
  liveLabBoot, pollLabTask, readQuestion, settleJobs, throwQuestion, waitsOnHuman, yesFor,
} from './setup-job-poll.mjs'
export {
  askLeftQuestion, dropShownFailures, emitRunning, kovoFixes, LAB_BOOT, LAB_STARTED, labBootEntry, labBootFixes, labData, labJobResult, labOutcome,
  markFailureShown, progressText, runningJobData, stepJobStatus, UAC_THEN, withLastStart, workNow,
} from './setup-job-report.mjs'
export {
  bringStackUp, dropReadyOfDownLab, labHeld, labLiveness, labReturn, labWarnings, reviveLab, reviveStack, setupLabTask, setupLabWay,
  takeRestoreWarnings,
  unreadRestoreWarnings,
} from './setup-revival.mjs'

/**
 * @typedef {ReturnType<typeof createContext> & { stackRuntime?: import('./runtime/index.mjs').ReadyRuntime,
 *   onJobRestarted?: (sentence: string) => void, onJobProgress?: import('./background-job.mjs').OnJobProgress,
 *   onJobEnded?: import('./background-job.mjs').OnJobEnded, sameApp?: SameApp, onDatabaseWork?: (how: string | null) => void,
 *   onNote?: (sentence: string) => void, force?: boolean }} JobCtx
 *   `onJobRestarted`: this command starts a killed job again by itself, and
 *   tells the user so, also that it restarted a sick VM; without it the command reports the job. `sameApp`: the user's yes, given to this
 *   very command, that the folder at the path of the lab is the lab's (`yesFor`). `onDatabaseWork`: see `followWork`.
 *   `onNote`: see `tellPast`. `force`: the user's yes, given to this very command, that a new server ends a scan at work
 * @typedef {import('./lab-folders.mjs').SameApp} SameApp
 * @typedef {import('./background-job.mjs').JobProgress} JobProgress
 * @typedef {import('./terminal-progress.mjs').Amount} Amount
 * @typedef {(label: string, amount: Amount | null) => void} Tell
 * @typedef {import('./background-job.mjs').SpawnJob} SpawnJob
 * @typedef {import('./lab-boot.mjs').LabBootResult} LabBootResult
 * @typedef {(ctx: JobCtx, engine: import('./lab-network.mjs').LabEngine, home: string, repo: string, deadline: number)
 *   => Promise<import('./lab-restore.mjs').LabLiveness>} LabLive `labLive` bound to the host's loopback port check;
 *   `deadline` bounds its wait by the calling command's budget
 * @typedef {import('./setup-windows.mjs').LabCopy | { kind: 'not_copied' }} BootSource where a boot's engine reads the repo;
 *   `not_copied` until the boot has made the copy
 * @typedef {({ kind: 'lab_boot', repo: string, source: BootSource, composeFile: string, service: string | null,
 *   port: number | null, projectId: string | null, learnBuildHosts: boolean, force: boolean,
 *   sameApp: SameApp | null } | { kind: 'lab_restore', repo: string, sameApp: SameApp | null }
 *   | { kind: 'start', force?: true } | { kind: 'runtime' } | { kind: 'labs' }) & { again?: true }} JobTask `runtime`: the Windows
 *   sandbox install (UAC dialog, WSL). `labs`: start each lab that waits at its turn (`startInTurn`).
 *   `again`: setup started this job again after one that was killed. `force`: as in {@link JobCtx}.
 *   `sameApp`: the user's yes to the folder, which only the start of the lab writes down (`beginStart`): until then the lab stays as it is
 * @typedef {{ kind: 'ready', origin: string, note: string | null, past?: string, labNews?: import('./lab-news.mjs').LabNews[] }
 *   | { kind: 'runtime_issue', result: import('./setup-recovery.mjs').RuntimeIssue, labNews?: import('./lab-news.mjs').LabNews[] }
 *   | JobError} StartResult `note`: what the user has to know of this start; `past`: that of it which no later
 *   start finds again (`lab-news.mjs`). `labNews`: what
 *   it did to other labs; absent without any
 * @typedef {{ kind: 'error', reason: string, fixes: import('./lab-network.mjs').KovoFix[], status?: 'needs_human',
 *   labNews?: import('./lab-news.mjs').LabNews[] }} JobError `fixes`:
 *   the commands that resolve it, before the job is retried. `status`: the job did not fail, it asks the user (`CliError.status`), and
 *   whoever reads its end asks that (`throwQuestion`); an error has none
 * @typedef {{ kind: 'cancelled', reason: string }} JobCancelled `kovo lab down` stopped the job (`lab-lock.mjs`), or the lab gave way to
 *   another one in its folder (`whyGivesWay`). Either is said once
 * @typedef {(Exclude<LabBootResult, { kind: 'ready' }> | JobError | JobCancelled
 *   | (Extract<LabBootResult, { kind: 'ready' }> & { hostPorts: import('./lab-vm.mjs').PublishResult }))
 *   & { source?: BootSource, labNews?: import('./lab-news.mjs').LabNews[] }} LabJobResult
 *   `hostPorts`: the lab's published ports forwarded from host 127.0.0.1 (Kovo VM; none on a native engine). `source`: only a
 *   boot that ran to its end has one
 * @typedef {Exclude<import('./setup-recovery.mjs').InstallResult, { kind: 'ready' | 'restart_required' }>
 *   | Extract<import('./setup-recovery.mjs').InstallResult, { kind: 'restart_required', reason: string }>
 *   | { kind: 'restart_required', resumeCommand: string, bootId: string }
 *   | { kind: 'ready', engine: string, restarted: boolean, notice?: string, past?: string,
 *   labNews?: import('./lab-news.mjs').LabNews[] } | JobError} RuntimeJobResult the install result without the ready
 *   runtime's argv functions (the job record is JSON). `restarted`: the engine started again under Kovo and its lab, which
 *   still have to come back. `notice`: a sentence about the sandbox that the user has to know; `past`: as in {@link StartResult}.
 *   `bootId`: the boot of Windows that the restart has to end
 * @typedef {StartResult | LabJobResult | RuntimeJobResult} JobResult every result a job stores. Each reader below switches over
 *   its job's part of it and ends in `assertNever`, so a kind only the writer knows does not compile (`tsconfig.json`)
 * @typedef {{ labBoot: typeof labBoot, labRestore: typeof labRestore, labEngine: typeof labEngine, labRpc: typeof serverRpc,
 *   restartServer: typeof restartServer, bootId: typeof bootId, runtime: typeof runtimeFor, startStack: typeof startStack,
 *   readContainerSessionToken: typeof readContainerSessionToken, loadImages: typeof loadImages,
 *   imageDownloads: typeof imageDownloads, scanWorkerReady: typeof scanWorkerReady,
 *   removeOlderImages: typeof removeOlderImages,
 *   labLive: LabLive, liveProof: typeof liveProof, checkHealth: typeof checkHealth,
 *   sandboxUse: typeof sandboxUse, engineLimits: typeof engineLimits,
 *   importRepo: (ctx: JobCtx, repo: string, onAmount: (amount: Amount | null) => void) => ReturnType<typeof windows.importRepo>,
 *   mirrorLabRepo: typeof labVmDeps.mirrorLabRepo, publishLabPorts: typeof labVmDeps.publishLabPorts,
 *   spawnJob: (ctx: JobCtx, deps: JobDeps) => SpawnJob }} JobDeps
 */

/**
 * What the job of task `T` stores.
 * @template {JobTask} T
 * @typedef {T extends { kind: 'runtime' } ? RuntimeJobResult : T extends { kind: 'start' } ? StartResult : LabJobResult} JobResultOf
 */

/**
 * After a restart, `docker load` the images the background prefetch archived (no-op when none were).
 * @param {JobCtx} local @param {string} home @param {Tell} tell progress label per image
 */
export async function loadImages(local, home, tell) {
  const config = resolveStackConfig(local, home, {}, { forUp: true })
  const wsl = local.stackRuntime?.engine === 'wsl-kovo'
  const docker = args => runStackDocker(local, config, args)
  /** @param {string} archive @param {(bytes: number) => void} onRead */
  const read = (archive, onRead) =>
    wsl
      ? windows.feedDistro(runtimeCommandContext(local), { kind: 'file', path: archive }, ['docker', 'load'], amountOf(onRead))
      : docker(['load', '-i', archive])
  return loadPrefetchedImages({
    home,
    images: [config.kovoImage, config.workerImage],
    docker,
    // Kovo downloaded the archive, so what it brings is pulled by Kovo too.
    load: (archive, image, onRead) => recordingPull(docker, home, image, () => read(archive, onRead)),
    now: local.now,
    onProgress: ({ index, total, mb, unpacking, amount }) =>
      tell(`${unpacking ? 'unpacking' : 'loading'} Kovo image ${index} of ${total} (${mb} MB)`, amount),
  })
}

/** Adds up the pieces of an archive. @param {(bytes: number) => void} onRead @returns {(piece: Buffer) => void} */
function amountOf(onRead) {
  let bytes = 0
  return piece => onRead((bytes += piece.length))
}

/** @typedef {import('./image-prefetch.mjs').ImageDownload} ImageDownload */

/**
 * Kovo's images the engine does not have yet, in the order `startStack` pulls them.
 * @param {JobCtx} local @param {string} home @returns {Promise<ImageDownload[]>}
 */
export async function imageDownloads(local, home) {
  const config = resolveStackConfig(local, home, {}, { forUp: true })
  const docker = args => runStackDocker(local, config, args)
  /** @type {Map<string, import('./image-prefetch.mjs').ImageLayer[]>} */
  const layers = new Map()
  const missing = await missingImages(docker, [config.kovoImage, config.workerImage], async image => {
    const size = await imageDownloadSize(outsideFetch, image)
    if (size !== null) layers.set(image, size.layers)
    return size === null ? null : size.mb
  })
  return missing.map(download => ({ ...download, layers: layers.get(download.image) ?? [] }))
}

/**
 * `ctx` that says when a command it runs downloads one of `downloads`, how many of its parts are here, and when the last of them is there. The pull stays
 * where it is, after the checks of `startStack` that can refuse this Docker.
 * @param {JobCtx} ctx @param {ImageDownload[]} downloads @param {Tell} onDownload
 * @param {() => void} onDone @returns {JobCtx} `ctx` itself when there is nothing to download
 */
function tellDownloads(ctx, downloads, onDownload, onDone) {
  if (downloads.length === 0) return ctx
  /** @param {number} index @param {import('./image-prefetch.mjs').PulledParts} [parts] */
  const tell = (index, parts) =>
    onDownload(downloadLabel("Kovo's images", downloads, index, parts), downloadAmount(downloads, index, parts))
  tell(0)
  /** @type {JobCtx['runner']} */
  const runner = async (command, args, options) => {
    const index = args.at(-2) === 'pull' ? downloads.findIndex(({ image }) => image === args.at(-1)) : -1
    if (index < 0) return ctx.runner(command, args, options)
    tell(index)
    const follow = pullFollower()
    let told = ''
    const onLine = line => {
      const parts = follow(line)
      const news = `${parts.here.size} of ${parts.total}`
      if (news !== told) tell(index, parts)
      told = news
    }
    const result = await ctx.runner(command, args, { ...options, onLine })
    // One that failed may be tried again.
    if (result.code === 0 && index === downloads.length - 1) onDone()
    return result
  }
  return { ...ctx, runner }
}

/**
 * A start of the server in a job waits for as long as the new server is at work on its database, and the progress of the job says so.
 * @param {JobCtx} ctx @param {(progress: JobProgress) => void} onProgress @param {import('./background-job.mjs').StageProgress} stage
 * @returns {JobCtx}
 */
const withDatabaseWork = (ctx, onProgress, stage) =>
  ({ ...ctx, onDatabaseWork: how => onProgress(how === null ? stage : { ...stage, database: how }) })

const SERVER_STARTS = Object.freeze({ label: 'starting the Kovo server', step: 3, total: 3 })
const RUNTIME_STEPS = 2

/**
 * Run one task to completion, publishing progress and the final result. Never throws. Once Kovo is started, the same
 * process goes on with the lab when that is down. Once the sandbox is ready, Kovo is started ({@link startKovoNext}).
 * @param {JobCtx} caller CLI context (`createContext`) @param {string} home @param {string} name @param {JobTask} task
 * @param {JobDeps} deps @param {number} startedAt
 */
export async function runJobTask(caller, home, name, task, deps, startedAt) {
  if (task.kind === 'labs') {
    return startInTurn(caller, lookOf(caller, home, deps), home, startedAt, deps.spawnJob(caller, deps))
  }
  // What this job has to tell about labs goes into its own result, and it gives no answer that tells an end.
  const ctx = { ...caller, labNews: [], namedEnds: [] }
  /** @type {import('./background-job.mjs').JobOwner} */
  let record = { schema: JOB_SCHEMA, pid: process.pid, identity: identityOf(process.pid), task, startedAt }
  let shown = ''
  /**
   * An amount grows with every piece of a file: the record is written once per whole percent.
   * @param {JobProgress} progress
   */
  const onProgress = progress => {
    const now = 'amount' in progress ? `${progress.label} ${progress.step} ${percentOf(progress.amount)}` : ''
    if (now !== '' && now === shown) return
    shown = now
    publishJob(home, name, { ...record, kind: 'running', progress })
  }
  /** The record names the copy from the next progress on. @param {BootSource} source */
  const onSource = source => {
    if (task.kind === 'lab_boot') record = { ...record, task: { ...task, source } }
  }
  const project = task.kind === 'lab_boot' || task.kind === 'lab_restore' ? labProjectName(task.repo) : null
  const before = project === null ? null : lastStart(home, project)
  if (project !== null) {
    // The lab is being started, whoever asked for it. First the record, by which whoever starts the next one knows that.
    onProgress(JOB_STARTING)
    endTurn(home, project)
  }
  if (task.kind === 'lab_restore' && !isStoppedByUser(home, labProjectName(task.repo)))
    markComesBack(home, labProjectName(task.repo), task.repo)
  /** @type {JobResult} */
  let result
  /** @type {Awaited<ReturnType<typeof takeLabRecovery>>} */
  let lab = null
  try {
    result = await executeTask(ctx, home, task, deps, onProgress, onSource)
    if (task.kind === 'start' && result.kind === 'ready') {
      lab = await takeLabRecovery(ctx, home, deps, onProgress)
      const { app } = setupLabs(ctx, home)
      await settleOtherLabs(ctx, home, deps, app)
      // Which ones stay off, and why, each command that reads this end finds out itself.
      await startStoppedLabs(ctx, home, deps, lab === null ? null : lab.repo, 'all')
    }
    // The lab's job goes on from here and checks at its own end.
    if (lab === null) await checkScans(ctx, home, task, result, deps, onProgress)
  } catch (error) {
    // Never cut: the cause of a Docker failure is at the end of its message.
    const reason = redactText(saidOf(error, () => home), { max: Number.POSITIVE_INFINITY })
    const asks = isQuestion(error) ? { status: /** @type {const} */ ('needs_human') } : {}
    // What the job had stopped before it asked is in the reason, too.
    const { labNews } = /** @type {{ labNews?: import('./lab-news.mjs').LabNews[] }} */ (error)
    result = { kind: 'error', reason, fixes: errorFixes(error), ...asks, ...(labNews === undefined ? {} : { labNews }) }
  }
  if (task.kind === 'lab_restore' && result.kind !== 'ready') await stopWhatIsHalf(ctx, home, task.repo, deps, result)
  result = withNews(task, result, takeLabNews(ctx))
  logFailure(home, task, result)
  // Before the end of this job, which the others wait for.
  if (task.kind === 'lab_restore' && isOutOfMemory(result)) await leaveWaitingOff(ctx, home, deps, task.repo)
  if (record.task.kind === 'lab_boot') result = { .../** @type {LabJobResult} */ (result), source: record.task.source }
  const boot = result.kind === 'ready' ? {} : { boot: 'bootId' in result ? result.bootId : await bootNow(ctx, deps) }
  publishJob(home, name, { ...record, kind: 'finished', result, finishedAt: ctx.now(), ...boot })
  // Only now: until then nobody can read how the start ended. One that failed before it began is made again, but not one that gave way.
  const isOver = result.kind === 'ready' || result.kind === 'cancelled'
  if (project !== null && (isOver || lastStart(home, project) !== before)) clearStoppedByDown(home, project)
  // Only now: setup knows when a kept lab last booted from the mark alone, until its own state has a boot or a restore.
  if (task.kind === 'lab_restore' && result.kind === 'ready') clearKeptByUninstall(home, labProjectName(task.repo))
  if (task.kind === 'runtime' && result.kind === 'ready') await startKovoNext(ctx, home, deps)
  if (lab !== null) await runJobTask(ctx, home, lab.name, lab.task, deps, lab.startedAt)
}

/** @param {JobResult} result */
const isOutOfMemory = result => result.kind === 'failed' && result.fixBy === 'sandbox_memory'

/**
 * What a part of a job that has its result already does about labs. Where it fails, the next start of Kovo does it.
 * @param {string} home @param {string} what for the log @param {() => Promise<unknown>} work
 */
async function aside(home, what, work) {
  try {
    await work()
  } catch (error) {
    const reason = redactText(saidOf(error, () => home), { max: Number.POSITIVE_INFINITY })
    appendSetupLog(home, `${what}=error reason=${JSON.stringify(reason)}`)
  }
}

/** @param {JobCtx} ctx @param {string} home @param {string} repo @param {JobDeps} deps @param {JobResult} result */
const stopWhatIsHalf = (ctx, home, repo, deps, result) =>
  aside(home, 'stop_half_lab', async () => {
    const isChosen = setupLabs(ctx, home).app === repo
    await stopHalfLab(ctx, deps.labEngine(ctx, home), home, repo, { isChosen, isOutOfMemory: isOutOfMemory(result) })
  })

/** @param {JobCtx} ctx @param {string} home @param {JobDeps} deps @param {string} full an app folder */
const leaveWaitingOff = (ctx, home, deps, full) =>
  aside(home, 'leave_waiting_off', async () => {
    const starting = labsComingBack(ctx, home).filter(({ repo, plan }) => repo !== full && isStartedByUp(plan)).map(({ repo }) => repo)
    await leaveOthersOff(ctx, deps.labEngine(ctx, home), home, full, starting)
  })

/**
 * {@link settleRestarted} beside the lab of `app`, which the caller brings back. Call it before {@link startStoppedLabs}.
 * @param {JobCtx} ctx @param {string} home @param {Pick<JobDeps, 'labEngine'>} deps @param {string | null} app
 */
export const settleOtherLabs = (ctx, home, deps, app) =>
  settleRestarted(ctx, () => deps.labEngine(ctx, home), home, { chosen: app, left: setupLabs(ctx, home).left })

/**
 * The end of a job, with what it did to other labs. What it could not make sure of after a start, the setup call that finds this job done
 * asks Docker again, and says itself.
 * @param {JobTask} task @param {JobResult} result @param {import('./lab-news.mjs').LabNews[]} all @returns {JobResult}
 */
function withNews(task, result, all) {
  const news = task.kind === 'start' && result.kind === 'ready' ? all.filter(({ code }) => code !== 'lab_may_start') : all
  if (news.length === 0) return result
  const text = news.map(({ message }) => message).join(' ')
  const isLab = task.kind === 'lab_boot' || task.kind === 'lab_restore'
  // How a job ended can be forgotten before anybody reads it (`forgetEnd`); this is said then.
  const apart = { labNews: [...newsOf(result), ...news] }
  if (result.kind === 'error' || result.kind === 'cancelled') return { ...result, ...apart, reason: `${result.reason} ${text}` }
  if (result.kind === 'runtime_issue') return { ...result, ...apart, result: /** @type {typeof result.result} */ (issueWith(result.result, text)) }
  if (isLab) return withSaid(/** @type {any} */ (result), news)
  if (result.kind !== 'ready') return /** @type {JobResult} */ ({ ...issueWith(result, text), ...apart })
  return /** @type {JobResult} */ ({ ...result, ...apart })
}

/** @param {{ kind: string, reason?: string, plan?: string }} issue @param {string} text */
const issueWith = (issue, text) => (issue.kind === 'missing'
  ? { ...issue, plan: `${issue.plan} ${text}` }
  : { ...issue, reason: [issue.reason, text].filter(Boolean).join(' ') })

/**
 * The last part of a job that brought Kovo or the lab back after setup was finished: a new server or engine asks for a new check
 * of a scan worker, and with that check made `kovo status` ends in "complete" without another setup call. An update that passed it
 * has proven itself, so Kovo's older images go. What the check finds
 * is not this job's result: without a pass on record, `kovo status` sends the agent to `kovo setup`, which checks again, says
 * what is wrong and does what helps.
 * @param {JobCtx} ctx @param {string} home @param {JobTask} task @param {JobResult} result @param {JobDeps} deps
 * @param {(progress: JobProgress) => void} onProgress
 */
async function checkScans(ctx, home, task, result, deps, onProgress) {
  if (task.kind === 'runtime' || result.kind !== 'ready') return
  try {
    if (!isPassed(loadSetupState(home, ctx.now()).steps.ready)) return
    onProgress({ label: 'checking that scans can run', step: 0, total: null })
    const worker = await deps.scanWorkerReady(ctx, home, null)
    if (worker.kind === 'started') await deps.removeOlderImages(ctx, home)
    else appendSetupLog(home, `job=${task.kind} scan_worker=${worker.kind} reason=${JSON.stringify(worker.reason)}`)
  } catch (error) {
    if (isQuestion(error)) throw error
    const reason = redactText(/** @type {any} */ (error)?.message ?? error, { max: Number.POSITIVE_INFINITY })
    appendSetupLog(home, `job=${task.kind} scan_worker=error reason=${JSON.stringify(reason)}`)
  }
}

/**
 * Keep why a job failed in `setup.log`: its record is gone once a call has read it. A lab's own failure (`failed`) logs its
 * output itself (`lab-up-failure.mjs`).
 * @param {string} home @param {JobTask} task @param {JobResult} result
 */
function logFailure(home, task, result) {
  const cause = result.kind === 'runtime_issue' ? result.result : result
  if (cause.kind !== 'error' && cause.kind !== 'blocked') return
  const reason = redactText(cause.reason, { max: Number.POSITIVE_INFINITY })
  appendSetupLog(home, `job=${task.kind} result=${cause.kind} reason=${JSON.stringify(reason)}`)
}

/**
 * The sandbox is ready, and setup starts Kovo next: start that job as a call of setup does, and under the same claim, so a call that
 * comes at this very moment starts no second one. Only now, when the sandbox job has ended: until then every look would find two jobs of
 * setup at work. Where such a call would ask first, or this cannot tell, nothing starts: that call finds the same and says it.
 * @param {JobCtx} ctx @param {string} home @param {JobDeps} deps
 */
async function startKovoNext(ctx, home, deps) {
  try {
    if (isPassed(loadSetupState(home, ctx.now()).steps.start)) return
    await refuseThroughLink(ctx, home)
    // An end that nobody has read stays for the call, which goes by it.
    await awaitJob(ctx, home, START_JOB, { kind: 'start' }, {
      spawnJob: deps.spawnJob(ctx, deps), deadline: ctx.now(), yieldOn: () => false, keep: () => true, onRunning: 'report',
    })
  } catch (error) {
    const reason = redactText(/** @type {any} */ (error)?.message ?? error, { max: Number.POSITIVE_INFINITY })
    appendSetupLog(home, `job=runtime next=start result=${isQuestion(error) ? 'asks' : 'error'} reason=${JSON.stringify(reason)}`)
  }
}

/**
 * Kovo runs again: when the lab setup booted is down, take its per-lab job (which `kovo lab boot` and `kovo lab down`
 * respect) before the start job ends, so no poll in between finds nothing running.
 * @param {JobCtx} ctx @param {string} home @param {JobDeps} deps @param {(progress: JobProgress) => void} onProgress
 * @returns {Promise<{ name: string, task: JobTask, startedAt: number, repo: string } | null>} null: nothing this job can do for the lab
 */
async function takeLabRecovery(ctx, home, deps, onProgress) {
  const state = loadSetupState(home, ctx.now())
  if (labRecorded(state) === null) return null
  onProgress({ label: 'checking the lab: whether its app answers Kovo', step: 0, total: null })
  // No caller waits on this probe: only its own grace bounds it.
  const recovery = await labRecovery(ctx, home, state, deps, Number.POSITIVE_INFINITY)
  if (recovery.kind !== 'job') return null
  const { task } = recovery
  const name = labJobName(task.repo)
  const startedAt = ctx.now()
  if (!takeJob(home, name, task, startedAt)) return null
  if (task.kind === 'lab_restore') markComesBack(home, labProjectName(task.repo), task.repo)
  return { name, task, startedAt, repo: task.repo }
}

/**
 * Forget how a restore of this lab ended. Kovo restores a lab by itself, so an old end of that answers nobody who wants the lab started
 * now. A restore at work goes on, and the end of a boot stays: whoever wrote the lab file has to learn it. What the restore did to other
 * labs is said.
 * @param {JobCtx} ctx @param {string} home @param {string} repo
 */
export function dropEndedRestore(ctx, home, repo) {
  forgetEnd(ctx, home, labJobName(repo), (_end, { task }) => task.kind === 'lab_restore')
}

/**
 * Let every lab that has to come back be restored, except the one of `skip` and those that stay off (`labsComingBack`: also when the last boot
 * failed: that is somebody's work, and only who asks for the lab starts it again). From here on each waits for its turn
 * (`labs-after-restart.mjs`), setup's own app first. A boot for which Kovo keeps the user's yes goes on instead, at once. How it ends
 * stays in the job's record for the next command that asks about that lab.
 * @param {JobCtx} ctx @param {string} home @param {JobDeps} deps @param {string | null} skip an app folder
 * @param {'all' | 'untried'} which `untried`: none that is being started, or that a restore was made of since `kovo down`
 * @returns {Promise<{ starting: string[], off: import('./labs-off.mjs').OffLab[] }>} `starting`: also those that wait for their turn.
 *   Who gives the reasons of `off` in an answer takes them through `tellOff`
 */
export async function startStoppedLabs(ctx, home, deps, skip, which) {
  /** @type {import('./labs-off.mjs').OffLab[]} */
  const off = []
  /** @type {string[]} */
  const repos = []
  const spawnJob = deps.spawnJob(ctx, deps)
  for (const { repo, plan } of labsComingBack(ctx, home)) {
    const project = labProjectName(repo)
    if (!isStartedByUp(plan)) {
      // What the answer says stays off does not wait either, for example since before a restart of the computer.
      endTurn(home, project)
      if (plan.kind === 'held' || plan.kind === 'failed') off.push({ repo, reason: plan.reason, isBoot: plan.kind === 'failed' })
      continue
    }
    if (repo === skip || (which === 'untried' && ['starting', 'failed'].includes(plan.kind))) continue
    const kept = keptStart(home, repo)
    if (kept !== null) dropQuestion(ctx, home, repo)
    // From before the lab was stopped.
    dropOutdatedReady(ctx, home, labJobName(repo))
    dropEndedRestore(ctx, home, repo)
    const left = peekJob(home, labJobName(repo), ctx.now())
    // Not any more: somebody has stopped it since, or the memory was not enough.
    const isDue = () => isStoppedByDown(home, project)
    if (!isDue()) continue
    repos.push(repo)
    // Where somebody is starting it right now, that is its start.
    if (kept !== null) await startJob(ctx, home, labJobName(repo), kept, spawnJob, isDue)
    else if (left === null) giveTurn(home, project)
  }
  await beginTurns(ctx, lookOf(ctx, home, deps), home, spawnJob)
  return { starting: repos, off }
}

/** `labSource` for a lab job, with the copy as its progress. */
function copyForEngine(ctx, deps, repo, onProgress) {
  const onCopy = (where, amount) =>
    onProgress(withAmount({ label: `copying the app into ${where}`, step: 0, total: null }, amount))
  return labSource(ctx, deps, deps.runtime(ctx, false), repo, onCopy)
}

/** Calls to the local Kovo server for a lab job. */
const serverRpc = (ctx, home, deps) =>
  connectedLabRpc(ctx, { connect: () => localConnection(ctx, home), remint: () => remintSession(ctx, home, deps) })

/** @param {Exclude<JobTask, { kind: 'labs' }>} task @returns {Promise<StartResult | LabJobResult | RuntimeJobResult>} */
async function executeTask(ctx, home, task, deps, onProgress, onSource) {
  if (task.kind === 'lab_boot') clearKeptByUninstall(home, labProjectName(task.repo))
  switch (task.kind) {
    case 'lab_boot': {
      // `kovo down` stopped Kovo with its machine, and a lab boots with a server only: the user did not have to start that first.
      const off = await offSinceDown(ctx, home)
      // Before a lab stops, which the scan can be at work on. The start of the server looks again.
      const lines = { again: bootLine(ctx, task), now: 'kovo up --force --json' }
      if (!off && serverOutdated(ctx, home)) await askBeforeNewServer(ctx, resolveStackConfig(ctx, home), { json: true }, lines)
      // Before anything else of Kovo starts.
      await holdAndTell(ctx, () => deps.labEngine(ctx, home), home, labProjectName(task.repo))
      if (off || serverOutdated(ctx, home)) {
        /** @type {Tell} */
        const say = (label, amount) => onProgress(withAmount({ label, step: 0, total: null }, amount))
        const label = off ? 'starting Kovo again, which `kovo down` stopped' : 'moving Kovo to the server image this CLI pins'
        const moving = () => say(label, null)
        moving()
        const telling = tellDownloads(ctx, await deps.imageDownloads(ctx, home), say, moving)
        const local = withDatabaseWork(telling, onProgress, { label, step: 0, total: null })
        const moved = await restartAnswering(local, home, deps, lines)
        if (moved.kind === 'failed') return { kind: 'error', reason: moved.reason, fixes: moved.fixes }
      }
      /** @type {{ madeOf: import('./lab-standing.mjs').MadeOf, files: import('./lab-app-files.mjs').AppFiles,
       *   source: import('./setup-windows.mjs').LabCopy }[]} */
      const read = []
      const booted = await withHostPorts(ctx, home, task.repo, deps, await deps.labBoot(ctx, {
        repo: task.repo,
        labSource: async () => {
          const files = labFilesNow(task)
          const madeOf = labMadeOf(ctx, task, files)
          const source = await copyForEngine(ctx, deps, task.repo, onProgress)
          if (source.kind !== 'blocked') {
            onSource(source)
            read.push({ madeOf, files, source })
          }
          return source
        },
        composeFile: task.composeFile,
        service: task.service,
        port: task.port,
        engine: deps.labEngine(ctx, home),
        rpc: serverRpc(ctx, home, deps),
        home,
        onProgress,
        knownProjectId: task.projectId,
        learnBuildHosts: task.learnBuildHosts,
        force: task.force,
        // The task of an older Kovo has none.
        sameApp: task.sameApp ?? null,
        fetch: outsideFetch,
      }))
      const started = read.at(-1)
      if (booted.kind === 'ready' && started !== undefined) {
        const { madeOf, files, source } = started
        recordStanding(home, task.repo, madeOf, { ...booted, source }, changedMeanwhile(files, labFilesNow(task)))
      }
      return withShutdownWarning(ctx, home, task.repo, deps, booted)
    }
    case 'lab_restore': {
      // Before this job had a record, so that the stop did not find it.
      if (isStoppedByUser(home, labProjectName(task.repo)))
        return { kind: 'cancelled', reason: 'The lab was stopped with `kovo lab stop`.' }
      // Setup says itself what is in the way of its own app's.
      const givesWay = setupLabs(ctx, home).app === task.repo ? null : await whyGivesWay(ctx, deps.labEngine(ctx, home), home, task.repo)
      if (givesWay !== null) return { kind: 'cancelled', reason: givesWay }
      // A Mac's lab may have been booted while the sandbox still read the app folder itself.
      if (ctx.platform === 'darwin') markCopyDue(home, labProjectName(task.repo))
      const restored = await deps.labRestore(ctx, {
        repo: task.repo,
        labSource: () => copyForEngine(ctx, deps, task.repo, onProgress),
        engine: deps.labEngine(ctx, home),
        rpc: serverRpc(ctx, home, deps),
        home,
        onProgress,
        sameApp: task.sameApp ?? null,
        fetch: outsideFetch,
      })
      return withShutdownWarning(ctx, home, task.repo, deps, await withHostPorts(ctx, home, task.repo, deps, restored))
    }
    case 'runtime': {
      onProgress({ label: 'preparing the sandbox', step: 1, total: RUNTIME_STEPS })
      // The UAC notice becomes job progress: `setup --json`, `status --json` and the window all read it from there.
      let restarted = false
      const onRuntimeNotice = event => {
        if (event.kind === 'engine_restarting') restarted = true
        onProgress(runtimeProgress(event))
      }
      const host = { ...ctx, onRuntimeNotice, sandboxUse: () => deps.sandboxUse(ctx, home) }
      const result = await deps.runtime(host, false).install()
      if (result.kind === 'restart_required' && !('reason' in result)) return { ...result, bootId: await deps.bootId(ctx) }
      if (result.kind !== 'ready') return result
      const past = restartNotice(result)
      const ready = { kind: /** @type {const} */ ('ready'), engine: result.engine, restarted, ...(past === null ? {} : { past }) }
      // Kovo's VM says when it was restarted or ends with the login, and native Docker when it is the user's own, or
      // Kovo's because the user's is not running.
      const notice = joinNotices([
        past,
        'session' in result && result.session.kind === 'ends_at_logout' ? result.session.notice : null,
        'reuse' in result && result.reuse && result.reuse.kind !== 'fresh' ? result.reuse.notice : null,
      ])
      return notice === undefined ? ready : { ...ready, notice }
    }
    case 'start': {
      onProgress({ label: 'starting the sandbox engine', step: 1, total: 3 })
      // The Kovo VM reports its boot (e.g. after a host restart) as this step's label.
      const onRuntimeNotice = event => event.kind === 'progress' && onProgress({ label: event.label, step: 1, total: 3 })
      const runtime = await deps.runtime({ ...ctx, onRuntimeNotice }, false).ensureRunning()
      if (runtime.kind !== 'ready') return { kind: 'runtime_issue', result: runtime }
      const local = { ...ctx, stackRuntime: runtime }
      const repaired = await repairState(local, home)
      // Before anything else of Kovo starts, also when Docker was on.
      await holdAndTell(local, () => deps.labEngine(local, home), home)
      const where = { engine: runtime.engine, host: runtime.dockerHost }
      const closed = await closeSandboxFolders(local, resolveStackConfig(local, home, {}, { forUp: true }),
        async () => (await deps.sandboxUse(local, home)).scans,
        () => onProgress({ label: 'restarting the sandbox once, without shared folders', step: 1, total: 3 }))
      if (closed.kind === 'failed') return { kind: 'error', reason: closed.reason, fixes: normalizeRemediation(closed.remediation) }
      // The engine runs; an unchanged stack whose server answers needs no image load or `docker compose up`.
      const fingerprint = stackFingerprint(local, home)
      const unchanged =
        !serverOutdated(local, home) &&
        startedStackUnchanged(home, fingerprint) &&
        (await deps.checkHealth(local, localConnection(local, home))).ok
      let starting = local
      if (!unchanged) {
        recordStartedStack(home, { fingerprint: null, ...where })
        onProgress({ label: 'loading the Kovo images', step: 2, total: 3 })
        /** @type {Tell} */
        const bringing = (label, amount) => onProgress(withAmount({ label, step: 2, total: 3 }, amount))
        await deps.loadImages(local, home, bringing)
        const downloads = await deps.imageDownloads(local, home)
        const onServer = () => onProgress(SERVER_STARTS)
        if (downloads.length === 0) onServer()
        starting = withDatabaseWork(tellDownloads(local, downloads, bringing, onServer), onProgress, SERVER_STARTS)
      }
      const { config, note, leftAlone } = unchanged
        ? { config: resolveStackConfig(local, home, {}, { forUp: true }), note: null, leftAlone: null }
        : await deps.startStack(starting, { json: true, force: task.force === true }, SETUP_LINES)
      // The owner session of the server running now (a reset or engine switch may have removed session.json).
      const token = await deps.readContainerSessionToken(local, config)
      writeSession(home, { url: config.url, origin: config.origin, token })
      // Read again: the first start may have given the stack its name.
      recordStartedStack(home, { fingerprint: stackFingerprint(local, home), ...where })
      const past = joinNotices([restartNotice(runtime), repaired, closed.kind === 'restarted' ? closed.notice : null, note])
      const all = joinNotices([past, closed.kind === 'left_open' ? closed.notice : null, leftAlone]) ?? null
      return { kind: 'ready', origin: config.origin, note: all, ...(past === undefined ? {} : { past }) }
    }
    default:
      return assertNever(task, 'job task')
  }
}

/**
 * A runtime notice as the runtime job's progress. A WSL install waiting behind Windows Installer / Windows Update says
 * so in plain words (`windows.WINDOWS_BUSY`), never only "finishing the sandbox".
 * @param {import('./runtime/windows.mjs').RuntimeNotice | import('./runtime/linux.mjs').RuntimeNotice} event
 * @returns {JobProgress}
 */
function runtimeProgress(event) {
  switch (event.kind) {
    case 'progress':
      return withAmount({ label: event.label, step: event.step, total: event.total }, 'amount' in event ? event.amount : null)
    case 'uac_waiting':
      return { label: event.message, step: 1, total: RUNTIME_STEPS }
    case 'uac_settled':
      return { label: 'finishing the sandbox', step: 2, total: RUNTIME_STEPS }
    case 'windows_busy':
      return { label: windows.WINDOWS_BUSY, step: 2, total: RUNTIME_STEPS }
    case 'engine_restarting': {
      const label = `restarting Kovo's Docker so that it can limit containers (${event.names}); Kovo and the lab come back after it`
      return { label, step: 2, total: RUNTIME_STEPS }
    }
    default:
      throw new Error(`unexpected runtime notice ${JSON.stringify(event)}`)
  }
}

/** How long the restarted server gets to answer /health over HTTP. */
const RESTART_HEALTH_WAIT_MS = 90_000

/**
 * Restart the server, then wait until the server answers /health over HTTP: a Kovo VM's loopback
 * port forward accepts TCP while the server inside is still restarting, so an accepted connection proves nothing.
 * @param {JobCtx} ctx @param {string} home @param {JobDeps} deps @param {import('./active-scans.mjs').StartLines} lines
 * @returns {ReturnType<typeof restartServer>}
 */
async function restartAnswering(ctx, home, deps, lines) {
  const restarted = await deps.restartServer(ctx, home, lines)
  if (restarted.kind !== 'started') return restarted
  const conn = localConnection(ctx, home)
  const deadline = ctx.now() + RESTART_HEALTH_WAIT_MS
  for (;;) {
    const health = await deps.checkHealth(ctx, conn, { timeoutMs: 3_000 })
    if (health.ok) return restarted
    if (ctx.now() >= deadline) {
      const seconds = RESTART_HEALTH_WAIT_MS / 1000
      const reason = `Kovo restarted but /health did not answer within ${seconds} s (${describeHealth(health)})`
      const stopped = await stoppedDistroError(ctx, resolveStackConfig(ctx, home), reason)
      return { kind: 'failed', reason: stopped?.message ?? `${reason}.`, fixes: stopped ? errorFixes(stopped) : [] }
    }
    await ctx.sleep(1_000)
  }
}

/** Replace `session.json` with the owner session of the server running now (the stale one was another server's). */
async function remintSession(ctx, home, deps) {
  const config = resolveStackConfig(ctx, home)
  const token = await deps.readContainerSessionToken(ctx, config)
  writeSession(home, { url: config.url, origin: config.origin, token })
}

/**
 * A ready lab on the Kovo VM gets its published ports forwarded to host 127.0.0.1 (`hostPorts`); other results pass.
 * @param {LabJobResult} result
 */
async function withHostPorts(ctx, home, repo, deps, result) {
  if (result.kind !== 'ready') return result
  const hostPorts = await deps.publishLabPorts(ctx, home, repo)
  const forwarded = hostPorts.kind === 'ports' ? hostPorts.ports.filter(p => p.kind === 'forwarded').map(p => p.port) : []
  recordLabHostPorts(home, labProjectName(repo), forwarded)
  return { ...result, hostPorts }
}

/**
 * A lab that runs, with what the user has to know about a shutdown of this computer. Not a part of how the lab stands
 * (`recordStanding`): it is said once.
 * @template {{ kind: string }} R @param {JobCtx} ctx @param {string} home @param {string} repo @param {JobDeps} deps @param {R} result
 * @returns {Promise<R>}
 */
async function withShutdownWarning(ctx, home, repo, deps, result) {
  if (result.kind !== 'ready' || !('warnings' in result)) return result
  try {
    const more = await shutdownWarning(ctx, deps.labEngine(ctx, home), home, labProjectName(repo))
    return more.length === 0 ? result : { ...result, warnings: [.../** @type {object[]} */ (result.warnings), ...more] }
  } catch (error) {
    if (isQuestion(error)) throw error
    // The lab runs, whatever this computer says about its shutdown.
    const reason = redactText(/** @type {any} */ (error)?.message ?? error, { max: Number.POSITIVE_INFINITY })
    appendSetupLog(home, `short_shutdown=error reason=${JSON.stringify(reason)}`)
    return result
  }
}

/** Production job spawner: this module as a detached process with the caller's environment. */
const spawnDetachedJob = ctx => detachedSpawner(fileURLToPath(import.meta.url), ctx.env)

/** Production job ports; `setup-deps.mjs` spreads them into its deps (tests override `spawnJob` to run inline). */
export const jobDeps = {
  labBoot,
  labRestore,
  labEngine,
  labRpc: serverRpc,
  restartServer,
  bootId,
  runtime: runtimeFor,
  startStack,
  readContainerSessionToken,
  loadImages,
  imageDownloads,
  scanWorkerReady,
  removeOlderImages,
  /** @type {LabLive} */
  labLive: (ctx, engine, home, repo, deadline) => labLive(ctx, engine, home, repo, loopbackPortOpen, deadline),
  liveProof,
  checkHealth,
  sandboxUse,
  engineLimits,
  importRepo: (ctx, repo, onAmount) => {
    const home = resolveHome(ctx)
    const distro = /** @type {any} */ ({ ...runtimeCommandContext(ctx), fs: fsp, homedir: () => ctx.homedir })
    const { kovoImage: image } = resolveStackConfig(ctx, home)
    return refreshLabCopy(home, labProjectName(repo), mode => windows.importRepo(distro, repo, { image, mode, onAmount }))
  },
  ...labVmDeps,
  spawnJob: spawnDetachedJob,
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const { home, name, task, startedAt } = JSON.parse(process.argv[2] ?? '{}')
  const ctx = createContext({ env: process.env, stdout: () => {}, stderr: () => {} })
  await Promise.all([loadOffAnswer(), loadVendorServices()])
  await runJobTask(ctx, home, name, task, jobDeps, startedAt)
  process.exit(0)
}
