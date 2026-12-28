// @ts-check
// The slow setup work as background jobs (`background-job.mjs`): preparing the Windows sandbox (its UAC dialog),
// starting Kovo, booting a lab and restoring a lab after a reboot. The job that starts Kovo goes on with a lab that is down
// (`takeLabRecovery`), and the last of them checks that a scan worker starts (`checkScans`), so one call after a reboot or an
// update brings back everything. This file is also the detached job's entry point.
// `kovo setup` and `kovo lab boot` start or poll the SAME job per lab (`lab-<slug>`), so the two entry points never boot one
// lab twice at the same time.
import * as fsp from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import {
  awaitJob, detachedSpawner, dropOutdatedReady, dropRead, isStop, JOB_SCHEMA, markRead, peekJob, publishJob, readJob, takeJob,
} from './background-job.mjs'
import { redactText } from './fix-prompt.mjs'
import { imageDownloadMb, loadPrefetchedImages } from './image-prefetch.mjs'
import { blockedHostsSummary } from './lab-egress.mjs'
import {
  connectedLabRpc, labBoot, labEngine, labProjectName, LAB_COMPOSE_FILE, LAB_PROJECT_PREFIX, recordLabHostPorts,
} from './lab-boot.mjs'
import { clearStoppedByDown, labsToBringBack } from './lab-folders.mjs'
import { labBootConsent } from './lab-boot-consent.mjs'
import { labLive, labRestore, loopbackPortOpen } from './lab-restore.mjs'
import { labVmDeps } from './lab-vm.mjs'
import { liveProof } from './live-proof.mjs'
import { checkHealth, describeHealth, writeSession } from './rpc.mjs'
import { identityOf } from './process-identity.mjs'
import { runtimeCommandContext, runtimeFor } from './runtime/index.mjs'
import * as windows from './runtime/windows.mjs'
import { engineLimits, sandboxUse } from './sandbox-use.mjs'
import { scanWorkerReady } from './scan-worker.mjs'
import { appendSetupLog } from './setup-log.mjs'
import { completed, failed, localConnection, needsHuman, remediation } from './setup-recovery.mjs'
import { isPassed, labProjectId, loadSetupState, nextStep, stoppedData } from './setup-state.mjs'
import { labSource } from './setup-windows.mjs'
import {
  enableLocalLab,
  readContainerSessionToken,
  resolveStackConfig,
  runStackDocker,
  startStack,
  stoppedDistroError,
} from './stack.mjs'
import { recordStartedStack, startedStackUnchanged, stackFingerprint } from './stack-fingerprint.mjs'
import { errorFixes, serverOutdated } from './server-pin.mjs'
import { kovoCommand, THIS_COMPUTER } from './user-command.mjs'
import { assertNever, createContext } from './util.mjs'

export { JOB_WAIT_MS } from './background-job.mjs'

export const LAB_BOOT = 'kovo lab boot --json'
/**
 * {@link LAB_BOOT} for one entry service, whose name comes from the tested app's lab file.
 * @param {{ service: string, port: number }} entry @param {{ platform: NodeJS.Platform }} ctx
 */
export const labBootEntry = ({ service, port }, ctx) =>
  kovoCommand(['lab', 'boot', '--json', '--service', service, '--port', String(port)], ctx)

/**
 * @template {JobResult} [R=JobResult]
 * @typedef {import('./background-job.mjs').JobPoll<R>} JobPoll
 */

/**
 * @typedef {ReturnType<typeof createContext> & { stackRuntime?: import('./runtime/index.mjs').ReadyRuntime }} JobCtx
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 * @typedef {import('./background-job.mjs').JobProgress} JobProgress
 * @typedef {import('./background-job.mjs').SpawnJob} SpawnJob
 * @typedef {import('./lab-boot.mjs').LabBootResult} LabBootResult
 * @typedef {(ctx: JobCtx, engine: import('./lab-network.mjs').LabEngine, home: string, repo: string, deadline: number)
 *   => Promise<import('./lab-restore.mjs').LabLiveness>} LabLive `labLive` bound to the host's loopback port check;
 *   `deadline` bounds its wait by the calling command's budget
 * @typedef {import('./setup-windows.mjs').LabCopy | { kind: 'not_copied' }} BootSource where a boot's engine reads the repo;
 *   `not_copied` until the boot has made the copy
 * @typedef {{ kind: 'lab_boot', repo: string, source: BootSource, composeFile: string, service: string | null,
 *   port: number | null, projectId: string | null, learnBuildHosts: boolean }
 *   | { kind: 'lab_restore', repo: string }
 *   | { kind: 'start' } | { kind: 'runtime' }} JobTask `runtime`: the Windows sandbox install (UAC dialog, WSL)
 * @typedef {{ kind: 'ready', origin: string, note: string | null }
 *   | { kind: 'runtime_issue', result: import('./setup-recovery.mjs').RuntimeIssue }
 *   | JobError} StartResult `note`: a sentence about this start that the user has to know
 * @typedef {{ kind: 'error', reason: string, fixes: import('./lab-network.mjs').KovoFix[] }} JobError `fixes`: the
 *   commands that resolve it, before the job is retried
 * @typedef {{ kind: 'cancelled', reason: string }} JobCancelled `kovo lab down` stopped the job (`lab-lock.mjs`)
 * @typedef {(Exclude<LabBootResult, { kind: 'ready' }> | JobError | JobCancelled
 *   | (Extract<LabBootResult, { kind: 'ready' }> & { hostPorts: import('./lab-vm.mjs').PublishResult }))
 *   & { source?: BootSource }} LabJobResult
 *   `hostPorts`: the lab's published ports forwarded from host 127.0.0.1 (Kovo VM; none on a native engine). `source`: only a
 *   boot that ran to its end has one
 * @typedef {Exclude<import('./setup-recovery.mjs').InstallResult, { kind: 'ready' }>
 *   | { kind: 'ready', engine: string, restarted: boolean, notice?: string } | JobError} RuntimeJobResult the install result without the ready
 *   runtime's argv functions (the job record is JSON). `restarted`: the engine started again under Kovo and its lab, which
 *   still have to come back. `notice`: a sentence about the sandbox that the user has to know
 * @typedef {StartResult | LabJobResult | RuntimeJobResult} JobResult every result a job stores. Each reader below switches over
 *   its job's part of it and ends in `assertNever`, so a kind only the writer knows does not compile (`tsconfig.json`)
 * @typedef {{ labBoot: typeof labBoot, labRestore: typeof labRestore, labEngine: typeof labEngine,
 *   enableLocalLab: typeof enableLocalLab, runtime: typeof runtimeFor, startStack: typeof startStack,
 *   readContainerSessionToken: typeof readContainerSessionToken, loadImages: typeof loadImages,
 *   imageDownloads: typeof imageDownloads, scanWorkerReady: typeof scanWorkerReady,
 *   labLive: LabLive, liveProof: typeof liveProof, checkHealth: typeof checkHealth,
 *   sandboxUse: typeof sandboxUse, engineLimits: typeof engineLimits,
 *   importRepo: (ctx: JobCtx, repo: string) => ReturnType<typeof windows.importRepo>,
 *   mirrorLabRepo: typeof labVmDeps.mirrorLabRepo, publishLabPorts: typeof labVmDeps.publishLabPorts,
 *   spawnJob: (ctx: JobCtx, deps: JobDeps) => SpawnJob }} JobDeps
 * @typedef {{ kind: 'live', lab: 'proven' | 'unproven', note: string | null }
 *   | { kind: 'issue', result: import('./setup-recovery.mjs').RuntimeIssue } | { kind: 'running', poll: Extract<JobPoll,
 *   { kind: 'running' }> } | JobError} StackRevival `lab: 'proven'`: the recorded
 *   live proof still holds, so neither the engine nor the lab needs a probe. `note`: what the start that brought it back has to say
 * @typedef {{ code: string, message: string }} Warning an envelope warning
 * @typedef {{ kind: 'live', warnings: Warning[] } | { kind: 'running', poll: Extract<JobPoll, { kind: 'running' }> }
 *   | { kind: 'failed', result: LabJobResult } | Extract<import('./lab-boot-consent.mjs').LabBootConsent, { kind: 'ask' }>} LabRevival
 *   `live`: `warnings` of the job that brought it back, for the user; `ask`: the lab has to be booted again, and its files changed since its last boot
 */

/**
 * What the job of task `T` stores.
 * @template {JobTask} T
 * @typedef {T extends { kind: 'runtime' } ? RuntimeJobResult : T extends { kind: 'start' } ? StartResult : LabJobResult} JobResultOf
 */

/**
 * After a restart, `docker load` the images the background prefetch archived (no-op when none were).
 * @param {JobCtx} local @param {string} home @param {(label: string) => void} onLabel progress label per image
 */
export async function loadImages(local, home, onLabel) {
  const config = resolveStackConfig(local, home, {}, { forUp: true })
  const wsl = local.stackRuntime?.engine === 'wsl-kovo'
  return loadPrefetchedImages({
    home,
    images: [config.kovoImage, config.workerImage],
    docker: args => runStackDocker(local, config, args),
    hostPath: path => (wsl ? windows.toWslPath(path) : path),
    now: local.now,
    onProgress: ({ index, total, mb }) => onLabel(`loading Kovo image ${index} of ${total} (${mb} MB)`),
  })
}

/** @typedef {{ image: string, mb: number | null }} ImageDownload `mb`: null when the registry did not tell */

/**
 * Kovo's images the engine does not have yet, in the order `startStack` pulls them.
 * @param {JobCtx} local @param {string} home @returns {Promise<ImageDownload[]>}
 */
export async function imageDownloads(local, home) {
  const config = resolveStackConfig(local, home, {}, { forUp: true })
  const missing = []
  for (const image of [config.kovoImage, config.workerImage]) {
    const there = await runStackDocker(local, config, ['image', 'inspect', '--format', '{{.Id}}', image])
    if (there.code !== 0) missing.push(image)
  }
  return Promise.all(missing.map(async image => ({ image, mb: await imageDownloadMb(fetch, image) })))
}

/**
 * `ctx` that says when a command it runs downloads one of `downloads`, and when the last of them is there. The pull stays
 * where it is, after the checks of `startStack` that can refuse this Docker.
 * @param {JobCtx} ctx @param {ImageDownload[]} downloads @param {(label: string) => void} onDownload
 * @param {() => void} onDone @returns {JobCtx} `ctx` itself when there is nothing to download
 */
function tellDownloads(ctx, downloads, onDownload, onDone) {
  if (downloads.length === 0) return ctx
  const tell = index => {
    const { mb } = downloads[index]
    onDownload(`downloading Kovo's images (${index + 1} of ${downloads.length}${mb === null ? '' : `, ${mb} MB`})`)
  }
  tell(0)
  /** @type {JobCtx['runner']} */
  const runner = async (command, args, options) => {
    const index = args.at(-2) === 'pull' ? downloads.findIndex(({ image }) => image === args.at(-1)) : -1
    if (index >= 0) tell(index)
    const result = await ctx.runner(command, args, options)
    if (index === downloads.length - 1) onDone()
    return result
  }
  return { ...ctx, runner }
}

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

const START_JOB = 'start'
const RUNTIME_JOB = 'runtime'
const RUNTIME_STEPS = 2
/** The runtime job is blocked on the Windows permission (UAC) dialog: only the person at the computer can go on. */
export const waitsOnHuman = progress => progress.label === windows.UAC_WAITING

/**
 * Run one task to completion, publishing progress and the final result. Never throws. Once Kovo is started, the same
 * process goes on with the lab when that is down.
 * @param {JobCtx} ctx CLI context (`createContext`) @param {string} home @param {string} name @param {JobTask} task
 * @param {JobDeps} deps @param {number} startedAt
 */
export async function runJobTask(ctx, home, name, task, deps, startedAt) {
  /** @type {import('./background-job.mjs').JobOwner} */
  let record = { schema: JOB_SCHEMA, pid: process.pid, identity: identityOf(process.pid), task, startedAt }
  /** @param {JobProgress} progress */
  const onProgress = progress => publishJob(home, name, { ...record, kind: 'running', progress })
  /** The record names the copy from the next progress on. @param {BootSource} source */
  const onSource = source => {
    if (task.kind === 'lab_boot') record = { ...record, task: { ...task, source } }
  }
  /** @type {JobResult} */
  let result
  /** @type {Awaited<ReturnType<typeof takeLabRecovery>>} */
  let lab = null
  try {
    result = await executeTask(ctx, home, task, deps, onProgress, onSource)
    if (task.kind === 'start' && result.kind === 'ready') {
      lab = await takeLabRecovery(ctx, home, deps, onProgress)
      await startStoppedLabs(ctx, home, deps, lab === null ? null : lab.repo)
    }
    // The lab's job goes on from here and checks at its own end.
    if (lab === null) await checkScans(ctx, home, task, result, deps, onProgress)
  } catch (error) {
    // Never cut: the cause of a Docker failure is at the end of its message.
    const reason = redactText(/** @type {any} */ (error)?.message ?? error, { max: Number.POSITIVE_INFINITY })
    result = { kind: 'error', reason, fixes: errorFixes(error) }
  }
  logFailure(home, task, result)
  if (record.task.kind === 'lab_boot') result = { .../** @type {LabJobResult} */ (result), source: record.task.source }
  publishJob(home, name, { ...record, kind: 'finished', result })
  if (lab !== null) await runJobTask(ctx, home, lab.name, lab.task, deps, lab.startedAt)
}

/**
 * The last part of a job that brought Kovo or the lab back after setup was finished: a new server or engine asks for a new check
 * of a scan worker, and with that check made `kovo status` ends in "complete" without another setup call. What the check finds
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
    if (worker.kind !== 'started') appendSetupLog(home, `job=${task.kind} scan_worker=${worker.kind} reason=${JSON.stringify(worker.reason)}`)
  } catch (error) {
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
 * Kovo runs again: when the lab setup booted is down, take its per-lab job (which `kovo lab boot` and `kovo lab down`
 * respect) before the start job ends, so no poll in between finds nothing running.
 * @param {JobCtx} ctx @param {string} home @param {JobDeps} deps @param {(progress: JobProgress) => void} onProgress
 * @returns {Promise<{ name: string, task: JobTask, startedAt: number, repo: string } | null>} null: nothing this job can do for the lab
 */
async function takeLabRecovery(ctx, home, deps, onProgress) {
  const state = loadSetupState(home, ctx.now())
  if (labRecorded(state) === null) return null
  onProgress({ label: 'checking the lab', step: 0, total: null })
  // No caller waits on this probe: only its own grace bounds it.
  const recovery = await labRecovery(ctx, home, state, deps, Number.POSITIVE_INFINITY)
  if (recovery.kind !== 'job') return null
  const { task } = recovery
  const name = labJobName(task.repo)
  const startedAt = ctx.now()
  return takeJob(home, name, task, startedAt) ? { name, task, startedAt, repo: task.repo } : null
}

/**
 * Start the restore of every lab `kovo down` stopped, each in its own background job, except the one of `skip`. How it ends
 * stays in the job's record for the next command that asks about that lab.
 * @param {JobCtx} ctx @param {string} home @param {JobDeps} deps @param {string | null} skip an app folder
 * @returns {Promise<string[]>} the app folders whose lab is starting
 */
export async function startStoppedLabs(ctx, home, deps, skip) {
  const repos = labsToBringBack(home).map(({ repo }) => repo).filter(repo => repo !== skip)
  for (const repo of repos) {
    // From before the lab was stopped.
    dropOutdatedReady(home, labJobName(repo), ctx.now())
    await awaitJob(ctx, home, labJobName(repo), { kind: 'lab_restore', repo }, {
      spawnJob: deps.spawnJob(ctx, deps), deadline: ctx.now(), yieldOn: () => false, keep: () => true, onRunning: 'report',
    })
  }
  return repos
}

/** `labSource` for a lab job, with the copy as its progress. */
function copyForEngine(ctx, deps, repo, onProgress) {
  const onCopy = where => onProgress({ label: `copying the app into ${where}`, step: 0, total: null })
  return labSource(ctx, deps, deps.runtime(ctx, false), repo, onCopy)
}

/** @param {JobTask} task @returns {Promise<StartResult | LabJobResult | RuntimeJobResult>} */
async function executeTask(ctx, home, task, deps, onProgress, onSource) {
  if (task.kind === 'lab_boot' || task.kind === 'lab_restore') clearStoppedByDown(home, labProjectName(task.repo))
  switch (task.kind) {
    case 'lab_boot': {
      if (serverOutdated(ctx, home)) {
        const say = label => onProgress({ label, step: 0, total: null })
        const moving = () => say('moving Kovo to the server image this CLI pins')
        moving()
        const local = tellDownloads(ctx, await deps.imageDownloads(ctx, home), say, moving)
        const moved = await enableLocalLabAnswering(local, home, deps)
        if (moved.kind === 'failed') return { kind: 'error', reason: moved.reason, fixes: moved.fixes }
      }
      return withHostPorts(ctx, home, task.repo, deps, await deps.labBoot(ctx, {
        repo: task.repo,
        labSource: async () => {
          const source = await copyForEngine(ctx, deps, task.repo, onProgress)
          if (source.kind !== 'blocked') onSource(source)
          return source
        },
        composeFile: task.composeFile,
        service: task.service,
        port: task.port,
        engine: deps.labEngine(ctx, home),
        rpc: connectedLabRpc(ctx, { connect: () => localConnection(ctx, home), remint: () => remintSession(ctx, home, deps) }),
        home,
        enableLocalLab: () => enableLocalLabAnswering(ctx, home, deps),
        onProgress,
        knownProjectId: task.projectId,
        learnBuildHosts: task.learnBuildHosts,
        fetch: (url, init) => fetch(url, init),
      }))
    }
    case 'lab_restore': {
      const restored = await deps.labRestore(ctx, {
        repo: task.repo,
        labSource: () => copyForEngine(ctx, deps, task.repo, onProgress),
        engine: deps.labEngine(ctx, home),
        home,
        onProgress,
      })
      return withHostPorts(ctx, home, task.repo, deps, restored)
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
      if (result.kind !== 'ready') return result
      const ready = { kind: /** @type {const} */ ('ready'), engine: result.engine, restarted }
      // The Kovo VM says when it ends with the login, and native Docker when it is the user's own.
      if ('session' in result && result.session.kind === 'ends_at_logout') return { ...ready, notice: result.session.notice }
      return 'reuse' in result && result.reuse?.kind === 'reused' ? { ...ready, notice: result.reuse.notice } : ready
    }
    case 'start': {
      onProgress({ label: 'starting the sandbox engine', step: 1, total: 3 })
      // The Kovo VM reports its boot (e.g. after a host restart) as this step's label.
      const onRuntimeNotice = event => event.kind === 'progress' && onProgress({ label: event.label, step: 1, total: 3 })
      const runtime = await deps.runtime({ ...ctx, onRuntimeNotice }, false).ensureRunning()
      if (runtime.kind !== 'ready') return { kind: 'runtime_issue', result: runtime }
      const local = { ...ctx, stackRuntime: runtime }
      // The engine runs; an unchanged stack whose server answers needs no image load or `docker compose up`.
      const fingerprint = stackFingerprint(local, home)
      const unchanged =
        !serverOutdated(local, home) &&
        startedStackUnchanged(home, fingerprint) &&
        (await deps.checkHealth(local, localConnection(local, home))).ok
      let starting = local
      if (!unchanged) {
        recordStartedStack(home, null)
        onProgress({ label: 'loading the Kovo images', step: 2, total: 3 })
        await deps.loadImages(local, home, label => onProgress({ label, step: 2, total: 3 }))
        const downloads = await deps.imageDownloads(local, home)
        const onServer = () => onProgress({ label: 'starting the Kovo server', step: 3, total: 3 })
        if (downloads.length === 0) onServer()
        starting = tellDownloads(local, downloads, label => onProgress({ label, step: 2, total: 3 }), onServer)
      }
      const { config, note } = unchanged
        ? { config: resolveStackConfig(local, home, {}, { forUp: true }), note: null }
        : await deps.startStack(starting, { json: true })
      // The owner session of the server running now (a reset or engine switch may have removed session.json).
      const token = await deps.readContainerSessionToken(local, config)
      writeSession(home, { url: config.url, origin: config.origin, token })
      // Read again: the first start may have given the stack its name.
      recordStartedStack(home, { fingerprint: stackFingerprint(local, home), engine: runtime.engine })
      return { kind: 'ready', origin: config.origin, note: note ?? null }
    }
    default:
      return assertNever(task, 'job task')
  }
}

/**
 * A runtime notice as the runtime job's progress. A WSL install waiting behind Windows Installer / Windows Update says
 * so in plain words (`windows.WINDOWS_BUSY`), never only "finishing the sandbox".
 * @param {import('./runtime/windows.mjs').RuntimeNotice | { kind: 'progress', label: string, step: number, total: number }
 *   | { kind: 'engine_restarting', names: string }} event
 * @returns {JobProgress}
 */
function runtimeProgress(event) {
  switch (event.kind) {
    case 'progress':
      return { label: event.label, step: event.step, total: event.total }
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

/** How long the server restarted with local labs enabled gets to answer /health over HTTP. */
const CONSENT_HEALTH_WAIT_MS = 90_000

/**
 * Enable local labs (a server restart), then wait until the server answers /health over HTTP: a Kovo VM's loopback
 * port forward accepts TCP while the server inside is still restarting, so an accepted connection proves nothing.
 * @returns {ReturnType<import('./lab-network.mjs').EnableLocalLab>}
 */
async function enableLocalLabAnswering(ctx, home, deps) {
  const enabled = await deps.enableLocalLab(ctx, home)
  if (enabled.kind !== 'enabled') return enabled
  const conn = localConnection(ctx, home)
  const deadline = ctx.now() + CONSENT_HEALTH_WAIT_MS
  for (;;) {
    const health = await deps.checkHealth(ctx, conn, { timeoutMs: 3_000 })
    if (health.ok) return enabled
    if (ctx.now() >= deadline) {
      const seconds = CONSENT_HEALTH_WAIT_MS / 1000
      const reason = `Kovo restarted with local labs enabled but /health did not answer within ${seconds} s (${describeHealth(health)})`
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

/** Production job spawner: this module as a detached process with the caller's environment. */
const spawnDetachedJob = ctx => detachedSpawner(fileURLToPath(import.meta.url), ctx.env)

/** Production job ports; `setup-deps.mjs` spreads them into its deps (tests override `spawnJob` to run inline). */
export const jobDeps = {
  labBoot,
  labRestore,
  labEngine,
  enableLocalLab,
  runtime: runtimeFor,
  startStack,
  readContainerSessionToken,
  loadImages,
  imageDownloads,
  scanWorkerReady,
  /** @type {LabLive} */
  labLive: (ctx, engine, home, repo, deadline) => labLive(ctx, engine, home, repo, loopbackPortOpen, deadline),
  liveProof,
  checkHealth,
  sandboxUse,
  engineLimits,
  importRepo: (ctx, repo) => windows.importRepo(/** @type {any} */ ({ ...runtimeCommandContext(ctx), fs: fsp, homedir: () => ctx.homedir }), repo),
  ...labVmDeps,
  spawnJob: spawnDetachedJob,
}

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
  const outdated = !jobRuns && serverOutdated(local, home)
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
    if (startedStackUnchanged(home, stackFingerprint({ ...local, stackRuntime: runtime }, home))) {
      local.stackRuntime = runtime
      return { kind: 'live', lab: 'unproven', note: null }
    }
  }
  dropOutdatedReady(home, START_JOB, local.now())
  return start()
}

/** The folder of the app setup tests; null for a running URL, or before one is chosen. @param {SetupState} state */
const appRepo = state => (state.app === null || state.app.kind === 'url' ? null : state.app.path)

/** The repo setup booted a lab from (not a running URL), so reviving it probes the lab through the engine. @param {SetupState} state */
const labRecorded = state => (isPassed(state.steps.lab_boot) ? appRepo(state) : null)

/** The per-lab job (a boot or a restore) is at work. @param {string} home @param {string} repo @param {number} now */
const labJobRunning = (home, repo, now) => peekJob(home, labJobName(repo), now)?.kind === 'running'

/**
 * Is the lab setup booted running? The one answer `kovo status` and `kovo setup` share (no booted lab: nothing is down).
 * While a job is still bringing the lab up its answer is known, so nothing is probed; a recorded proof that still holds
 * needs no full probe, and a full probe that finds the lab live records that proof (containers read before the probe:
 * one that restarts meanwhile breaks it).
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {JobDeps} deps @param {number} deadline
 * @returns {Promise<import('./lab-restore.mjs').LabLiveness | { kind: 'job_running' }>}
 */
export async function labLiveness(ctx, home, state, deps, deadline) {
  const repo = labRecorded(state)
  if (repo === null) return { kind: 'live' }
  if (labJobRunning(home, repo, ctx.now())) return { kind: 'job_running' }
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
  if (repo !== null && (live.kind === 'down' || live.kind === 'unrecorded')) dropOutdatedReady(home, labJobName(repo), ctx.now())
  return live
}

/**
 * Before a lab boot (`kovo lab boot`, or setup's first) takes the "ready" an earlier job left unread: forget it when that
 * lab is down by now (e.g. a reboot), so the caller boots afresh. That "ready" proves `repo`'s lab was booted even where
 * setup recorded no boot of it (another `--repo`, or a first boot nobody polled to its end), so {@link labLiveness} is
 * asked about `repo` as a booted app. Without such a "ready" nothing is probed. The "ready" of a restore nobody polled
 * to its end answers no boot: the lab files may have changed since.
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {string} repo @param {JobDeps} deps
 * @param {number} deadline
 */
export async function dropReadyOfDownLab(ctx, home, state, repo, deps, deadline) {
  const left = peekJob(home, labJobName(repo), ctx.now())
  if (left?.kind !== 'finished' || left.result.kind !== 'ready') return
  if (readJob(home, labJobName(repo))?.task?.kind === 'lab_restore') return dropOutdatedReady(home, labJobName(repo), ctx.now())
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

/** The boot setup itself starts: the default lab file and entry, in the project setup already registered. */
export const setupLabBoot = (state, repo) =>
  labBootTask(repo, {
    composeFile: LAB_COMPOSE_FILE, service: null, port: null, projectId: labProjectId(state, repo), learnBuildHosts: false,
  })

/**
 * What brings the lab setup booted back: nothing when it still answers, the restore of the recorded lab, or, when Kovo has
 * no record of it (`kovo lab down`, a lost write), a new boot, unless its files changed since the last one. The one decision
 * the start job and `kovo setup` share. A "ready" the lab's job left unread before the lab went down is dropped.
 * @param {JobCtx} ctx @param {string} home @param {SetupState} state @param {JobDeps} deps @param {number} deadline
 * @returns {Promise<{ kind: 'live' } | { kind: 'job', task: Extract<JobTask, { kind: 'lab_boot' | 'lab_restore' }> }
 *   | Extract<import('./lab-boot-consent.mjs').LabBootConsent, { kind: 'ask' }>>}
 */
async function labRecovery(ctx, home, state, deps, deadline) {
  const repo = labRecorded(state)
  if (repo === null) return { kind: 'live' }
  const live = await labLivenessDroppingReady(ctx, home, state, deps, deadline)
  switch (live.kind) {
    case 'live':
      return { kind: 'live' }
    case 'job_running':
    case 'down':
      return { kind: 'job', task: { kind: 'lab_restore', repo } }
    case 'unrecorded': {
      const consent = liveLabBoot(home, repo, ctx.now()) ? null : labBootConsent(state, repo)
      return consent?.kind === 'ask' ? consent : { kind: 'job', task: setupLabBoot(state, repo) }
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

const SETUP_AGAIN = 'kovo setup --json'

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

/** The sandbox is missing or lacks something, so an install's "ready" nobody read is from before. @param {string} home @param {number} now */
export const dropRuntimeReady = (home, now) => dropOutdatedReady(home, RUNTIME_JOB, now)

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

/**
 * Start or poll setup's own `start` or `runtime` job until it finishes or the call's `deadline` (the caller consumes
 * its end: only one `kovo setup` runs at a time).
 * @template {Extract<JobTask, { kind: 'start' | 'runtime' }>} T
 * @param {JobCtx} ctx @param {string} home @param {T} task
 * @param {JobDeps} deps @param {number} deadline @param {JobReader} reader @returns {Promise<JobPoll<JobResultOf<T>>>}
 */
export function pollTask(ctx, home, task, deps, deadline, reader) {
  const name = task.kind === 'start' ? START_JOB : RUNTIME_JOB
  const options = { spawnJob: deps.spawnJob(ctx, deps), deadline, yieldOn: waitsOnHuman, keep: () => false, onRunning: onRunning(reader) }
  return awaitJob(ctx, home, name, task, options)
}

/**
 * Who polls a job. An agent's call reports a job already under way at once; the window waits on it (it re-polls in a
 * loop). Who reads a lab job's end: The per-lab job is shared by the agent (`kovo setup --json`, `kovo lab boot`) and the
 * Windows resume `window`: the window shows a failed boot but leaves it for the agent, so the agent's next call
 * reports that failure instead of silently starting a second boot. A ready lab is consumed by either reader.
 * @typedef {'agent' | 'window'} JobReader
 */

/** @param {JobReader} reader @returns {'report' | 'wait'} */
const onRunning = reader => (reader === 'window' ? 'wait' : 'report')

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
  const poll = await awaitJob(ctx, home, name, task, options)
  if (reader === 'window' && poll.kind !== 'running' && readJob(home, name)?.task?.kind === 'lab_restore')
    markRead(home, name, ctx.now(), end => !isStop(end))
  return poll
}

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
 * Failures `kovo status` has shown are not shown again by `kovo setup`: the jobs that ended with them run afresh. What
 * `kovo lab down` stopped stays stopped until setup has said so.
 * @param {string} home @param {SetupState} state @param {number} now
 */
export function dropShownFailures(home, state, now) {
  for (const step of RESTORED_STEPS) {
    const name = stepJobName(state, step)
    if (name !== null) dropRead(home, name, now, end => !isStop(end))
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
export function setupJobStatus(home, state, now) {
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
 * What `kovo status` says about a live `kovo setup` run: its step's running job, else just the step (the live run
 * itself reports a job that crashed under it).
 * @param {string} home @param {import('./setup-state.mjs').SetupState} state @param {string} step @param {number} now
 * @returns {{ message: string, job: ReturnType<typeof runningJobData> | null }}
 */
export function setupRunStatus(home, state, step, now) {
  const live = stepJobStatus(home, state, step, now)
  if (live?.kind === 'running') return { message: live.message, job: live.job }
  return { message: `Kovo setup is running (step: ${step}). Check again in a few seconds.`, job: null }
}

/** The `job` envelope data of a job still running. @param {Extract<JobPoll, { kind: 'running' }>} poll */
export const runningJobData = poll => ({
  kind: 'running',
  progress: poll.progress,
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

/** The install guide's page on writing the lab file. */
const LAB_FILE_GUIDE = 'https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install/lab-file.md'

/**
 * The commands a job result says to run first. A record an older CLI wrote before an upgrade has none.
 * @param {{ fixes?: import('./lab-network.mjs').KovoFix[] }} result
 */
export const kovoFixes = result => result.fixes ?? []

/** The commands that resolve a lab boot failure, then retry advice that matches who can fix it (`LabBootResult.fixBy`). */
export const labBootFixes = (result, ctx = THIS_COMPUTER) =>
  result.kind === 'needs_human'
    ? result.candidates.map(c => remediation(`Test ${c.service} on port ${c.port}`, labBootEntry(c, ctx)))
    : result.kind === 'vendor_choice'
      ? // Each option's own command waits in data.vendorQuestions: the fix after the user's choice is a new boot.
        [remediation('Run the command of the option the user picks (data.vendorQuestions), then boot again', LAB_BOOT)]
      : result.kind === 'lab_file_missing'
        ? [remediation(`Read ${LAB_FILE_GUIDE}, write the lab file, then boot the lab`, LAB_BOOT)]
        : result.kind === 'cancelled'
          ? [remediation('Boot the lab again', LAB_BOOT)]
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
        reason: `The app is chosen. Next, write its lab file: ${result.path} does not exist yet.`,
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
          buildHosts: result.buildHosts,
        }
      return {
        health,
        logs: result.services.map(({ name, logTail }) => ({ name, lines: logTail })),
        stage: result.stage,
        fixBy: result.fixBy,
        blockedHosts: result.blockedHosts,
        blockedSummary: blockedHostsSummary(result.blockedHosts, { kind: 'failed', stage: result.stage }),
        baseImageRegistries: result.baseImageRegistries,
        credentialChecks: result.credentialChecks,
        buildHosts: result.buildHosts,
      }
    }
    default:
      return assertNever(result, 'lab job result')
  }
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const { home, name, task, startedAt } = JSON.parse(process.argv[2] ?? '{}')
  const ctx = createContext({ env: process.env, stdout: () => {}, stderr: () => {} })
  await runJobTask(ctx, home, name, task, jobDeps, startedAt)
  process.exit(0)
}
