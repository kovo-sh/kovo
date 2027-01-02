// Linux sandbox selection for `kovo setup`: the Kovo VM by default, native Docker on request
// (`--runtime native`) or when this user cannot use /dev/kvm. The selection is persisted in setup-state.json so every
// later `kovo` command drives the same engine; switching engines stops the old sandbox and redoes the runtime step.
import { existsSync, rmSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { userInfo } from 'node:os'
import { clockOf, discardJob, runningJobs } from './background-job.mjs'
import { hasLeft } from './lab-folders.mjs'
import { LABS_JOB } from './lab-held-files.mjs'
import { leaveDocker, leaveMachineOff } from './lab-without-record.mjs'
import { osProcessPort } from './openrouter-signin.mjs'
import { sessionPath } from './rpc.mjs'
import { engineThatAnswers } from './runtime/linux.mjs'
import { haltEngine } from './runtime/linux-engine.mjs'
import { probeKvm, recordKvmGroupAsk } from './runtime/linux-kvm.mjs'
import {
  endWslKeeper, lastDocker, linuxVmStatus, machineContent, otherDockers, ownSandboxHere, runtimeCommandContext, stopMachine,
} from './runtime/index.mjs'
import { machineHere } from './runtime/own-machine.mjs'
import { forgetEnd } from './reports.mjs'
import { machineDisk } from './sandbox-disk.mjs'
import { isKovos, stopLabs } from './sandbox-folders.mjs'
import { stillRunsText, usersOwnInMachine } from './sandbox-stop.mjs'
import { uncheckedWarning } from './scan-worker.mjs'
import { RUNTIME_JOB, START_JOB } from './setup-job-poll.mjs'
import { dropRuntimeReady, installRuntimeJob, stepJobStatus } from './setup-jobs.mjs'
import { completed, failed, remediation, runtimeOutcome, STEP_COMMAND_RESUME } from './setup-recovery.mjs'
import { redactText } from './fix-prompt.mjs'
import { cannotScan } from './container-limits.mjs'
import {
  initialSetupState, isPassed, linuxEngine, recordedSandbox, saveSetupState, selectedLinuxEngine, selectRuntime, withNewId,
} from './setup-state.mjs'
import { recordStartedStack } from './stack-fingerprint.mjs'
import { OtherKovoError, downStack, resolveStackConfig, runStackDocker, stackPaths } from './stack.mjs'
import { stackRuntime } from './stack-engine.mjs'
import { isStackContainer, readEngine } from './stack-owner.mjs'
import { sizeText } from './uninstall-docker.mjs'
import { assertNever, capital, CliError, isQuestion } from './util.mjs'

/**
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 * @typedef {{ kind: 'stopped' } | { kind: 'left_on', why: string }} SandboxStop `left_on`: Kovo and its labs have stopped, and their
 *   machine runs on; `why`: a clause without its period
 * @typedef {{ probeKvm: (ctx: object) => Promise<{ kind: 'kvm' } | { kind: 'no_kvm', reason: string }>,
 *   stopSandbox: (ctx: object, home: string, engine: 'vm' | 'native', unchanged: string) => Promise<SandboxStop>,
 *   vmState: (ctx: object, home: string) => Promise<'running' | 'degraded' | 'stopped' | 'absent' | null> }} RuntimeChoiceDeps
 *   `unchanged`: what stays as it was when the sandbox does not stop, as a clause. `vmState`: the Kovo VM's state when Linux setup
 *   selected it, else null
 */

/** `unchanged` of `stopSandbox` for `--reset`, and for a change of the Linux sandbox. */
const NOT_RESET = 'nothing was reset'
const NOT_CHANGED = 'Kovo did not change its sandbox'

/** This computer, as the Linux sandbox code asks it. @returns {any} */
const hostOf = ctx => ({ ...runtimeCommandContext(ctx), env: ctx.env, fs: fsp, homedir: ctx.homedir, sleep: ctx.sleep, now: ctx.now })

/** Production ports (`setup-deps.mjs` spreads them into its deps; tests override them). @type {RuntimeChoiceDeps} */
export const runtimeChoiceDeps = {
  probeKvm: async ctx => {
    const host = hostOf(ctx)
    const kvm = await probeKvm(host)
    // Its reason may ask for the kvm group.
    if (kvm.kind === 'no_kvm') await recordKvmGroupAsk(host, userInfo().username)
    return kvm
  },
  stopSandbox,
  vmState: async (ctx, home) =>
    ctx.platform === 'linux' && selectedLinuxEngine(home) === 'vm' ? (await linuxVmStatus(ctx)).kind : null,
}

/** `--runtime vm|native`, Linux only. @returns {'vm' | 'native' | null} */
export function runtimeFlag(ctx, flags) {
  const value = flags.runtime
  if (value === undefined) return null
  if (value !== 'vm' && value !== 'native')
    throw new CliError('--runtime must be vm or native.', { exitCode: 8 })
  if (ctx.platform !== 'linux')
    throw new CliError('--runtime chooses the Linux sandbox; this computer is not Linux.', { exitCode: 8 })
  return value
}

/**
 * Select (or keep) the Linux sandbox and persist it. A recorded selection is kept unless `--runtime` asks again,
 * which re-probes /dev/kvm. The no-KVM fallback is re-probed too until its runtime step passed (and while no runtime
 * job runs), so a user who gained /dev/kvm access (e.g. logged into the desktop) gets the VM. A runtime step that
 * passed before Kovo had a VM keeps its native engine. Switching engines ends the background jobs of the old sandbox, stops it and
 * drops the CLI session, which belongs to the old server. The new selection is saved last, so after a try that failed or died on the
 * way the next one does all of it again.
 * @param {object} ctx @param {object} flags @param {RuntimeChoiceDeps} deps @param {string} home @param {SetupState} state
 * @returns {Promise<{ state: SetupState, note: string | null }>} `note` prefixes this call's envelope message: the call that
 *   makes a decision says why, later calls that keep it do not repeat it
 */
export async function chooseLinuxRuntime(ctx, flags, deps, home, state) {
  if (ctx.platform !== 'linux') return { state, note: null }
  const requested = runtimeFlag(ctx, flags)
  const recorded = state.runtime !== undefined || isPassed(state.steps.runtime)
  const keep = requested === null && recorded && !(pendingFallback(state) && !runtimeJobRunning(home, state, ctx))
  if (keep) return { state, note: null }
  const setting = requested ?? 'vm'
  const kvm = setting === 'vm' ? await deps.probeKvm(ctx) : { kind: 'kvm' }
  const previous = linuxEngine(state)
  const selected = selectRuntime(state, setting, /** @type {any} */ (kvm))
  const engine = linuxEngine(selected)
  const left = recorded && previous !== engine
  // A state without a selection (`--reset`) does not say which sandbox a job at work is for.
  if (left || (!recorded && requested !== null)) await endJobsOfOldSandbox(ctx, home)
  let stillOn = ''
  if (left) {
    // Whatever this call found at work: an earlier try can have ended the jobs and got no further.
    stillOn = stillOnNote(ctx, await deps.stopSandbox(ctx, home, previous, NOT_CHANGED))
    rmSync(sessionPath(home), { force: true })
    // It names a Docker of the sandbox the user has just left.
    recordStartedStack(home, null)
  }
  const chosen = left ? withNewId(selected) : selected
  saveSetupState(home, chosen)
  if (left) hasLeft(home)
  if (pendingFallback(state) && engine === 'vm')
    return { state: chosen, note: 'This user can use /dev/kvm now, so Kovo runs on the Kovo VM.' }
  if (!left) {
    // The re-probe of a fallback that found the same thing decided nothing new.
    const same = requested === null && state.runtime?.fallback === chosen.runtime?.fallback
    return { state: chosen, note: same ? null : fallbackNote(chosen) }
  }
  const name = ENGINE_NAMES[engine]
  const why = fallbackNote(chosen)
  return { state: chosen, note: `${why ? `${why} ` : ''}Kovo now runs on ${name}; setup prepares and starts it again.${stillOn} ${labsStay(ENGINE_NAMES[previous])}` }
}

const ENGINE_NAMES = Object.freeze({ vm: 'the Kovo VM', native: 'Docker' })
/** @param {object} ctx @param {SandboxStop} stop @returns {string} after another sentence; empty when the machine stopped */
const stillOnNote = (ctx, stop) => (stop.kind === 'stopped' ? '' : ` ${capital(stillRunsText(machineHere(ctx), stop.why))}`)
const labsStay = (/** @type {string} */ where) =>
  `Labs in ${where} stay there with their data, and once Kovo runs there again, \`kovo lab boot\` starts each.`

/** Where the data of the machine that Kovo left is, and how it goes. @param {object} ctx @returns {Promise<string>} after another sentence */
async function diskNote(ctx) {
  const disk = await machineDisk(ctx)
  if (disk === null) return ''
  const size = disk.bytes === null ? '' : ` (${sizeText(disk.bytes)})`
  return ` That data is in ${disk.path}${size}. Only \`kovo uninstall --purge\` deletes it, together with everything else of Kovo.`
}

/**
 * `--reset` deletes the record of the sandbox Kovo ran in, so the one that setup will not choose again stops first, with its data
 * kept. When it does not stop, this throws and nothing is reset. Of a record that cannot be read, whatever is there of the
 * other sandbox stops. A Docker that no longer answers does not hold up the reset: it is also the way on for a user who removed it.
 * @param {object} ctx @param {object} flags @param {RuntimeChoiceDeps} deps @param {string} home
 * @returns {Promise<string | null>} what became of the old sandbox, for the user
 */
export async function stopSandboxBeforeReset(ctx, flags, deps, home) {
  if (ctx.platform !== 'linux') {
    const last = lastDocker(ctx, home)
    if (last.kind !== 'own' || !(await ownSandboxHere(ctx))) return null
    // Setup takes a Docker of the user's that answers before Kovo's own.
    const answers = await Promise.all((await otherDockers(ctx, last)).map(({ docker }) => docker?.(['version'])))
    if (!answers.some(answer => answer?.code === 0)) return null
    await endJobsOfOldSandbox(ctx, home)
    const stop = await deps.stopSandbox(ctx, home, 'vm', NOT_RESET)
    rmSync(sessionPath(home), { force: true })
    const machine = machineHere(ctx)
    const what = stop.kind === 'stopped'
      ? `Kovo stopped ${machine}.`
      : `Kovo and its labs stopped, but ${stillRunsText(machine, stop.why)}`
    return `${what} ${labsStay(machine)}${await diskNote(ctx)}`
  }
  const recorded = recordedSandbox(home, ctx.now())
  if (recorded.kind === 'none') return null
  const setting = runtimeFlag(ctx, flags) ?? 'vm'
  const kvm = setting === 'vm' ? await deps.probeKvm(ctx) : { kind: 'kvm' }
  const next = linuxEngine(selectRuntime(initialSetupState(ctx.now()), setting, /** @type {any} */ (kvm)))
  const previous = recorded.kind === 'recorded' ? recorded.engine : next === 'vm' ? 'native' : 'vm'
  if (previous === next) return null
  await endJobsOfOldSandbox(ctx, home)
  const name = ENGINE_NAMES[previous]
  let note = recorded.kind === 'recorded'
    ? `Before the reset Kovo ran on ${name}: it was stopped there, and its data there is kept.`
    : `Kovo could not read where it ran before the reset, so it stopped what it still had on ${name}; its data there is kept.`
  try {
    note += stillOnNote(ctx, await deps.stopSandbox(ctx, home, previous, NOT_RESET))
  } catch (error) {
    // Nothing is reset before the user has answered.
    if (isQuestion(error)) throw error
    if (previous === 'vm' || (await engineThatAnswers(hostOf(ctx))).kind !== 'none') throw error
    // It may hang, and still be Kovo's own.
    await stopNativeDaemon(ctx)
    note = 'The Docker that Kovo used before does not answer, so Kovo could not remove its old containers there. If that Docker ' +
      'starts again, they can start with it.'
  }
  rmSync(sessionPath(home), { force: true })
  return note
}

/**
 * End the jobs of the sandbox the user has just left, before it stops under them: they would report that as their failure, and an
 * install of the old sandbox would count as one of the new. @param {object} ctx @param {string} home
 */
async function endJobsOfOldSandbox(ctx, home) {
  const port = { ...osProcessPort, kill: pid => osProcessPort.kill(pid, 'SIGTERM'), ...clockOf(ctx) }
  const end = async (/** @type {string} */ name) => {
    forgetEnd(ctx, home, name, () => true)
    const ended = await discardJob(home, name, port, 'The start was stopped: Kovo moves to another sandbox.')
    if (ended.kind === 'outlived' && ended.unsure !== null)
      throw new CliError(`Kovo could not change its sandbox: ${ended.unsure}.`, {
        hint: 'Restart the computer, then run the same command again.',
      })
    if (ended.kind === 'outlived')
      throw new CliError(`Kovo could not change its sandbox: its background job "${name}" for the old one is still running.`, {
        hint: 'Wait a minute, then run the same command again.',
      })
  }
  const running = () => runningJobs(home, ctx.now())
  // The one that starts labs in turn before those of the labs, or it would start the next one.
  for (const name of new Set([RUNTIME_JOB, START_JOB, LABS_JOB, ...running()])) await end(name)
  // The job that starts Kovo can have started those of its labs meanwhile.
  for (let more = running(); more.length > 0; more = running()) for (const name of more) await end(name)
}

/** The VM was asked for but /dev/kvm was not usable, and the native fallback has not finished installing. */
const pendingFallback = state =>
  state.runtime?.setting === 'vm' && state.runtime.engine === 'native' && !isPassed(state.steps.runtime)

/** A runtime job still installs the recorded engine: the selection must not change under it. */
const runtimeJobRunning = (home, state, ctx) => stepJobStatus(home, state, 'runtime', ctx.now())?.kind === 'running'

/** Why Kovo is not on its VM, while the native fallback is still being installed. @param {SetupState} state */
function fallbackNote(state) {
  if (!pendingFallback(state)) return null
  return `No usable KVM, so Kovo uses Docker instead of the Kovo VM: ${state.runtime.fallback}`
}

export const ENGINE_RESTARTED = 'Kovo restarted its Docker engine so that it can limit containers.'
const CHECK_AGAIN = remediation('Check again', STEP_COMMAND_RESUME)

/**
 * @typedef {{ kind: 'live', warnings: { code: string, message: string }[] }
 *   | { kind: 'kovo_down', started: import('./setup-revival.mjs').StackRevival }
 *   | { kind: 'lab_down', lab: import('./setup-revival.mjs').LabRevival }} BroughtBack Kovo and its lab after an engine restart;
 *   a part that is not back (yet) says why
 * @typedef {{ deadline: number, reader: import('./setup-job-poll.mjs').JobReader, say: (note: string) => void,
 *   bringBack: () => Promise<BroughtBack> }} SetupCall what the running `kovo setup` call gives its checks: `say` tells the
 *   user something at once and in the final message
 */

/**
 * Docker on this Linux machine cannot limit containers: the runtime install says what helps (its one root script, or what is
 * wrong), or starts the engine again, which stops Kovo and its lab.
 * @param {object} local @param {string} home @param {object} deps @param {Omit<SetupCall, 'bringBack'>} call
 * @returns {Promise<{ kind: 'running', poll: object } | { kind: 'issue', result: import('./setup-recovery.mjs').RuntimeIssue }
 *   | { kind: 'restarted' } | { kind: 'unchanged' }>} `unchanged`: the install sees nothing wrong
 */
async function allowLimits(local, home, deps, { deadline, reader, say }) {
  dropRuntimeReady(local, home)
  const job = await installRuntimeJob(local, home, deps, deadline, reader)
  if (job.kind === 'running') return job
  if (job.result.kind !== 'ready') return { kind: 'issue', result: job.result }
  if (!job.result.restarted) return { kind: 'unchanged' }
  // Proven before the engine started again.
  delete local.stackRuntime
  say(ENGINE_RESTARTED)
  return { kind: 'restarted' }
}

/**
 * Before setup starts a lab: its containers can have limits too, so an engine without them is dealt with first. A lab job at
 * work is never interrupted.
 * @param {object} local @param {string} home @param {object} deps @param {SetupState} state
 * @param {Omit<SetupCall, 'bringBack'>} call @returns {ReturnType<typeof allowLimits>}
 */
export async function limitsBeforeLab(local, home, deps, state, call) {
  const unchanged = { kind: /** @type {const} */ ('unchanged') }
  if (local.platform !== 'linux' || linuxEngine(state) !== 'native' || state.app === null || state.app.kind === 'url') return unchanged
  if (stepJobStatus(home, state, 'lab_boot', local.now())?.kind === 'running') return unchanged
  return (await deps.engineLimits(local, home)).kind === 'off' ? allowLimits(local, home, deps, call) : unchanged
}

/**
 * The outcome of setup's last step: "ready" only when a scan worker really starts. When Docker on this Linux machine cannot
 * limit containers, {@link allowLimits}; after a new start of the engine, Kovo and its lab come back and the check runs again.
 * @param {object} local setup context (KOVO_HOME set) @param {string} home @param {object} deps
 * @param {string | null} proven the Kovo server a live proof found unchanged @param {SetupCall} call
 * @returns {Promise<{ kind: 'running', poll: object } | Exclude<BroughtBack, { kind: 'live' }>
 *   | { kind: 'done', details: object, warnings: { code: string, message: string }[] }
 *   | Exclude<import('./setup-state.mjs').StepOutcome, { kind: 'done' }>>}
 */
export async function scanWorkerOutcome(local, home, deps, proven, call) {
  const worker = await deps.scanWorkerReady(local, home, proven)
  if (worker.kind !== 'limits_off' || local.platform !== 'linux' || selectedLinuxEngine(home) !== 'native') return workerOutcome(worker)
  const limits = await allowLimits(local, home, deps, call)
  switch (limits.kind) {
    case 'running':
      return limits
    case 'issue':
      return runtimeOutcome(limits.result)
    case 'unchanged':
      // The server's own words are all there is to say.
      return workerOutcome(worker)
    case 'restarted': {
      const back = await call.bringBack()
      if (back.kind !== 'live') return back
      const outcome = workerOutcome(await deps.scanWorkerReady(local, home, null))
      return outcome.kind === 'done' ? { ...outcome, warnings: [...back.warnings, ...outcome.warnings] } : outcome
    }
    default:
      throw new CliError(`Unexpected container limits result: ${String(/** @type {any} */ (limits).kind)}`)
  }
}

/** @param {import('./scan-worker.mjs').ScanWorker} worker */
function workerOutcome(worker) {
  switch (worker.kind) {
    case 'started':
      return { ...completed({}), warnings: [] }
    case 'unchecked':
      return { ...completed({}), warnings: [uncheckedWarning(worker.reason)] }
    case 'limits_off':
      return failed(cannotScan(worker.reason), [CHECK_AGAIN])
    case 'refused':
      return failed(cannotScan(`no scan worker can start: ${worker.reason}`), [
        remediation('See what is wrong', 'kovo doctor --json'),
        CHECK_AGAIN,
      ])
    case 'failed':
      return failed(`Setup is not complete: a scan worker did not start. ${worker.reason}. The Docker engine may be slow or busy.`, [
        remediation('Try again', STEP_COMMAND_RESUME),
        remediation('If it fails again, see what is wrong', 'kovo doctor --json'),
      ])
    default:
      throw new CliError(`Unexpected scan worker check: ${String(/** @type {any} */ (worker).kind)}`)
  }
}

/** Prefix every envelope message of this call with `note`. */
export function withNote(emit, note) {
  if (note === null) return emit
  return (status, message, ...rest) => emit(status, `${note} ${message}`, ...rest)
}

/**
 * Stop the sandbox Kovo is leaving: its machine (its stack stops with it), or the native stack (frees the dashboard port)
 * and then Kovo's own rootless Docker daemon. Installed files stay, so switching back is quick. The machine stays on while something
 * runs in it that is not Kovo's, as with `kovo down`. It stops only when nothing of the user's can be in it, when it is proven to be off,
 * or when Docker in it lists only Kovo's containers. When Kovo does not know, nothing stops, and this throws. A machine that is off stays
 * off.
 * @type {RuntimeChoiceDeps['stopSandbox']}
 */
async function stopSandbox(ctx, home, engine, unchanged) {
  /** @type {SandboxStop} */
  let done = { kind: 'stopped' }
  if (engine === 'vm') {
    const there = { ...ctx, leavesEngine: engine }
    const end = async () => {
      const stopped = await stopMachine(ctx)
      if (stopped.kind === 'failed') throw new CliError(`Kovo did not leave ${machineHere(ctx)}: ${stopped.reason}`)
    }
    const look = async () => {
      const why = await stopBesideUsersOwn(there, home, unchanged)
      if (why === null) await end()
      else done = { kind: 'left_on', why }
    }
    const content = await machineContent(ctx)
    switch (content) {
      case 'nothing':
        await end()
        break
      case 'off':
        leaveMachineOff(ctx, home)
        await end()
        break
      case 'unknown': {
        const isThere = ctx.platform !== 'linux' || (await linuxVmStatus(ctx)).kind !== 'absent'
        await (isThere ? leaveDocker(there, home, look) : look())
        break
      }
      default:
        assertNever(content, 'content of the machine')
    }
  } else {
    const stack = await nativeStack(ctx, home)
    if (stack.kind === 'none') await stopNativeDaemon(ctx)
    else {
      await leaveDocker({ ...stack.ctx }, home, async () => {
        await stopStack(stack.ctx, home)
        await stopNativeDaemon(ctx)
      })
    }
  }
  await endWslKeeper(ctx)
  return done
}

/**
 * Where something that is not Kovo's runs in Kovo's machine, stop only the labs and Kovo there. Throws, and the machine stays on, when
 * Kovo does not know what runs there, or cannot stop them.
 * @param {object} ctx @param {string} home @param {string} unchanged @returns {Promise<string | null>} why the machine stays on; null:
 *   nothing stopped yet, and all that runs in the machine is Kovo's
 */
async function stopBesideUsersOwn(ctx, home, unchanged) {
  const config = resolveStackConfig(ctx, home)
  /** @param {string} why @param {string} [stopped] */
  const staysOn = (why, stopped) => machineStaysOn(ctx, unchanged, why, stopped)
  const found = await usersOwnInMachine(ctx, config, isKovos(config))
  switch (found.kind) {
    case 'only_kovos':
      return null
    case 'unknown':
      throw staysOn(`Kovo does not know whether something that is not Kovo's runs in it, because ${found.why}`)
    case 'users': {
      const labRuns = await stopLabs(ctx, config)
      if (labRuns !== null) throw staysOn(labRuns, 'A lab that did stop starts again with `kovo lab boot`.')
      const labsStopped = 'The labs in it have stopped, and `kovo lab boot` starts each again.'
      try {
        if (existsSync(stackPaths(home).compose)) await stopStack(ctx, home)
      } catch (error) {
        if (isQuestion(error)) throw error
        throw staysOn(`${found.why}, and Kovo could not stop itself there (${reasonOf(error)})`, labsStopped)
      }
      try {
        await freePorts(ctx, config)
      } catch (error) {
        const why = `${found.why}, and it did not give the ports of Kovo back (${reasonOf(error)})`
        throw staysOn(why, `Kovo has stopped. ${labsStopped}`)
      }
      return found.why
    }
    default:
      return assertNever(found, 'content of the machine')
  }
}

/** @param {unknown} error @returns {string} a clause without its period */
const reasonOf = error => redactText(error instanceof Error ? error.message : String(error)).replace(/\.$/, '')

/**
 * The virtual machine on Linux holds the ports of the dashboard and of the labs itself, and the next sandbox needs them. Throws when it
 * does not give them back. @param {object} ctx @param {ReturnType<typeof resolveStackConfig>} config
 */
async function freePorts(ctx, config) {
  const runtime = await stackRuntime(ctx, config)
  if (!('unpublishAll' in runtime)) return
  const freed = await runtime.unpublishAll()
  if (freed.kind === 'failed') throw new Error(freed.reason)
}

/**
 * @param {object} ctx @param {string} unchanged @param {string} why both a clause without its period
 * @param {string} [stopped] what has stopped all the same, as a sentence
 */
function machineStaysOn(ctx, unchanged, why, stopped) {
  const machine = machineHere(ctx)
  const command = 'kovo setup --json'
  const said = [`Kovo did not leave ${machine}, which stays on, and ${unchanged}: ${why}.`, stopped].filter(Boolean).join(' ')
  return new CliError(said, {
    hint: `Run \`${command}\` to repair it, then run the same command again. If that does not help, restart this computer, which ends ` +
      `${machine} and everything in it, and run the same command again.`,
    remediation: [{ code: 'sandbox_not_ready', message: `Repair ${machine}`, command }],
  })
}

/** @param {object} ctx @param {string} home */
async function stopStack(ctx, home) {
  try {
    // Not its labs: a note to bring them back would start them in the other sandbox, which has none of their containers.
    await downStack({ ...ctx, err: () => {} }, { dir: home, json: true }, async () => {})
  } catch (error) {
    // Only another Kovo runs there: this one has nothing to stop.
    if (!(error instanceof OtherKovoError)) throw error
  }
}

/**
 * Can Kovo's stack run in the native Docker? Its files do not say so: a stack in the VM has the same ones. Once the runtime step
 * passed, it can, and `down` starts a stopped engine to reach it. Before that an engine that does not answer runs no stack, and
 * may never have been able to start. Throws when it may run and Kovo cannot stop it.
 * @param {object} ctx @param {string} home
 * @returns {Promise<{ kind: 'none' } | { kind: 'may_run', ctx: object }>} `ctx`: what `down` runs with
 */
async function nativeStack(ctx, home) {
  if (!existsSync(stackPaths(home).compose)) return { kind: 'none' }
  const recorded = recordedSandbox(home, ctx.now())
  if (recorded.kind === 'recorded' && recorded.installed) return { kind: 'may_run', ctx }
  const found = await engineThatAnswers(hostOf(ctx))
  switch (found.kind) {
    case 'none':
      return found
    case 'answers':
      return { kind: 'may_run', ctx: { ...ctx, stackRuntime: found.engine } }
    case 'no_compose':
      if (!(await stackIsIn({ ...ctx, stackRuntime: found.engine }, home))) return { kind: 'none' }
      throw new CliError('Kovo did not change its sandbox: Kovo is still in the Docker that it would leave, and it cannot stop there, ' +
        'because that Docker has no compose that runs. Let setup install the compose first, then change the sandbox again.', {
        hint: 'kovo setup --runtime native --json',
      })
    case 'unknown':
      throw new CliError(`Kovo did not change its sandbox: it could not look whether Kovo still runs in Docker. ${found.reason}`)
    default:
      return assertNever(found, 'answer of Docker')
  }
}

/** Has the engine of `ctx.stackRuntime` containers of this Kovo's stack? @param {object} ctx @param {string} home */
async function stackIsIn(ctx, home) {
  const config = resolveStackConfig(ctx, home)
  const { containers } = await readEngine(args => runStackDocker(ctx, config, args))
  return containers.some(container => isStackContainer(container, { home, project: config.project }))
}

/**
 * Stop Kovo's rootless dockerd (with its containerd and rootlesskit) and wait until it has ended: its systemd user unit is
 * disabled, so a lingering user manager does not start it at the next boot, and a background dockerd is signalled. Re-selecting
 * native Docker redoes the runtime step, which enables it again. A Docker Kovo did not install is never touched.
 * @param {object} ctx CLI context (`createContext`)
 */
export async function stopNativeDaemon(ctx) {
  const notice = event => event.kind === 'progress' && ctx.err(`[kovo] ${event.label}`)
  try {
    await haltEngine(/** @type {any} */ ({ ...hostOf(ctx), notice }), 'disable')
  } catch (error) {
    throw new CliError(`Kovo could not stop its Docker: ${error?.message ?? error}`)
  }
}
