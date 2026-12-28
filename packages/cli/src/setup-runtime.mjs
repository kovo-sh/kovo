// Linux sandbox selection for `kovo setup`: the Kovo VM by default, native Docker on request
// (`--runtime native`) or when this user cannot use /dev/kvm. The selection is persisted in setup-state.json so every
// later `kovo` command drives the same engine; switching engines stops the old sandbox and redoes the runtime step.
import { existsSync, readFileSync, rmSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { userInfo } from 'node:os'
import { sessionPath } from './rpc.mjs'
import { linuxPaths, SERVICE_NAME } from './runtime/linux.mjs'
import { isKovoEngine } from './runtime/linux-host.mjs'
import { probeKvm, recordKvmGroupAsk } from './runtime/linux-kvm.mjs'
import { linuxVmStatus, runtimeCommandContext, stopLinuxVm } from './runtime/index.mjs'
import { installRuntimeJob, stepJobStatus } from './setup-jobs.mjs'
import { completed, failed, remediation, runtimeOutcome, STEP_COMMAND_RESUME } from './setup-recovery.mjs'
import { cannotScan } from './container-limits.mjs'
import { isPassed, linuxEngine, saveSetupState, selectedLinuxEngine, selectRuntime } from './setup-state.mjs'
import { cmdDown, stackPaths } from './stack.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 * @typedef {{ probeKvm: (ctx: object) => Promise<{ kind: 'kvm' } | { kind: 'no_kvm', reason: string }>,
 *   stopSandbox: (ctx: object, home: string, engine: 'vm' | 'native') => Promise<void>,
 *   vmState: (ctx: object, home: string) => Promise<'running' | 'degraded' | 'stopped' | 'absent' | null> }} RuntimeChoiceDeps
 *   `vmState`: the Kovo VM's state when Linux setup selected it, else null
 */

/** Production ports (`setup-deps.mjs` spreads them into its deps; tests override them). @type {RuntimeChoiceDeps} */
export const runtimeChoiceDeps = {
  probeKvm: async ctx => {
    const host = /** @type {any} */ ({ ...runtimeCommandContext(ctx), env: ctx.env, fs: fsp, homedir: ctx.homedir })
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
 * passed before Kovo had a VM keeps its native engine. Switching engines stops the old sandbox and drops the CLI
 * session: it belongs to the old server's data, and the start step mints the new server's.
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
  const chosen = selectRuntime(state, setting, /** @type {any} */ (kvm))
  if (chosen.engineChanged) {
    await deps.stopSandbox(ctx, home, previous)
    rmSync(sessionPath(home), { force: true })
  }
  saveSetupState(home, chosen.state)
  if (pendingFallback(state) && linuxEngine(chosen.state) === 'vm')
    return { state: chosen.state, note: 'This user can use /dev/kvm now, so Kovo runs on the Kovo VM.' }
  if (!chosen.engineChanged) {
    // The re-probe of a fallback that found the same thing decided nothing new.
    const same = requested === null && state.runtime?.fallback === chosen.state.runtime?.fallback
    return { state: chosen.state, note: same ? null : fallbackNote(chosen.state) }
  }
  const engine = linuxEngine(chosen.state) === 'vm' ? 'the Kovo VM' : 'Docker on this machine'
  const why = fallbackNote(chosen.state)
  return { state: chosen.state, note: `${why ? `${why} ` : ''}Kovo now runs on ${engine}; setup prepares and starts it again.` }
}

/** The VM was asked for but /dev/kvm was not usable, and the native fallback has not finished installing. */
const pendingFallback = state =>
  state.runtime?.setting === 'vm' && state.runtime.engine === 'native' && !isPassed(state.steps.runtime)

/** A runtime job still installs the recorded engine: the selection must not change under it. */
const runtimeJobRunning = (home, state, ctx) => stepJobStatus(home, state, 'runtime', ctx.now())?.kind === 'running'

/** Why Kovo is not on its VM, while the native fallback is still being installed. @param {SetupState} state */
function fallbackNote(state) {
  if (!pendingFallback(state)) return null
  return `No usable KVM, so Kovo uses Docker on this machine instead of the Kovo VM: ${state.runtime.fallback}`
}

const CHECK_AGAIN = remediation('Check again', STEP_COMMAND_RESUME)

/**
 * The outcome of setup's last step: "ready" only when a scan worker really starts. When Docker on this Linux machine cannot
 * limit containers, the runtime install says what helps (its one root script, or a new start of the engine).
 * @param {object} local setup context (KOVO_HOME set) @param {string} home @param {object} deps
 * @param {string | null} proven the Kovo server a live proof found unchanged @param {number} deadline
 * @param {import('./setup-jobs.mjs').JobReader} reader
 * @returns {Promise<{ kind: 'running', poll: object } | { kind: 'done', details: object, warnings: { code: string, message: string }[] }
 *   | Exclude<import('./setup-state.mjs').StepOutcome, { kind: 'done' }>>}
 */
export async function scanWorkerOutcome(local, home, deps, proven, deadline, reader) {
  const worker = await deps.scanWorkerReady(local, home, proven)
  switch (worker.kind) {
    case 'started':
      return { ...completed({}), warnings: [] }
    case 'unchecked': {
      const message = `Kovo could not check that a scan worker starts on this computer. ${worker.reason}`
      return { ...completed({}), warnings: [{ code: 'scan_worker_unchecked', message }] }
    }
    case 'limits_off': {
      if (local.platform === 'linux' && selectedLinuxEngine(home) === 'native') {
        const job = await installRuntimeJob(local, home, deps, deadline, reader)
        if (job.kind === 'running') return job
        // `ready` here: the install sees nothing wrong, so the server's own words are all there is to say.
        if (job.result.kind !== 'ready') return runtimeOutcome(job.result)
      }
      return failed(cannotScan(worker.reason), [CHECK_AGAIN])
    }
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
      throw new CliError(`Unexpected scan worker check: ${String(worker.kind)}`)
  }
}

/** Prefix every envelope message of this call with `note`. */
export function withNote(emit, note) {
  if (note === null) return emit
  return (status, message, ...rest) => emit(status, `${note} ${message}`, ...rest)
}

/**
 * Stop the sandbox Kovo is leaving: the VM (its stack stops with it), or the native stack (frees the dashboard port)
 * and then Kovo's own rootless Docker daemon. Installed files stay, so switching back is quick.
 * @param {object} ctx @param {string} home @param {'vm' | 'native'} engine
 */
async function stopSandbox(ctx, home, engine) {
  if (engine === 'vm') {
    const stopped = await stopLinuxVm(ctx)
    if (stopped.kind === 'failed') throw new CliError(`Kovo could not stop its VM: ${stopped.reason}`)
    return
  }
  if (existsSync(stackPaths(home).compose)) await cmdDown({ ...ctx, err: () => {} }, { dir: home, json: true })
  await stopNativeDaemon(ctx)
}

/** systemd stops dockerd (and its containers) within its own stop timeout; this bounds a hung user manager. */
const STOP_TIMEOUT_MS = 120_000

/**
 * Stop Kovo's rootless dockerd (with its containerd and rootlesskit): disable its systemd user unit, so a lingering
 * user manager does not start it at the next boot, or signal the background dockerd from its pidfile. Re-selecting
 * native Docker redoes the runtime step, which enables it again. A Docker Kovo did not install is never touched.
 * @param {object} ctx CLI context (`createContext`)
 */
export async function stopNativeDaemon(ctx) {
  const { exec } = runtimeCommandContext(ctx)
  const paths = linuxPaths(ctx.homedir)
  if (existsSync(paths.unit)) {
    const off = await exec('systemctl', ['--user', 'disable', '--now', SERVICE_NAME], { timeoutMs: STOP_TIMEOUT_MS })
    if (off.code !== 0) throw new CliError(`Kovo could not stop its Docker service: ${off.stderr.trim()}`)
  }
  const pid = readFileOrNull(paths.pidfile)?.trim()
  if (!pid || !/^\d+$/.test(pid)) return
  // Only Kovo's own dockerd: a recycled pid belongs to some other process.
  if (isKovoEngine(paths, readFileOrNull(`/proc/${pid}/cmdline`) ?? '')) {
    const kill = await exec('kill', ['-TERM', pid], { timeoutMs: STOP_TIMEOUT_MS })
    if (kill.code !== 0) throw new CliError(`Kovo could not stop its Docker daemon: ${kill.stderr.trim()}`)
  }
  rmSync(paths.pidfile, { force: true })
}

/** @param {string} file */
function readFileOrNull(file) {
  try {
    return readFileSync(file, 'utf8')
  } catch (error) {
    if (error?.code === 'ENOENT') return null
    throw error
  }
}
