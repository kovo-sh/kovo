// The engine and compose calls behind every stack command: settings, runtime, docker-proxy socket, and their failures.
// The per-operation caches (runtime, socket, published VM port) live here only.
import { existsSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { userInfo } from 'node:os'
import { dirname, isAbsolute, relative } from 'node:path'
import { composeHiding } from './compose-secrets.mjs'
import { resolveDockerSocket } from './docker-socket.mjs'
import { redactText } from './fix-prompt.mjs'
import { clearCopies, findLostGate, forgetGate, leaveGate, settleCopies } from './lab-copy-gate.mjs'
import { clearLeftovers } from './lab-copy-leftovers.mjs'
import { ANSI_ESCAPES, LAB_BOOT_LOG_TAIL_LINES } from './lab-network.mjs'
import { lastDocker, onSystemDocker, runtimeCommandContext, runtimeFor, runtimeNow, systemDocker } from './runtime/index.mjs'
import { notStarted } from './runtime/docker-answer.mjs'
import { isUserBusFailure, kvmGroupRoute, NO_USER_BUS, USER_BUS_HINT } from './runtime/linux-session.mjs'
import { engineStop } from './runtime/linux-engine.mjs'
import { isLeftContainer } from './runtime/linux-left-containers.mjs'
import { VM_ENGINE } from './runtime/linux-vm-runtime.mjs'
import { isKovosEngine, isMarkedOff, machineHere, machineOf } from './runtime/own-machine.mjs'
import { restartNotice } from './runtime/sick-vm.mjs'
import { distroStopped } from './runtime/windows.mjs'
import { giveFiles } from './runtime/windows-files.mjs'
import { wslenvWithoutPaths, wslFailure } from './runtime/windows-host.mjs'
import { recordingPull } from './pulled-image-ids.mjs'
import { TOKEN_RE } from './rpc.mjs'
import { reusedDockerDown } from './sandbox-left.mjs'
import { recordEngine } from './stack-started.mjs'
import { STACK_SETTINGS, stackEnvProblem, stackErrorTeller, stackLineTeller, stackSecrets } from './stack-compose-words.mjs'
import {
  composeFiles, DEFAULT_BIND, DEFAULT_PORT, DEFAULT_PROJECT, readDotEnv, recordPulledImage, scratchVolumeName, stackPaths,
} from './stack-files.mjs'
import { freeProject, prepareUp, stopOrDown } from './stack-guard.mjs'
import { isKovoRef } from './stack-owner.mjs'
import { stackBind, stackPort, stackProject } from './stack-settings.mjs'
import { CliError, readState, stackConnection } from './util.mjs'
import { IMAGE_TAG_RE, imagesForTag, installSource, serverPin } from './version.mjs'

/** Resolve stack settings: flag > process env > `<home>/.env` > saved state > default. */
export function resolveStackConfig(ctx, home, flags = {}, { forUp = false } = {}) {
  const dotenv = readDotEnv(stackPaths(home).env)
  const state = readState(home)
  const pick = (...vals) => vals.find(v => v !== undefined && v !== null && String(v).trim() !== '')
  const portRaw = pick(flags.port, ctx.env.KOVO_PORT, dotenv.KOVO_PORT, state.port, DEFAULT_PORT)
  const port = stackPort(portRaw)
  const bind = stackBind(pick(flags.bind, ctx.env.KOVO_BIND_HOST, ctx.env.KOVO_BIND, dotenv.KOVO_BIND_HOST, state.bind, DEFAULT_BIND))
  // `kovo up` always runs the server image this install pins (install.json, else this CLI's release) unless --tag is
  // explicit; `ctx.installSource` is a test seam (production contexts read the CLI's own install.json).
  const pin = serverPin((ctx.installSource ?? installSource)())
  const tag = String(forUp ? pick(flags.tag, pin.tag) : pick(flags.tag, state.tag, pin.tag))
  if (!IMAGE_TAG_RE.test(tag)) throw new CliError(`--tag must be a Docker image tag such as ${pin.tag} (got "${tag}").`)
  const images = imagesForTag(tag)
  const kovoImage = pick(ctx.env.KOVO_IMAGE, images.kovoImage)
  const workerImage = pick(ctx.env.KOVO_WORKER_IMAGE, images.workerImage)
  const project = stackProject(pick(ctx.env.KOVO_COMPOSE_PROJECT, state.project, DEFAULT_PROJECT))
  const scratchVolume = pick(ctx.env.KOVO_WORKER_SCRATCH_VOLUME, dotenv.KOVO_WORKER_SCRATCH_VOLUME, scratchVolumeName(project))
  // Kovo only answers on loopback origins (or KOVO_PUBLIC_ORIGIN): `origin` is the Host/Origin we present.
  return { home, port, bind, tag, pin, kovoImage, workerImage, project, scratchVolume, ...stackConnection({ bind, port }) }
}

/**
 * Environment passed to `docker compose` (exact variable names used by docker-compose.yml). `dockerSock` is the
 * resolved host engine socket docker-proxy mounts (`resolveDockerSocket`; rootless-aware).
 */
export function composeEnv(ctx, config, dockerSock) {
  return {
    ...ctx.env,
    KOVO_VERSION: config.tag,
    KOVO_IMAGE: config.kovoImage,
    KOVO_WORKER_IMAGE: config.workerImage,
    KOVO_PORT: String(config.port),
    KOVO_BIND_HOST: config.bind,
    KOVO_DOCKER_SOCK: dockerSock.path,
    KOVO_WORKER_SCRATCH_VOLUME: config.scratchVolume,
  }
}

/** Kovo's own sandbox, not a Docker the user already had. @param {{ engine: string }} runtime */
export const isOwnEngine = runtime => isKovosEngine(runtime.engine)

// Share one runtime and one socket resolution across a stack operation.
const runtimes = new WeakMap()
const dockerSockByConfig = new WeakMap()

/**
 * @typedef {import('./runtime/linux-vm-runtime.mjs').VmMissing | { kind: 'missing', plan: string }
 *   | { kind: 'restart_required', reason?: string } | { kind: 'blocked' | 'needs_human', reason: string }
 *   | import('./runtime/docker-answer.mjs').NotStarted} EngineNotReady `not_started`: only for a {@link LookingCtx}
 */

/** Kovo's managed engine does not run. Callers that need to know why branch on `result`, never on the message. */
export class ManagedEngineError extends CliError {
  /** @param {string} message @param {EngineNotReady} result @param {ConstructorParameters<typeof CliError>[1]} options */
  constructor(message, result, options) {
    super(message, options)
    this.name = 'ManagedEngineError'
    this.result = result
  }
}

/** The Docker of the user's that Kovo runs in does not answer. */
export class UsersDockerDownError extends CliError {
  /** @param {Extract<import('./sandbox-left.mjs').SandboxLeft, { kind: 'reused_down' }>} down */
  constructor({ cause, fix }) {
    super(`${cause}.`, { hint: fix, remediation: [{ code: 'sandbox_not_ready', message: fix, command: 'kovo setup --json' }] })
    this.name = 'UsersDockerDownError'
  }
}

/**
 * Why a stack command could not get Kovo's managed engine running (`ensureRunning` returned non-ready). A restart without a reason is Windows'.
 * @param {EngineNotReady} result
 */
export function managedEngineError(result) {
  const reason = result.kind === 'restart_required' && result.reason === undefined
    ? 'Windows needs a restart to finish preparing the sandbox.'
    : redactText((result.kind === 'missing' ? result.plan : result.reason) ?? 'Kovo could not start its sandbox engine.')
  const command = 'kovo setup --json'
  return new ManagedEngineError(reason, result, {
    hint: `Run \`${command}\` to finish preparing the sandbox.`,
    remediation: [{ code: 'sandbox_not_ready', message: 'Finish preparing the sandbox', command }],
  })
}

/** @typedef {import('./runtime/index.mjs').LookingCtx} LookingCtx */

/**
 * The context of a command that only looks. Where it cannot ask Docker, a Docker command throws, by {@link whyNotStarted}.
 * @param {import('./runtime/index.mjs').Ctx} ctx @returns {LookingCtx}
 */
export const onlyLooking = ctx => ({ ...ctx, onlyLooks: true })

/**
 * Why a Docker command of a {@link LookingCtx} was not run, as a clause; any other error is thrown on. @param {unknown} error
 * @returns {string}
 */
export function whyNotStarted(error) {
  if (error instanceof ManagedEngineError && error.result.kind === 'not_started') return error.result.reason
  throw error
}

/** Kovo VM dashboard forwards established per stack config (QEMU drops them when the VM restarts). */
const vmPublished = new WeakMap()

/**
 * The engine a stack command drives. On the Kovo VM the dashboard port is also forwarded from host 127.0.0.1 into
 * the guest (idempotent), so `http://127.0.0.1:<port>` works after every VM (re)start, as with a native engine. Not while setup leaves the
 * VM (`ctx.leavesEngine`): Kovo can have that port in the other Docker already, and nobody opens the dashboard in this one. Nor for a
 * `config` that has only the home, before the port is known (`state-repair.mjs`), nor for a command that only looks.
 */
export async function stackRuntime(ctx, config) {
  const runtime = await engineRuntime(ctx, config)
  if (runtime.engine !== VM_ENGINE || ctx.onlyLooks || ctx.leavesEngine !== undefined || config.port === undefined) return runtime
  let published = vmPublished.get(config)
  if (!published) {
    published = runtime.publish({ hostPort: config.port, guestPort: config.port }).then(result => {
      if (result.kind === 'ok') return runtime
      throw new CliError(`Kovo could not publish its dashboard port from the Kovo VM: ${redactText(result.reason)}`, {
        hint: `${result.kind === 'taken' ? 'Free the port (or pass --port), then run' : 'Run'} \`kovo setup --json\` again.`,
      })
    })
    vmPublished.set(config, published)
  }
  return published
}

/**
 * The Docker of this home for a {@link LookingCtx}. Whatever keeps it from an answer, {@link whyNotStarted} reads the error.
 * @param {LookingCtx} ctx @param {string} home
 */
async function engineNow(ctx, home) {
  const now = await runtimeNow(ctx, home)
  if (now.kind === 'ready') return now
  const down = lastDocker(ctx, home).kind === 'users' ? await reusedDockerDown(ctx, home) : null
  throw managedEngineError(down === null ? now : notStarted(down.cause))
}

async function engineRuntime(ctx, config) {
  // One on record (`live-proof.mjs`) can be Kovo's WSL distro, off by now, and any command in that starts it.
  const isLookedAt = ctx.onlyLooks && ctx.stackRuntime?.engine === 'wsl-kovo'
  if (ctx.stackRuntime && !isLookedAt) return ctx.stackRuntime
  if (onSystemDocker(ctx, config.home)) return systemDocker()
  let pending = runtimes.get(ctx)
  if (!pending) {
    const isOff = isMarkedOff(ctx)
    const onStart = () => {
      if (isOff) ctx.err(`[kovo] Starting ${machineHere(ctx)}, which \`kovo down\` stopped. This takes a little longer.`)
    }
    // ensureRunning restarts Kovo's own stopped engine (e.g. after a reboot) so every stack command self-heals.
    // `--dir` may name another home than the environment: the Docker of that one counts.
    const ofHome = { ...ctx, env: { ...ctx.env, KOVO_HOME: config.home } }
    pending = ctx.onlyLooks ? engineNow(ofHome, config.home) : runtimeFor(ofHome, false, onStart).ensureRunning().then(async result => {
      if (result.kind === 'ready') {
        const notice = restartNotice(result)
        // Kovo's own containers start with the VM; a lab does not.
        if (notice !== null) ctx.err(`[kovo] ${notice} If a lab was running, \`kovo setup --json\` brings it back.`)
        return result
      }
      // A stopped Docker of the user's looks like none at all: `result` would then ask for what Kovo's own Docker needs.
      const down = await reusedDockerDown(ctx, config.home)
      throw down === null ? managedEngineError(result) : new UsersDockerDownError(down)
    })
    runtimes.set(ctx, pending)
  }
  return pending
}

/** @param {import('./runtime/index.mjs').ReadyRuntime} runtime */
function runtimeEnv(runtime, env) {
  if (runtime.engine === 'wsl-kovo') {
    const names = STACK_SETTINGS.filter(name => env[name] !== undefined)
    const windowsOnly = new Set([...names, 'DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_CONFIG'])
    const forwarded = wslenvWithoutPaths(env.WSLENV ?? '').split(':').filter(entry => entry && !windowsOnly.has(entry.split('/')[0]))
    return { ...env, WSLENV: [...forwarded, ...names].join(':') }
  }
  if (!('dockerHost' in runtime) || runtime.dockerHost === null) return env
  const selected = { ...env, DOCKER_HOST: runtime.dockerHost }
  delete selected.DOCKER_CONTEXT
  // QEMU's host forward reaches the guest on its slirp NIC, never its loopback; only the forward binds the host (on
  // 127.0.0.1), and slirp accepts no other inbound traffic.
  if (runtime.engine === VM_ENGINE && selected.KOVO_BIND_HOST !== undefined) selected.KOVO_BIND_HOST = '0.0.0.0'
  return selected
}

export async function runStackDocker(ctx, config, args, options = {}) {
  const runtime = await stackRuntime(ctx, config)
  const docker = (dockerArgs, more = {}) => {
    const [command, ...argv] = runtime.dockerArgv(dockerArgs)
    return ctx.runner(command, argv, { ...more, env: runtimeEnv(runtime, options.env ?? ctx.env) })
  }
  if (args[0] !== 'pull') return docker(args, options)
  const ref = /** @type {string} */ (args.at(-1))
  const pull = () => docker(args, options)
  const result = isKovoRef(ref) ? await recordingPull(docker, config.home, ref, pull) : await pull()
  if (result.code === 0) recordPulledImage(config.home, ref)
  return result
}

/** The docker-proxy socket for `config` (memoized per config object). */
export function stackDockerSocket(ctx, config) {
  let resolved = dockerSockByConfig.get(config)
  if (!resolved) {
    resolved = stackRuntime(ctx, config).then(runtime => {
      if (runtime.engine === 'wsl-kovo') return { path: '/var/run/docker.sock', source: 'kovo WSL distro' }
      if (runtime.engine === VM_ENGINE) return { path: '/var/run/docker.sock', source: 'Kovo VM' }
      const runner = (_command, args, options) => runStackDocker(ctx, config, args, options)
      return resolveDockerSocket({ ...ctx, runner, env: runtimeEnv(runtime, ctx.env) }, readDotEnv(stackPaths(config.home).env))
    })
    dockerSockByConfig.set(config, resolved)
  }
  return resolved
}

export function composeArgs(config) {
  return ['compose', ...composeProjectArgs(config)]
}

function composeProjectArgs(config) {
  const [main, ...others] = composeFiles(config.home).named
  const files = [main, ...others.filter(file => existsSync(file))]
  return ['--project-name', config.project, '--project-directory', config.home, ...files.flatMap(file => ['-f', file])]
}

/**
 * Run compose. Kovo's WSL distro, where it runs on Windows, sees no file of this computer ({@link giveCompose}).
 * @returns {Promise<{ code: number, stdout: string, stderr: string }>}
 */
export async function runCompose(ctx, config, args, { gives = null, ...options } = {}) {
  const runtime = await stackRuntime(ctx, config)
  const notGiven = runtime.engine === 'wsl-kovo' ? await giveCompose(ctx, config, args, gives) : null
  if (notGiven !== null) {
    const stderr = `Kovo could not copy its files into its WSL distro: ${wslFailure(notGiven)}`
    if (String(options.stdio).startsWith('inherit')) ctx.err(`[kovo] ${stderr}`)
    return { ...notGiven, stderr }
  }
  const [command, ...argv] = runtime.composeArgv(args, config.home)
  return ctx.runner(command, argv, { cwd: config.home, ...options, env: runtimeEnv(runtime, options.env ?? ctx.env) })
}

/**
 * Give Kovo's WSL distro what compose reads from the Kovo home: the files the command names, and for Kovo's own stack those that
 * compose looks for itself. One that is not there goes there too: compose would still read an old `.env`. What a start of a lab holds
 * is in a folder of its own (`lab-held-files.mjs`), and is in no other one on its way either.
 * @param {string[]} args @param {{ folder: string, files: string[] } | null} gives more files that it reads, in a folder that also has
 *   those the command names @returns {ReturnType<typeof giveFiles>}
 */
async function giveCompose(ctx, { home }, args, gives) {
  const named = args.filter((_, i) => ['-f', '--env-file'].includes(args[i - 1]))
  const own = args[args.indexOf('--project-directory') + 1] === home ? composeFiles(home).found : []
  const nameIn = (folder, file) => relative(folder, file).replaceAll('\\', '/')
  const files = [...new Set([...named, ...(gives?.files ?? []), ...own])].filter(file => isAbsolute(file))
    .filter(file => !nameIn(home, file).startsWith('../') && !isAbsolute(nameIn(home, file)))
  if (files.length === 0) return null
  const folders = new Set(files.map(file => dirname(file)))
  const [only] = own.length === 0 && folders.size === 1 ? folders : [home]
  const folder = gives?.folder ?? only
  return giveFiles(runtimeCommandContext(ctx), folder, files.map(file => nameIn(folder, file)))
}

/** The Kovo home as the engine's compose sees it (its path inside the `kovo` WSL distro). */
export const engineHome = async (ctx, config) => (await stackRuntime(ctx, config)).composeArgv([config.home]).at(-1)

/**
 * A compose command on the stack. One that starts, stops or removes containers first makes sure that it reaches only Kovo's
 * own (`stack-guard.mjs`). `down --volumes` keeps every volume and throws while private
 * copies of labs are left. `leftAlone`: what `up`, `stop` or `down` left because it is not Kovo's, as a sentence.
 * `dataLeft`: `down --volumes` left the data volume. `startFault`: read before a value is hidden, for {@link composeUpFailure}.
 * @returns {Promise<{ code: number, stdout: string, stderr: string, startFault?: StartFault, leftAlone?: string | null, dataLeft?: boolean }>}
 */
export async function compose(ctx, config, args, options = {}) {
  const env = composeEnv(ctx, config, await stackDockerSocket(ctx, config))
  const { home, project } = config
  const runtime = await stackRuntime(ctx, config)
  const onFiles = (command, more) => {
    const streams = more.stdio === 'inherit'
    const about = { home, project, args: composeProjectArgs(config), command, ctx, runtime }
    const call = async (words, given) => {
      const result = await runCompose(ctx, config, [...composeProjectArgs(config), ...words], { ...given, env })
      // The terminal has it already.
      return streams ? { ...result, stderr: '' } : result
    }
    const problem = () => {
      const found = stackEnvProblem(home)
      // With the terminal as its output, nobody reads what the call answers.
      if (found !== null && streams) ctx.err(`[kovo] ${found}`)
      return found
    }
    // Compose writes to the terminal itself only when it can say nothing secret there; else its errors pass through Kovo.
    const terminal = streams && stackSecrets(home).length > 0 ? { stdio: 'inherit-stdout', onLine: line => ctx.err(line) } : {}
    const run = composeHiding(call, {
      ...{ problem, secrets: () => stackSecrets(home) },
      hide: secrets => stackErrorTeller(about, secrets),
      hideLine: secrets => stackLineTeller(about, secrets),
      facts: result => ({ startFault: result === null ? 'other' : startFaultOf(result) }),
    })
    return run(command, { ...more, ...terminal })
  }
  const run = () => onFiles(args, options)
  if (!['up', 'stop', 'down'].includes(args[0])) return run()
  const names = { home: await engineHome(ctx, config), project: config.project }
  const port = { names, docker: command => runStackDocker(ctx, config, command), compose: command => onFiles(command, {}) }
  const copies = { home, project, names, say: ctx.err, onStack: port.compose,
    // The image that started the gate: a later command may not have the setting that named it.
    image: args[0] === 'up' ? config.kovoImage : (readState(home).kovoImage ?? config.kovoImage),
    docker: (command, more) => runStackDocker(ctx, config, command, more) }
  // Kovo may have left the machine with its gate for a Docker of the user's: nothing of the gate's may start there.
  const ownMachine = machineOf(runtime.engine) !== null
  if (ownMachine) await findLostGate(copies)
  else leaveGate(home)
  if (args[0] !== 'up') {
    const cleared = await clearCopies(copies)
    // Before the networks go: a piece of a copy would hold one.
    const allGone = cleared === 'cleared' && (await clearLeftovers(copies))
    // Only the gate's journal, on a volume, knows the copies that are left: without it nothing could ever remove them.
    const keepVolumes = cleared === 'left' && args.includes('--volumes')
    const words = keepVolumes ? args.filter(word => word !== '--volumes') : args
    const ended = await stopOrDown(port, words, () => onFiles(words, options)).finally(async () => {
      // A gate that would not stop by itself is gone only now.
      if (cleared === 'left' || cleared === 'not_ours') await clearLeftovers(copies)
    })
    if (keepVolumes && ended.code === 0) {
      throw new CliError('The stack was stopped, but Kovo deleted no volumes: they hold the list of the private copies it could not remove.', {
        hint: 'Fix what stopped the removal, then run `kovo down --volumes` again.',
      })
    }
    if (args[0] === 'down' && allGone && ended.code === 0) await forgetGate(copies)
    return ended
  }
  const turnOff = async () => {
    const down = await compose(ctx, config, ['down'])
    if (down.code !== 0) throw dockerFailure('`docker compose down`', down)
  }
  // First what is the user's or another Kovo's: the gate's settings lie on a volume with the stack's name.
  const leftAlone = await prepareUp(port)
  const wanted = ctx.env.KOVO_LAB_COPIES === '1'
  const on = await settleCopies(copies, { wanted, ownMachine, turnOff })
  if (leftAlone !== null) ctx.err(`[kovo] ${leftAlone}`)
  const up = await run()
  // A home without a setup stays on the system's Docker, and the next setup is its first.
  if (up.code === 0 && !onSystemDocker(ctx, home)) recordEngine(home, runtime)
  // The old gate has stopped, and no new one may have started.
  if (on && up.code !== 0) await clearLeftovers(copies)
  return { ...up, leftAlone }
}

/**
 * `config` with the project name this home's stack gets: the recorded one, the user's `KOVO_COMPOSE_PROJECT`, or for a new
 * install the first that nothing of the user's has in Docker. `note`: why it is not the usual name.
 * @returns {Promise<{ config: ReturnType<typeof resolveStackConfig>, note: string | null }>}
 */
export async function nameStack(ctx, config) {
  const chosen = readState(config.home).project ?? ctx.env.KOVO_COMPOSE_PROJECT
  if (chosen) return { config, note: null }
  const docker = command => runStackDocker(ctx, config, command)
  const project = await freeProject({ home: await engineHome(ctx, config), docker })
  if (project === config.project) return { config, note: null }
  const note = `Docker already had something under the project name \`${config.project}\` that was not Kovo's, ` +
    `so Kovo took the name \`${project}\`.`
  return { config: { ...config, project, scratchVolume: renamedScratch(config, project) }, note }
}

/** A scratch volume the user named stays. @param {ReturnType<typeof resolveStackConfig>} config @param {string} project */
const renamedScratch = ({ project: before, scratchVolume }, project) =>
  scratchVolume === scratchVolumeName(before) ? scratchVolumeName(project) : scratchVolume

export function requireStack(config) {
  const paths = stackPaths(config.home)
  if (!existsSync(paths.compose)) {
    throw new CliError(`No Kovo stack found in ${config.home}.`, { hint: 'Run `kovo up` first (or pass --dir).' })
  }
}

/**
 * A failed Docker command as an error. Docker names the cause last, so the last lines are kept whole; only earlier
 * lines of a long log are left out, and the message says how many.
 * @param {string} what @param {{ code: number, stdout?: string, stderr?: string }} res
 */
export function dockerFailure(what, res) {
  const lines = String(res.stderr || res.stdout || '')
    .replace(ANSI_ESCAPES, '')
    .split(/\r?\n|\r/)
    .map(line => line.trim())
    .filter(Boolean)
  const tail = lines.slice(-LAB_BOOT_LOG_TAIL_LINES).map(line => redactText(line, { max: Number.POSITIVE_INFINITY }))
  const left = lines.length - tail.length
  const detail = [...(left > 0 ? [`[${left} earlier lines left out]`] : []), ...tail].join(' | ')
  return new CliError(`${what} failed (exit ${res.code})${detail ? `: ${detail}` : ''}.`, { hint: 'Run `kovo doctor` to diagnose Docker.' })
}

/**
 * On Windows, `failure` (a clause without its period) as an error that says the kovo WSL distro has stopped, when it
 * has: then a refused connection or a silent engine is only the symptom. Null everywhere else.
 * @param {string} failure @returns {Promise<CliError | null>}
 */
export async function stoppedDistroError(ctx, config, failure) {
  if ((await stackRuntime(ctx, config)).engine !== 'wsl-kovo' || !(await distroStopped(runtimeCommandContext(ctx)))) return null
  const command = 'kovo setup --json'
  return new CliError(`${failure}: the \`kovo\` WSL distro that Kovo runs in has stopped.`, {
    hint: `Run \`${command}\` to start it again.`,
    remediation: [{ code: 'sandbox_stopped', message: "Start Kovo's WSL distro again", command }],
  })
}

/**
 * Why a container does not start, when it is this login or what an earlier Docker left.
 * @typedef {'user_bus' | 'user_session' | 'left_container' | 'other'} StartFault
 * @param {{ stdout?: string, stderr?: string }} res @returns {StartFault}
 */
function startFaultOf(res) {
  const text = `${res.stderr ?? ''}\n${res.stdout ?? ''}`
  if (isUserBusFailure(text)) return 'user_bus'
  if (isLeftContainer(text)) return 'left_container'
  return /\/sys\/fs\/cgroup\/user\.slice\/user-\d+\.slice/.test(text) ? 'user_session' : 'other'
}

/**
 * A container of a Docker that ended hard still runs, or its state is left, and the Docker of now cannot end it. The start of Kovo's own
 * Docker does (`linux-left-containers.mjs`); in another one Kovo ends nothing, and a new start of the computer is what helps.
 * @returns {Promise<CliError>}
 */
async function leftContainerError(ctx) {
  const command = 'kovo setup --json'
  const { engine } = await (ctx.stackRuntime ?? runtimes.get(ctx) ?? systemDocker())
  const own = engine === 'kovo-rootless-docker'
  const host = { ...runtimeCommandContext(ctx), env: ctx.env, fs: fsp, homedir: ctx.homedir }
  const stop = own ? await engineStop(host) : 'restart this computer'
  const first = stop[0].toUpperCase() + stop.slice(1)
  return new CliError(
    `Docker could not start Kovo: ${own ? "Kovo's Docker" : 'the Docker on this computer'} ended without an orderly stop (killed, or out `
      + 'of memory), and a container from before still stands in the way. Setup alone does not change that.',
    {
      hint: `${first}, then run \`${command}\`. Kovo's data stays.`,
      remediation: [
        { code: 'left_container', message: first, command: null },
        { code: 'next_step', message: 'Then start Kovo again', command },
      ],
    },
  )
}

/** `compose up` failures; one with a cause that Kovo knows ({@link StartFault}) gets a plain message. */
export async function composeUpFailure(ctx, res) {
  const { startFault = startFaultOf(res) } = res
  if (startFault === 'user_bus') {
    const remediation = [{ code: 'no_user_bus', message: USER_BUS_HINT, command: 'kovo setup --json' }]
    return new CliError(NO_USER_BUS, { hint: USER_BUS_HINT, remediation })
  }
  if (startFault === 'left_container') return leftContainerError(ctx)
  if (startFault === 'other') return dockerFailure('`docker compose up -d`', res)
  const user = userInfo().username
  return noUserSessionError(user, await kvmGroupRoute({ ...runtimeCommandContext(ctx), env: ctx.env, fs: fsp }, user))
}

/**
 * A `su` / `sudo -u` / cron login has no systemd user session: rootless dockerd's systemd cgroup driver finds no user
 * slice, so no container starts. The kvm-group route to the Kovo VM comes first when /dev/kvm exists but is denied.
 * @param {string} user
 * @param {Awaited<ReturnType<typeof kvmGroupRoute>>} kvm
 */
export function noUserSessionError(user, kvm) {
  const native = `log in as ${user} directly (SSH or the desktop session), then run \`kovo setup --json\``
  const hint = kvm.kind === 'kvm_group' ? `${kvm.title}: \`${kvm.command}\`. Or ${native}.` : `${native[0].toUpperCase()}${native.slice(1)}.`
  return new CliError(
    'Docker could not start Kovo\'s containers: this login has no systemd user session (it was opened with `su`, '
      + '`sudo -u` or cron), so the engine cannot create container cgroups.',
    { hint },
  )
}

/** Read the owner session token from the running `kovo` container (`/data/local-session`). */
export async function readContainerSessionToken(ctx, config) {
  const res = await compose(ctx, config, ['exec', '-T', 'kovo', 'cat', '/data/local-session'])
  const token = String(res.stdout ?? '').trim()
  if (res.code !== 0 || !TOKEN_RE.test(token)) {
    const failure = 'Could not read the Kovo session from the running container'
    throw await stoppedDistroError(ctx, config, failure) ?? new CliError(`${failure}.`, {
      hint: 'Is the stack running? Check `kovo status` / `kovo logs`.',
    })
  }
  return token
}
