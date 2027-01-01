// Adapt the CLI host context to each platform's runtime ports.
import { existsSync } from 'node:fs'
import * as fs from 'node:fs/promises'
import { arch } from 'node:os'
import * as oldLabs from '../lab-without-record.mjs'
import { outsideFetch } from '../outside-request.mjs'
import { resolveHome } from '../rpc.mjs'
import { interruptedScans, serverReachesDocker } from '../sandbox-use.mjs'
import { loadSetupState, recordedSandbox, selectedLinuxEngine, setupStatePath } from '../setup-state.mjs'
import { lastEngine, readStarted, startedEngine } from '../stack-started.mjs'
import { CliError } from '../util.mjs'
import { runtimeCommandContext } from './command-context.mjs'
import { NEVER_RAN, OWN_DOCKER } from './last-docker.mjs'
import * as linux from './linux.mjs'
import { exists } from './linux-host.mjs'
import { nodeVmNet, vmHoldsNothing, vmProvenOff } from './linux-vm.mjs'
import { createVmRuntime, VM_PORTS } from './linux-vm-runtime.mjs'
import * as macos from './macos.mjs'
import { clearMachineOff, isKovosEngine, isMarkedOff, machineOf } from './own-machine.mjs'
import * as windows from './windows.mjs'
import { engineInUse } from './reused-docker.mjs'
import { endKeeper, keeperNews, keeperState, keepWslUp, turnKeeperOff, turnKeeperOn, windowsDriveNote } from './wsl-guest.mjs'

export { systemDocker } from './linux.mjs'
export { runtimeCommandContext, runWindowsPowerShell } from './command-context.mjs'

/** @typedef {Extract<Awaited<ReturnType<typeof linux.install | typeof macos.install | typeof windows.install>>, {kind:'ready'}>
 *   | import('./linux-vm-runtime.mjs').VmReady} ReadyRuntime */

/**
 * @typedef {ReturnType<typeof import('../util.mjs').createContext>} Ctx
 * @typedef {Ctx & { readonly onlyLooks: true }} LookingCtx the context of a command that only looks (`onlyLooking` in
 *   `../stack-engine.mjs`): every Docker command of it ends at {@link runtimeNow}, and {@link runtimeFor} does not take it
 */

/** Setup only looks into the machine that it is leaving. @returns {Promise<never>} */
const noRestart = async () => {
  throw new Error('the machine needs a restart, which would end what runs in it')
}

/**
 * The runtime host ports over the CLI context. `ctx.leavesEngine`: setup is leaving Kovo's machine.
 * @param {boolean} interactive
 */
function hostFor(ctx, interactive) {
  return {
    ...runtimeCommandContext(ctx),
    fetch: outsideFetch,
    fs,
    env: ctx.env,
    sleep: ctx.sleep,
    interactive,
    now: ctx.now,
    // `kovo setup` and `kovo uninstall` pass `onRuntimeNotice` to surface a waiting UAC dialog or VM progress. Every other command
    // tells its user only of a wait that has no limit.
    notice: ctx.onRuntimeNotice ?? (event => {
      if (event.kind === 'progress' && event.total === null) ctx.err(`[kovo] ${event.label}`)
    }),
    interruptedScans: async () => interruptedScans(ctx, resolveHome(ctx)),
    serverReachesDocker: async () => serverReachesDocker(ctx, resolveHome(ctx)),
    beforeRestart: ctx.leavesEngine === undefined ? async () => oldLabs.beforeDockerRestart(ctx, resolveHome(ctx)) : noRestart,
    // Setup's sandbox job asks the Kovo server; without it, whether a scan runs is not known.
    sandboxUse: ctx.sandboxUse ?? (async () => ({ project: '', scans: { kind: 'unknown', reason: 'nothing asked the Kovo server' } })),
  }
}

/**
 * The sandbox runtime of this system. Once its engine runs, the machine is no longer off (`own-machine.mjs`). Every start of Kovo's own
 * Docker goes through here, so here Kovo asks before it and looks after it (`lab-without-record.mjs`): Docker may start a lab together
 * with itself of which Kovo does not know the folder.
 * @param {Ctx & { onlyLooks?: never }} ctx @param {boolean} interactive
 * @param {() => void} [onStart] called when nothing holds the start back
 */
export function runtimeFor(ctx, interactive, onStart = () => {}) {
  if ('onlyLooks' in ctx) throw new Error('A command that only looks starts no Docker.')
  const runtime = systemRuntime(ctx, interactive)
  /** @template {() => Promise<{ kind: string }>} F @param {F} start @returns {F} */
  const starting = start => /** @type {F} */ (async () => {
    const home = resolveHome(ctx)
    await oldLabs.beforeDockerStart(ctx, home)
    onStart()
    const result = await start()
    if (result.kind === 'ready') {
      clearMachineOff(ctx)
      await oldLabs.afterDockerStart(ctx, home, /** @type {ReadyRuntime} */ (result))
    }
    return result
  })
  return { ...runtime, ensureRunning: starting(runtime.ensureRunning), install: starting(runtime.install) }
}

/**
 * The Docker that {@link runtimeFor} would bring up, as it is now: it starts and installs nothing. In a VM of Kovo's on Linux whose Docker
 * does not answer, it waits for the command that starts or stops that VM right now.
 * @param {LookingCtx} ctx @param {string} home
 * @returns {Promise<ReadyRuntime | import('./docker-answer.mjs').NotStarted>}
 */
export async function runtimeNow(ctx, home) {
  const host = hostFor(ctx, false)
  const homedir = () => ctx.homedir
  const last = lastDocker(ctx, home)
  switch (ctx.platform) {
    case 'linux':
      return selectedLinuxEngine(home) === 'vm' ? createVmRuntime(VM_PORTS).look(linuxHost(ctx)) : linux.look(linuxHost(ctx), last)
    case 'darwin':
      return macos.look({ ...host, homedir }, last)
    case 'win32':
      return windows.look({ ...host, homedir, arch: arch() }, last)
    default:
      throw new CliError(`Kovo has no sandbox runtime for ${ctx.platform}.`, { exitCode: 4 })
  }
}

/**
 * The Docker that Kovo of this home last ran in, by its record. It asks nothing and starts nothing: what happens to run on this
 * computer says nothing about where Kovo is. On Linux it is about native Docker: the Kovo VM is a choice of its own (`--runtime`).
 * @param {{ platform: string, homedir: string }} ctx @param {string} home
 * @param {() => import('../setup-state.mjs').SetupState} [setup] the caller's, where it has read it; a damaged file says nothing
 * @returns {import('./last-docker.mjs').LastDocker}
 */
export function lastDocker(ctx, home, setup = () => loadSetupState(home, 0)) {
  const engine = startedEngine(home) ?? setupEngine(home, setup)
  if (engine === null) return NEVER_RAN
  if (ctx.platform === 'linux' && machineOf(engine) !== null) return NEVER_RAN
  if (isKovosEngine(engine)) return OWN_DOCKER
  const host = readStarted(home)?.host
  if (host === undefined && mayBeKovos(ctx, engine)) return NEVER_RAN
  return { kind: 'users', engine, host: host ?? null }
}

/**
 * An older CLI wrote how it reached the Docker, without its address, and the user's docker command, DOCKER_HOST and a docker context
 * reach Kovo's own too. So where that one is there, such a name does not say whose Docker it was, and the order of a first setup
 * decides until the next start writes the address. @param {{ platform: string, homedir: string }} ctx @param {string} engine
 */
function mayBeKovos({ platform, homedir }, engine) {
  if (platform === 'linux') return existsSync(linux.linuxPaths(homedir).manifest)
  if (platform !== 'darwin' || !['DOCKER_HOST', 'docker context'].includes(engine)) return false
  const { colimaProfileDir, dataDisk } = macos.macPaths({ homedir: () => homedir, env: {} })
  return [colimaProfileDir, dataDisk].some(path => existsSync(path))
}

/**
 * The Dockers of this computer that Kovo does not run in, and that may hold a Kovo too. It starts none of them. On Linux only the
 * user's: Kovo's own is a folder that can be read while it is off.
 * @param {object} ctx @param {Exclude<import('./last-docker.mjs').LastDocker, { kind: 'none' }>} last
 * @returns {Promise<import('./last-docker.mjs').OtherDocker[]>}
 */
export async function otherDockers(ctx, last) {
  const host = hostFor(ctx, false)
  const homedir = () => ctx.homedir
  switch (ctx.platform) {
    case 'linux': {
      if (last.kind !== 'own') return []
      const ask = args => host.exec('docker', args)
      /** @type {ReturnType<typeof engineInUse> | null} */
      let whose = null
      // The docker command can also lead to Kovo's own.
      const docker = async args => {
        whose ??= engineInUse(ask, ctx.homedir)
        return (await whose).kind === 'other' ? ask(args) : { code: 1, stdout: '', stderr: 'no Docker of the user answers' }
      }
      return [{ own: false, engine: 'docker', seenHome: home => home, docker }]
    }
    case 'darwin':
      return macos.otherDockers({ ...host, homedir }, last)
    case 'win32':
      return windows.otherDockers({ ...host, homedir, arch: arch() }, last)
    default:
      return []
  }
}

/** Is Kovo's own sandbox on this Mac or Windows computer, on or off? Its files say so: no Docker and no machine is asked. */
export async function ownSandboxHere(ctx) {
  const host = hostFor(ctx, false)
  const homedir = () => ctx.homedir
  switch (ctx.platform) {
    case 'darwin':
      return macos.ownSandboxHere({ ...host, homedir })
    case 'win32':
      return windows.ownSandboxHere({ ...host, homedir, arch: arch() })
    default:
      return false
  }
}

/** @param {string} home @param {() => import('../setup-state.mjs').SetupState} setup @returns {string | null} */
function setupEngine(home, setup) {
  try {
    return lastEngine(home, setup())
  } catch (error) {
    // Setup says that its file is damaged; every other command works without it.
    if (error instanceof CliError) return null
    throw error
  }
}

/**
 * `ctx.leavesEngine`: the sandbox that setup is leaving, which a damaged record does not name on Linux.
 * @param {ReturnType<import('../util.mjs').createContext> & { leavesEngine?: 'vm' }} ctx @param {boolean} interactive
 */
function systemRuntime(ctx, interactive) {
  const host = hostFor(ctx, interactive)
  const homedir = () => ctx.homedir
  const home = resolveHome(ctx)
  // Read at each call: setup forgets a Docker that is gone, and goes on with the same runtime.
  const lastOr = runtime => () => {
    const last = lastDocker(ctx, home)
    return last.kind === 'none' ? runtime : runtime.stayIn(last)
  }
  switch (ctx.platform) {
    case 'linux':
      return linuxRuntime(ctx.leavesEngine ?? selectedLinuxEngine(home), { ...host, homedir: ctx.homedir }, lastOr(linux))
    case 'darwin':
      return ownCleanup(macos, lastOr, { ...host, homedir })
    case 'win32':
      return ownCleanup(windows, lastOr, { ...host, homedir, arch: arch() })
    default:
      throw new CliError(`Kovo has no sandbox runtime for ${ctx.platform}.`, { exitCode: 4 })
  }
}

/**
 * The selected Linux engine: the Kovo VM or native Docker. Cleanup removes both (whichever Kovo installed), so an
 * uninstall after switching engines leaves nothing behind.
 * @param {'vm' | 'native'} engine @param {() => object} native the runtime of native Docker
 */
function linuxRuntime(engine, host, native) {
  const vm = createVmRuntime(VM_PORTS)
  const selected = bind(engine === 'vm' ? () => vm : native, host)
  return {
    ...selected,
    ensureRunning: () => keptUp(host, selected.ensureRunning),
    install: () => keptUp(host, selected.install),
    cleanup: opts => cleanupLinux(vm, host, opts),
  }
}

/**
 * Start the engine with, inside WSL 2, the keeper that keeps this distro running (`wsl-guest.mjs`). The keeper goes first: a
 * first start takes minutes. When the engine does not start, a keeper that was there before stays, because a scan may run.
 * @template {{ kind: string }} R @param {object} host @param {() => Promise<R>} start @returns {Promise<R>}
 */
async function keptUp(host, start) {
  const kept = await keepWslUp(host)
  let ready = false
  try {
    const result = await start()
    ready = result.kind === 'ready'
    return result
  } finally {
    if (!ready && kept.kind === 'started') await endKeeper(host)
  }
}

const linuxHost = ctx => ({ ...hostFor(ctx, false), homedir: ctx.homedir })

/** The user starts Kovo: inside WSL 2 an engine that runs may keep the distro up again after `kovo down`. */
export const allowWslUp = async ctx => (ctx.platform === 'linux' ? turnKeeperOn(linuxHost(ctx)) : undefined)

/** Keep the WSL 2 distro Kovo runs in up, also for an engine Kovo did not start. */
export const keepThisWslUp = async ctx => (ctx.platform === 'linux' ? keepWslUp(linuxHost(ctx)) : undefined)

/** {@link keepThisWslUp} for setup, with the news for the user, once. @returns {Promise<string | null>} */
export const wslNews = async ctx => (ctx.platform === 'linux' ? keeperNews(linuxHost(ctx)) : null)

/** The user stops Kovo (`kovo down`, uninstall): WSL may stop the distro. */
export const letThisWslStop = async ctx => (ctx.platform === 'linux' ? turnKeeperOff(linuxHost(ctx)) : undefined)

/** Kovo's engine stops, and another one may start: no keeper until then. */
export const endWslKeeper = async ctx => (ctx.platform === 'linux' ? endKeeper(linuxHost(ctx)) : undefined)

/** What to tell the user about an app on a Windows drive; null for every other folder. */
export const appDriveNote = async (ctx, folder) => (ctx.platform === 'linux' ? windowsDriveNote(linuxHost(ctx), folder) : null)

async function cleanupLinux(vm, host, opts) {
  const removedVm = await vm.remove(host)
  if (removedVm.kind === 'failed') {
    return {
      kind: 'blocked',
      reason: `Kovo could not stop its VM: ${removedVm.reason}`,
      remediation: [{ title: 'Retry the uninstall', command: opts.purge ? 'kovo uninstall --purge --json' : 'kovo uninstall --json' }],
    }
  }
  const native = await linux.cleanup(host, opts)
  if (native.kind === 'blocked') return native
  await endKeeper(host)
  return { ...native, removed: [...removedVm.removed, ...native.removed] }
}

/** The Kovo VM's state (`running`, `degraded`, `stopped`, `absent`) without starting it. */
export function linuxVmStatus(ctx) {
  return createVmRuntime(VM_PORTS).status({ ...hostFor(ctx, false), homedir: ctx.homedir })
}

/** Stop the Kovo VM but keep its disk and data (uninstall without --purge). */
export function stopLinuxVm(ctx) {
  return createVmRuntime(VM_PORTS).stop({ ...hostFor(ctx, false), homedir: ctx.homedir })
}

/**
 * Stop the machine Kovo's own Docker runs in, in order, and keep it (`kovo down`). Whether it may stop is the caller's to know
 * (`../sandbox-stop.mjs`).
 * @returns {Promise<{ kind: 'stopped' } | { kind: 'failed', reason: string }>}
 */
export async function stopMachine(ctx) {
  const host = hostFor(ctx, false)
  const homedir = () => ctx.homedir
  switch (ctx.platform) {
    case 'linux': {
      const stopped = await stopLinuxVm(ctx)
      return stopped.kind === 'failed' ? stopped : { kind: 'stopped' }
    }
    case 'darwin':
      return macos.stop({ ...host, homedir })
    case 'win32':
      return windows.stop({ ...host, homedir, arch: arch() })
    default:
      throw new CliError(`Kovo has no sandbox runtime for ${ctx.platform}.`, { exitCode: 4 })
  }
}

/** Does the machine Kovo's own Docker runs in run now? It only looks. @returns {Promise<boolean | null>} null: the look failed */
async function machineRuns(ctx) {
  const host = hostFor(ctx, false)
  const homedir = () => ctx.homedir
  switch (ctx.platform) {
    case 'linux':
      return ['running', 'degraded'].includes((await linuxVmStatus(ctx)).kind)
    case 'darwin':
      return macos.vmRuns({ ...host, homedir })
    case 'win32':
      return windows.distroRuns({ ...host, homedir, arch: arch() })
    default:
      return false
  }
}

/**
 * Is Kovo's machine off for certain, so that nothing runs in it? It only looks.
 * @returns {Promise<boolean>} false: it runs, or that is not known
 */
async function machineProvenOff(ctx) {
  const host = hostFor(ctx, false)
  const homedir = () => ctx.homedir
  switch (ctx.platform) {
    case 'linux':
      return vmProvenOff({ ...host, homedir: ctx.homedir, net: nodeVmNet() })
    case 'darwin':
      return macos.vmProvenOff({ ...host, homedir })
    case 'win32':
      return windows.distroProvenOff({ ...host, homedir, arch: arch() })
    default:
      return false
  }
}

/**
 * What can be in Kovo's machine that setup is leaving. What Kovo has written down about it comes first, then whether it is on. It only
 * looks. Setup leaves a machine on a Mac or on Windows only when Kovo ran in it, so there its first start is long over.
 * @returns {Promise<'nothing' | 'off' | 'unknown'>} `nothing`: there is none, or Docker in it has never been ready; `off`: labs and other
 *   containers can be in it, and nothing runs; `unknown`: only its Docker can say
 */
export async function machineContent(ctx) {
  if (ctx.platform === 'linux' && (await vmHoldsNothing({ ...linuxHost(ctx), net: nodeVmNet() }))) return 'nothing'
  return (await machineProvenOff(ctx)) ? 'off' : 'unknown'
}

/** @typedef {{ kind: 'mac' | 'windows', host: any }} OwnMachine a machine of Kovo's that an older Kovo let see this computer */

/** @param {string | null} engine @returns {OwnMachine | null} null: an engine that this is not known of */
function machineOfEngine(ctx, engine) {
  const host = { ...hostFor(ctx, false), homedir: () => ctx.homedir }
  if (ctx.platform === 'darwin' && engine === macos.KOVO_ENGINE_SOURCE) return { kind: 'mac', host }
  if (ctx.platform === 'win32' && engine === 'wsl-kovo') return { kind: 'windows', host: { ...host, arch: arch() } }
  return null
}

/**
 * The folders of this computer that the machine of a running engine sees. `not_checked`: an engine that this is not known of.
 * @param {string} engine @returns {Promise<import('./shared-folders.mjs').SharedFolders | { kind: 'not_checked' }>}
 */
export async function machineFolders(ctx, engine) {
  const machine = machineOfEngine(ctx, engine)
  if (machine === null) return { kind: 'not_checked' }
  return (machine.kind === 'mac' ? macos : windows).sharedFolders(machine.host)
}

/** Is the machine of this engine one that an older Kovo set up to share folders? It starts nothing. @param {string | null} engine */
export async function machineSetToShare(ctx, engine) {
  const machine = machineOfEngine(ctx, engine)
  if (machine === null) return false
  return machine.kind === 'mac' ? macos.setToShareFolders(machine.host) : windows.setToShare(machine.host)
}

/**
 * Start the machine {@link machineFolders} finds folders in anew, without them. That starts its Docker too: Kovo asks before it and looks
 * after it, as {@link runtimeFor} does. @param {string} home @param {ReadyRuntime} runtime of that machine
 */
export async function closeMachineFolders(ctx, home, runtime) {
  const machine = machineOfEngine(ctx, runtime.engine)
  if (machine === null) throw new CliError(`Kovo has no machine of its own for the engine ${runtime.engine}.`)
  oldLabs.beforeDockerRestart(ctx, home)
  const closed = await (machine.kind === 'mac' ? macos : windows).closeFolders(machine.host)
  if (closed.kind !== 'blocked') await oldLabs.afterDockerStart(ctx, home, runtime)
  return closed
}

/**
 * Does an older Kovo read its files by a way into this engine's machine that this one has closed? Only in the WSL distro.
 * @param {string} engine
 */
export const olderNeedsFolders = (ctx, engine) => machineOfEngine(ctx, engine)?.kind === 'windows'

/** End that machine so that its next start is as the older Kovo needs it. @param {string} home */
export const openMachineFolders = (ctx, home) =>
  windows.openFolders({ ...hostFor(ctx, false), homedir: () => ctx.homedir, arch: arch() }, home)

/**
 * The files that containers of the user's own wrote into that machine, at places of this computer that an older Kovo sees there instead.
 * @param {string} home @returns {Promise<{ kind: 'listed', paths: string[] } | { kind: 'failed', reason: string }>}
 */
export async function usersFilesInMachine(ctx, home) {
  const files = await windows.usersFiles(hostFor(ctx, false), home)
  return files.kind === 'listed' ? files : { kind: 'failed', reason: windows.wslFailure(files.result) }
}

/** The stack of a Kovo home without a setup runs on the system's Docker; Windows has none. @param {string} home */
export const onSystemDocker = (ctx, home) => ctx.platform !== 'win32' && !existsSync(setupStatePath(home))

/** Does the stack of this home run in Kovo's machine? The same choice as `engineRuntime` (`../stack-engine.mjs`) makes. */
function inMachine(ctx, home) {
  if (onSystemDocker(ctx, home)) return false
  if (ctx.platform !== 'linux') {
    const engine = startedEngine(home)
    return engine === null || isKovosEngine(engine)
  }
  const sandbox = recordedSandbox(home, 0)
  return sandbox.kind === 'recorded' && sandbox.engine === 'vm'
}

/**
 * Is the stack of this Kovo home off because `kovo down` stopped the machine it runs in, and nothing has started that since? It
 * starts nothing. The mark is the user's, not the home's: a home on another Docker may run while the machine is off.
 * @param {string} home
 */
export const offSinceDown = async (ctx, home) => isMarkedOff(ctx) && inMachine(ctx, home) && !(await machineRuns(ctx))

/**
 * Does the machine this Kovo home would run in stand still, whoever stopped it? It starts nothing. Whether the home runs in that
 * machine at all is the caller's to know on a Mac, where the user's own Docker may have it (`../sandbox-stop.mjs`).
 * @param {string} home
 */
export const machineStandsStill = async (ctx, home) => inMachine(ctx, home) && (await machineRuns(ctx)) === false

/**
 * {@link machineStandsStill}, or does it run with its Docker off, which the next command starts there? Only the WSL distro does that. In a
 * virtual machine that runs, Kovo starts no Docker: it restarts the machine (`beforeRestart`). It starts nothing, so it does not look into
 * a distro that may be off. @param {string} home
 */
export async function machineDockerOff(ctx, home) {
  const runs = inMachine(ctx, home) ? await machineRuns(ctx) : null
  return runs === false || (runs === true && ctx.platform === 'win32' && windows.startsDockerd(hostFor(ctx, false)))
}

/**
 * Would a setup that knows of no earlier Docker start Kovo's machine, which stands still, with what is in it? Not when there is none yet,
 * and on a Mac and on Windows not when it finds a Docker of the user's that answers. It starts nothing.
 * @returns {Promise<boolean>}
 */
export async function setupStartsMachine(ctx) {
  const host = hostFor(ctx, false)
  const homedir = () => ctx.homedir
  switch (ctx.platform) {
    case 'linux':
      return (await linuxVmStatus(ctx)).kind !== 'absent'
    case 'darwin':
      return macos.setupStartsVm({ ...host, homedir })
    case 'win32':
      return windows.setupStartsDistro({ ...host, homedir, arch: arch() })
    default:
      return false
  }
}

/**
 * Is Kovo's own Docker without a machine, which only Linux has, off, and the one that this Kovo home would start? It starts nothing.
 * @param {string} home @param {import('./last-docker.mjs').LastDocker} last
 */
export async function nativeDockerOff(ctx, home, last) {
  if (ctx.platform !== 'linux' || inMachine(ctx, home)) return false
  // The stack of such a home runs on the system's Docker.
  if (last.kind === 'none' && onSystemDocker(ctx, home)) return false
  return linux.ownEngineOff(linuxHost(ctx), last)
}

/**
 * Uninstall without --purge: stop Kovo's own sandbox, make sure that nothing starts it again, and keep its data, which a later
 * install uses again.
 * @returns {Promise<{ kind: 'stopped', packages?: import('./linux.mjs').KeptPackage[] } | { kind: 'failed', reason: string }>}
 *   `packages`: only Linux has a root script that can have added some
 */
export async function retireSandbox(ctx) {
  const host = hostFor(ctx, false)
  const homedir = () => ctx.homedir
  switch (ctx.platform) {
    case 'linux':
      return retireLinux(ctx)
    case 'darwin':
      return macos.stop({ ...host, homedir })
    case 'win32':
      return windows.retire({ ...host, homedir, arch: arch() })
    default:
      throw new CliError(`Kovo has no sandbox runtime for ${ctx.platform}.`, { exitCode: 4 })
  }
}

/**
 * {@link retireSandbox} for Kovo's own Docker and its VM. The engine goes before the VM: its service manager may run only while
 * lingering is on. Inside WSL 2 the keeper goes first: when it does not end, the engine is still whole for the retry.
 */
async function retireLinux(ctx) {
  await letThisWslStop(ctx)
  if (!(await keeperEnded(linuxHost(ctx)))) {
    return { kind: 'failed', reason: 'Kovo could not end its process that keeps this Linux running in WSL.' }
  }
  const engine = await linux.retireEngine({ ...hostFor(ctx, false), homedir: ctx.homedir })
  if (engine.kind === 'failed') return { kind: 'failed', reason: `Kovo could not stop its Docker: ${engine.reason}` }
  const vm = await retireLinuxVm(ctx)
  if (vm.kind === 'failed') return { kind: 'failed', reason: `Kovo could not stop its VM: ${vm.reason}` }
  return { kind: 'stopped', packages: await linux.keptPackages(linuxHost(ctx)) }
}

const KEEPER_END_POLLS = 30
const KEEPER_END_POLL_MS = 100

/** Whether the keeper is gone; a process that was told to end takes a moment. */
async function keeperEnded(host) {
  for (let i = 0; i < KEEPER_END_POLLS; i++) {
    if ((await keeperState(host)).kind !== 'runs') return true
    await host.sleep(KEEPER_END_POLL_MS)
  }
  return false
}

/**
 * Stop the Kovo VM and turn off the lingering Kovo turned on, unless Kovo's own Docker service is still on and needs it.
 */
export async function retireLinuxVm(ctx) {
  const stopped = await stopLinuxVm(ctx)
  const host = { ...hostFor(ctx, false), homedir: ctx.homedir }
  if (stopped.kind === 'stopped' && !(await exists(host, linux.linuxPaths(ctx.homedir).unitLink))) await linux.endLinger(host)
  return stopped
}

/** The cleanup removes what Kovo installed, wherever Kovo runs. @param {typeof macos | typeof windows} runtime */
const ownCleanup = (runtime, lastOr, host) =>
  ({ ...bind(lastOr(runtime), host), cleanup: (/** @type {{ purge: boolean }} */ opts) => runtime.cleanup(host, opts) })

/** @param {() => object} runtime the one to use now */
function bind(runtime, host) {
  return {
    detect: async () => runtime().detect(host),
    ensureRunning: async () => runtime().ensureRunning(host),
    install: async () => runtime().install(host),
  }
}
