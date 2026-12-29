// Linux sandbox runtime: reuse a working Docker engine, else install rootless Docker (official static binaries,
// pinned + SHA-256 verified) side by side under `~/.kovo/runtime/docker`. Never calls sudo: every one-time root fix
// (uidmap, nftables, the user bus, container limits, subuid range, userns sysctl, the rootlesskit and the scoped Chromium
// AppArmor userns profiles) is written to ONE script the human runs.
// `ensureRunning` restarts Kovo's engine on demand (e.g. after a reboot without linger).
// The pinned downloads are in `linux-clients.mjs`; starting and watching dockerd is in `linux-engine.mjs`.
// Every process / file / network effect goes through the injected `ctx`, so tests can fake them.
import { dirname, join } from 'node:path'
import { cannotScan } from '../container-limits.mjs'
import { LAB_PROJECT_PREFIX, PROJECT_LABEL } from '../lab-network.mjs'
import { takeTurn } from '../setup-lock.mjs'
import {
  BUILDX_VERSION, COMPOSE_VERSION, DOCKER_VERSION, installBinaries, managedDocker, PINS, programRuns, repairClients,
} from './linux-clients.mjs'
import {
  endBegunStart, endBegunStop, endLinger, engineEnv, engineIsOn, engineLogTail, engineProcess, engineStop, hasLinkedDataRoot,
  isOurPid, kovosRuntimeDirs, kovosUnitFolders, longEngineWait, removeRuntimeFolders, removeUnit,
  removeUnitFolders, restartEngine, startEngine, startLabs, stopService, updateUnit, waitForEngine,
} from './linux-engine.mjs'
import { answeringFolder, isSideFolder } from './linux-engine-folder.mjs'
import { stopEngineProcess, stopSideEngines } from './linux-engine-stop.mjs'
import { keptDataResult, leftDataResult, refusesData, setDataAside, sideDataFolders } from './linux-engine-data.mjs'
import {
  exists, identity, linuxArch, linuxPaths, readOrNull, RESUME_COMMAND, run, runtimeDir, SERVICE_NAME, shQuote,
} from './linux-host.mjs'
import { kvmGroupChange, recordKvmGroupAsk } from './linux-kvm.mjs'
import { forgetRestart, mayAskRestart } from './linux-restart.mjs'
import { reusedDockerNote } from './reused-docker.mjs'
import {
  blockedWithScript, chromiumFix, describeBlocked, dropOfferedScript, firewallFailure, hostFixes, keptPackages, limitsGap, needsHuman,
  rootlesskitStep, userBusFix, userThenSetup, writeRootUninstall,
} from './linux-root-fixes.mjs'
import { terminalRunner } from './linux-root-runner.mjs'
import { sayChanges, turnLine } from './stop-wait.mjs'
import {
  CGROUP_INFO_ARGS, engineCgroups, kvmGroupRoute, NO_USER_BUS, USER_BUS_HINT, userBus,
} from './linux-session.mjs'

export {
  BUILDX_VERSION, clientsInstalled, COMPOSE_VERSION, DOCKER_VERSION, installClients, kovoClientsReady, PINS,
} from './linux-clients.mjs'
export { endLinger, engineProcess, systemdUnit } from './linux-engine.mjs'
export { APPARMOR_PROFILE_NAME, linuxPaths, RESUME_COMMAND, SERVICE_NAME, shQuote } from './linux-host.mjs'
export { apparmorProfile, keptPackages } from './linux-root-fixes.mjs'

/**
 * @typedef {{ code: number, stdout: string, stderr: string }} ExecResult
 * @typedef {{ env?: Record<string, string | undefined>, timeoutMs?: number }} ExecOptions
 * @typedef {{
 *   readFile(path: string, enc: 'utf8'): Promise<string>, readFile(path: string): Promise<Uint8Array>,
 *   readdir(path: string): Promise<string[]>,
 *   readlink(path: string): Promise<string>,
 *   writeFile(path: string, data: string | Uint8Array, opts?: { mode?: number }): Promise<void>,
 *   mkdir(path: string, opts: { recursive: true, mode?: number }): Promise<unknown>,
 *   rm(path: string, opts: { recursive: true, force: true }): Promise<void>,
 *   rename(from: string, to: string): Promise<void>,
 *   access(path: string): Promise<void>,
 *   chmod(path: string, mode: number): Promise<void>,
 *   open(path: string, flags: string): Promise<{ close(): Promise<void> }>,
 *   stat(path: string): Promise<{ ctimeMs: number, birthtimeMs: number }>,
 *   rmdir(path: string): Promise<void>,
 * }} RuntimeFs
 * @typedef {{
 *   exec(cmd: string, args: string[], opts?: ExecOptions): Promise<ExecResult>,
 *   fetch(url: string): Promise<{ ok: boolean, status: number, arrayBuffer(): Promise<ArrayBuffer> }>,
 *   fs: RuntimeFs,
 *   homedir: string,
 *   env: Record<string, string | undefined>,
 *   sleep(ms: number): Promise<void>,
 *   now(): number,
 *   log(line: string): void,
 *   interactive: boolean,
 *   notice(event: RuntimeNotice): void,
 * }} RuntimeCtx `now`: the wall clock
 * @typedef {{ kind: 'progress', label: string, step: number, total: number | null }
 *   | { kind: 'engine_restarting', names: string }} RuntimeNotice `total: null`: a wait that Kovo does not limit, so every command
 *   says it to its user. `engine_restarting`: the engine stops now, with Kovo and its lab
 *   in it, and starts again so that it can limit containers (`names`)
 * @typedef {{ kind: 'none' } | { kind: 'unfinished', ids: string[] } | { kind: 'unknown', reason: string }} ScanUse
 * @typedef {{ project: string, scans: ScanUse }} SandboxUse `project`: the compose project of the Kovo server; `scans`: the
 *   server's own answer about scans that have not finished
 * @typedef {RuntimeCtx & { sandboxUse(): Promise<SandboxUse> }} InstallCtx
 * @typedef {{ title: string, command: string | null }} Remediation `command: null`: the user has to do what `title` says
 * @typedef {{ kind: 'ready', engine: 'docker' | 'kovo-rootless-docker', dockerHost: string | null,
 *   composeArgv(args: string[]): string[], dockerArgv(args: string[]): string[],
 *   reuse?: import('./macos.mjs').Reuse }} Ready `reuse`: only an install says it; `reused` is a Docker the user already had
 * @typedef {import('./linux-clients.mjs').ClientReady} ClientReady
 * @typedef {import('./linux-clients.mjs').PinTable} PinTable
 * @typedef {import('./linux-clients.mjs').ArtifactPins} ArtifactPins
 * @typedef {Ready | { kind: 'missing', plan: string }
 *   | { kind: 'blocked', reason: string, remediation: Remediation[], because?: 'no_systemd' }} DetectResult
 * @typedef {{ changes: { change: string, undo: string }[], adminLine: AdminLine }} RootScript what the root script changes, and
 *   who runs its line
 * @typedef {import('./linux-root-runner.mjs').AdminLine} AdminLine
 * @typedef {Ready
 *   | { kind: 'needs_human', reason: string, action: string, resumeCommand: string, later: Remediation[],
 *     script: RootScript }
 *   | { kind: 'restart_required', reason: string, action: string, resumeCommand: string }
 *   | { kind: 'blocked', reason: string, remediation: Remediation[], because?: 'no_systemd',
 *     script?: RootScript }}
 *   InstallResult `restart_required`: an update removed the running kernel's modules; only the user can restart, and setup
 *   then goes on from `resumeCommand`. `blocked` has a `script` when Kovo's root script does part of what is missing.
 *   `because: 'no_systemd'`: Kovo's own Docker can never scan here, and the text says so with every way out
 * @typedef {{ name: string, remove: string }} KeptPackage a system package Kovo's root script installed; uninstall keeps it.
 *   `remove` is the optional step, in plain words with the exact command
 * @typedef {{ kind: 'none', packages: KeptPackage[] } | { kind: 'needs_root', script: string, command: string, how: string,
 *   note: string, adminLine: AdminLine, leftovers: string[], packages: KeptPackage[] }} RootFollowUp
 *   Root-owned leftovers Kovo cannot remove itself: `script` lives OUTSIDE `~/.kovo` so a purge keeps it. `how` says where
 *   to run `command` and which password it asks for, `note` what the words for the user add
 *   ({@link import('./linux-root-runner.mjs').rootLine}).
 * @typedef {{ kind: 'none' } | { kind: 'added', user: string, remove: string }} KvmGroupChange `added`: an admin put `user` in
 *   the kvm group because Kovo asked; `remove` is the optional undo, like {@link KeptPackage}'s
 * @typedef {{ kind: 'cleaned', removed: string[], rootFollowUp: RootFollowUp, kvmGroup: KvmGroupChange }
 *   | { kind: 'blocked', reason: string, remediation: Remediation[] }} CleanupResult `blocked`: the engine's programs are
 *   still there, and the command in `remediation` goes on from here
 */

/** `dev.kovo.run`: the label the server puts on every container of a scan (`LAB_LABELS.run`, `runNamespace`). */
const CONTAINER_OWNER = `{{.ID}}|{{.Label "${PROJECT_LABEL}"}}|{{.Label "dev.kovo.run"}}`
const USERNS_DENIED = 'fork/exec /proc/self/exe: permission denied'
/** How rootlesskit's parent process says that it could not make its user namespace: the command it was given never ran. */
const NO_USERNS = ['failed to start the child', 'failed to setup UID/GID map']

/** Which docker CLI to drive: the system one unless it is a podman shim, else ours when installed. */
async function dockerClients(ctx) {
  const p = linuxPaths(ctx.homedir)
  const clients = []
  let podman = false
  const sys = await run(ctx, 'docker', ['--version'])
  if (sys.code === 0 && /podman/i.test(sys.stdout)) podman = true
  else if (sys.code === 0) clients.push('docker')
  if (await exists(ctx, p.docker)) clients.push(p.docker)
  if (!podman) podman = (await run(ctx, 'podman', ['--version'])).code === 0
  return { clients, podman }
}

/**
 * Readiness with a known engine + compose, as the Ready ADT. `docker` is the client argv prefix; compose defaults to
 * its plugin.
 * @param {string[]} docker @param {string[]} [compose]
 */
function ready(engine, dockerHost, docker, compose = [...docker, 'compose']) {
  return { kind: 'ready', engine, dockerHost, dockerArgv: args => [...docker, ...args], composeArgv: args => [...compose, ...args] }
}

/**
 * The argv prefix of a docker client: Kovo's own through {@link managedDocker}, the system one as is.
 * @param {ReturnType<typeof linuxPaths>} p @param {string} client `docker` or Kovo's pinned CLI path
 */
const clientArgv = (p, client) => (client === p.docker ? managedDocker(p) : [client])
/** Who runs Kovo's programs with this docker client. @param {ReturnType<typeof linuxPaths>} p @param {string} client */
const clientUser = (p, client) => (client === p.docker ? 'kovo_docker' : 'other_docker')

/** The caller-configured Docker CLI used by existing standalone stack installations. */
export const systemDocker = () => ready('docker', null, ['docker'])

const PODMAN_NOTE =
  'Podman is installed but Kovo cannot use it yet (it rejects Kovo\'s seccomp profile); Kovo installs rootless Docker side by side.'

/**
 * @typedef {Ready
 *   | { kind: 'needs_compose' | 'needs_buildx', engine: Ready['engine'], endpoint: string | null, client: string }
 *   | { kind: 'stopped' }
 *   | { kind: 'absent', podman: boolean }
 *   | { kind: 'blocked', reason: string, remediation: Remediation[] }} Probe
 */

/**
 * Find a working Docker engine: the CLI default (DOCKER_HOST / active context), `/var/run/docker.sock`, then
 * the rootless socket under the runtime dir. Ready needs a compose too (plugin, or Kovo's pinned binary). An engine of
 * Kovo's that does not serve Kovo's data ({@link isSideFolder}) is none: what a user makes in it would be lost.
 * @param {RuntimeCtx} ctx
 * @returns {Promise<Probe>}
 */
async function probe(ctx) {
  const p = linuxPaths(ctx.homedir)
  if ((await linuxArch(ctx)) === null) {
    return blocked('Kovo\'s rootless Docker supports x86_64 and aarch64 Linux only.', 'Install Docker Engine yourself, then re-run setup')
  }
  const { uid } = await identity(ctx)
  const recorded = await recordedEngineDir(ctx)
  const rootlessDirs = new Set([await runtimeDir(ctx, uid), ...(recorded === null ? [] : [recorded])])
  const { clients, podman } = await dockerClients(ctx)
  const endpoints = [null, 'unix:///var/run/docker.sock', ...[...rootlessDirs].map(dir => `unix://${join(dir, 'docker.sock')}`)]
  for (const client of clients) {
    const engine = client === 'docker' ? 'docker' : 'kovo-rootless-docker'
    const [cmd, ...base] = clientArgv(p, client)
    for (const endpoint of endpoints) {
      const env = engineEnv(ctx, endpoint)
      const info = await run(ctx, cmd, [...base, 'info', '--format', '{{.ServerVersion}}'], env)
      // Kovo's own docker program, when it is empty, succeeds and names no version: no engine answered.
      if (info.code !== 0 || (client === p.docker && info.stdout.trim() === '')) continue
      const folder = await answeringFolder(ctx, [cmd, ...base], env)
      if (folder !== null && isSideFolder(p, folder)) {
        ctx.log(`linux runtime: the engine at ${endpoint ?? 'CLI default endpoint'} serves ${folder}, not Kovo's data; not using it`)
        continue
      }
      ctx.log(`linux runtime: ${engine} engine answers via ${endpoint ?? 'CLI default endpoint'}`)
      if (client === p.docker) {
        const lacks = await lackedPlugin(ctx)
        return lacks === null ? ready(engine, endpoint, clientArgv(p, client)) : { kind: lacks, engine, endpoint, client }
      }
      if ((await run(ctx, cmd, [...base, 'compose', 'version'], env)).code === 0) return ready(engine, endpoint, [client])
      if (!(await programRuns(ctx, 'other_docker', 'compose'))) return { kind: 'needs_compose', engine, endpoint, client }
      return ready(engine, endpoint, [client], [p.compose])
    }
  }
  if ((await readOrNull(ctx, p.manifest)) !== null && (await programsThere(ctx, p))) return { kind: 'stopped' }
  return { kind: 'absent', podman }
}

/**
 * The Docker that answers now, for a stop of the Kovo in it. Only looks: nothing is started or prepared.
 * @param {RuntimeCtx} ctx
 * @returns {Promise<{ kind: 'none' } | { kind: 'answers', engine: Ready } | { kind: 'no_compose', engine: Ready }
 *   | { kind: 'unknown', reason: string }>} `no_compose`: `engine` can run docker commands, and no compose ones; `unknown`: Kovo
 *   could not look
 */
export async function engineThatAnswers(ctx) {
  const found = await probe(ctx)
  switch (found.kind) {
    case 'ready':
      return { kind: 'answers', engine: found }
    case 'needs_buildx':
    case 'needs_compose': {
      const engine = ready(found.engine, found.endpoint, clientArgv(linuxPaths(ctx.homedir), found.client))
      // Only a build needs buildx.
      return { kind: found.kind === 'needs_buildx' ? 'answers' : 'no_compose', engine }
    }
    case 'stopped':
    case 'absent':
      return { kind: 'none' }
    case 'blocked':
      return { kind: 'unknown', reason: found.reason }
    default:
      return assertNever(found)
  }
}

/** Are the programs the engine starts with there, and does the docker that asks it run? The install record alone can outlive them. */
async function programsThere(ctx, p) {
  for (const path of [p.docker, p.dockerd, p.dockerdRootless, p.rootlesskit]) if (!(await exists(ctx, path))) return false
  return programRuns(ctx, 'kovo_docker', 'docker')
}

/**
 * What Kovo's own client lacks, or has damaged: compose, or the buildx that lab boot builds with (`lab-build.mjs`).
 * @param {RuntimeCtx} ctx @returns {Promise<'needs_compose' | 'needs_buildx' | null>}
 */
async function lackedPlugin(ctx) {
  if (!(await programRuns(ctx, 'kovo_docker', 'compose'))) return 'needs_compose'
  return (await programRuns(ctx, 'kovo_docker', 'buildx')) ? null : 'needs_buildx'
}

/**
 * @param {RuntimeCtx} ctx
 * @returns {Promise<DetectResult>}
 */
export async function detect(ctx) {
  return describe(ctx, await probe(ctx))
}

/** @param {RuntimeCtx} ctx @param {Probe} found @returns {Promise<DetectResult>} */
async function describe(ctx, found) {
  switch (found.kind) {
    case 'ready':
    case 'blocked':
      return found
    case 'needs_compose':
    case 'needs_buildx':
    case 'stopped':
    case 'absent': {
      // Report every one-time root step up front, before any download or engine start.
      const engineRuns = found.kind === 'needs_compose' || found.kind === 'needs_buildx'
      const fixes = engineRuns ? await chromiumFix(ctx) : await hostFixes(ctx, await identity(ctx))
      if (fixes.kind === 'blocked') return describeBlocked(fixes)
      const plan = missingPlan(found)
      if (fixes.steps.length === 0) return { kind: 'missing', plan }
      return { kind: 'missing', plan: `${plan} One-time root step first (one script, one password): ${fixes.reasons.join('; ')}.` }
    }
    default:
      return assertNever(found)
  }
}

/** @param {Extract<Probe, { kind: 'needs_compose' | 'needs_buildx' | 'stopped' | 'absent' }>} found */
function missingPlan(found) {
  switch (found.kind) {
    case 'needs_compose':
      return `Docker works but has no compose that runs; Kovo will install docker compose v${COMPOSE_VERSION}.`
    case 'needs_buildx':
      return `Kovo's docker buildx plugin is missing or does not run; Kovo will reinstall docker buildx v${BUILDX_VERSION}.`
    case 'stopped':
      return 'Kovo\'s rootless Docker is installed but not running; Kovo will start it.'
    case 'absent': {
      const plan = `Kovo will install rootless Docker ${DOCKER_VERSION} into ~/.kovo/runtime/docker (no sudo needed).`
      return found.podman ? `${PODMAN_NOTE} ${plan}` : plan
    }
    default:
      return assertNever(found)
  }
}

/** Take the start lock of the engine. @param {RuntimeCtx} ctx @returns {Promise<() => void>} ends the turn */
function engineTurn(ctx) {
  const tell = sayChanges(ctx)
  let logged = false
  return takeTurn(linuxPaths(ctx.homedir).engineLock, ctx.sleep, async owner => {
    if (!logged) ctx.log('linux runtime: waiting for another start of the engine')
    logged = true
    // This very command asks from two places at once: there is no other one to name.
    if (owner.pid !== process.pid) tell(await turnLine(ctx, owner, "Kovo's Docker", await longEngineWait(ctx), ctx.now()))
  })
}

/**
 * One command at a time looks for the engine, starts it and repairs it: a second one waits, then finds the engine of the first.
 * Without this it takes an engine that is still starting for one that cannot start. `work` must not ask the Kovo server
 * anything (`ctx.sandboxUse`): that comes back here through {@link ensureRunning} and would wait for itself.
 * @template R @param {RuntimeCtx} ctx @param {() => Promise<R>} work
 */
async function oneStart(ctx, work) {
  const { engineLock } = linuxPaths(ctx.homedir)
  let endTurn
  try {
    endTurn = await engineTurn(ctx)
  } catch (error) {
    return blocked(`Kovo could not write ${engineLock}: ${error?.message ?? error}`, 'Make that folder writable for this user')
  }
  try {
    const begun = await endBegunStop(ctx)
    return begun.kind === 'failed' ? couldNotStart(`its last stop did not end: ${begun.reason}`) : await work()
  } finally {
    endTurn()
  }
}

/**
 * {@link oneStart} for an install. When the engine was there before the wait and is not any more, another command removed it (an
 * uninstall, which goes on to delete Kovo's folder) or set its damaged data aside: nothing is installed until the user asks again.
 * @template R @param {RuntimeCtx} ctx @param {() => Promise<R>} work
 */
async function oneInstall(ctx, work) {
  const { manifest } = linuxPaths(ctx.homedir)
  const before = await exists(ctx, manifest)
  return oneStart(ctx, async () => {
    if (!before || (await exists(ctx, manifest))) return work()
    return {
      kind: /** @type {const} */ ('blocked'),
      reason: "Kovo's Docker is no longer installed: another command uninstalled it, or set its damaged data aside, while this one " +
        'waited. Nothing was installed.',
      remediation: [{ title: 'Install it again, unless Kovo was uninstalled on purpose', command: RESUME_COMMAND }],
    }
  })
}

/**
 * Make the selected engine answer without installing anything: a stopped Kovo rootless dockerd (e.g. after a reboot
 * on a host that denies lingering) is started on demand, idempotently (a live Kovo dockerd from the pidfile is only
 * waited for). Every stack command resolves its runtime through this, so any `kovo` command brings the engine back. A
 * running Kovo engine that cannot start containers for lack of the user bus is started again without that bus, and one with
 * a symlink in its data path ({@link hasLinkedDataRoot}) is started again with the real path.
 * @param {RuntimeCtx} ctx
 * @returns {Promise<DetectResult | InstallResult>}
 */
export const ensureRunning = ctx => oneStart(ctx, () => bringUp(ctx))

/** {@link ensureRunning} for the holder of the start lock. @param {RuntimeCtx} ctx @returns {Promise<DetectResult | InstallResult>} */
async function bringUp(ctx) {
  const found = await probe(ctx)
  if (found.kind === 'ready') {
    const broken = (await lacksUserBus(ctx, found)) || (await hasLinkedDataRoot(ctx, found))
    if (!broken || !(await stopIdleEngine(ctx, found))) {
      await updateUnit(ctx)
      await startLabs(ctx, 'resume')
      return found
    }
  } else if (found.kind !== 'stopped') return describe(ctx, found)
  const p = linuxPaths(ctx.homedir)
  const ident = await identity(ctx)
  try {
    await stopSideEngines(ctx)
  } catch (error) {
    return couldNotStart(error)
  }
  const pid = (await readOrNull(ctx, p.pidfile))?.trim()
  const alive = pid !== undefined && /^\d+$/.test(pid) && (await isOurPid(ctx, pid))
  const recorded = alive ? await recordedEngineDir(ctx) : null
  const current = await runtimeDir(ctx, ident.uid)
  /** @type {{ mode: string, xdg: string }} */
  let started = { mode: 'background', xdg: current }
  if (!alive || recorded !== current) {
    try {
      if (alive) {
        // The runtime dir moved under a live dockerd (linger, or a later login): its socket is not where Kovo looks.
        ctx.log(`linux runtime: dockerd pid ${pid} serves ${recorded ?? 'an unrecorded dir'}, not ${current}; restarting it`)
        await stopEngineProcess(ctx, { pid: /** @type {string} */ (pid), alive: () => isOurPid(ctx, /** @type {string} */ (pid)) })
      }
      started = await restartEngine(ctx, ident)
    } catch (error) {
      return couldNotStart(error)
    }
  }
  const endpoint = `unix://${join(started.xdg, 'docker.sock')}`
  const how = alive && recorded === current ? `found dockerd pid ${pid}` : `started dockerd (${started.mode})`
  ctx.log(`linux runtime: ensureRunning ${how}; waiting for ${endpoint}`)
  if (!(await waitForEngine(ctx, endpoint, started.mode))) return engineDidNotStart(ctx, ident, started.mode)
  if (!(await engineIsOn(ctx, endpoint, p.dataRoot))) return couldNotStart(`another Docker answers at ${endpoint}`)
  await startLabs(ctx, 'start')
  const lacks = await lackedPlugin(ctx)
  if (lacks !== null) return describe(ctx, { kind: lacks, engine: 'kovo-rootless-docker', endpoint, client: p.docker })
  return ready('kovo-rootless-docker', endpoint, managedDocker(p))
}

/** @param {unknown} error @returns {Extract<DetectResult, { kind: 'blocked' }>} */
function couldNotStart(error) {
  return {
    kind: 'blocked',
    reason: `Kovo's rootless Docker is installed but could not be started: ${error instanceof Error ? error.message : error}`,
    remediation: [{ title: 'Re-run setup to repair the sandbox', command: RESUME_COMMAND }],
  }
}

/**
 * Does this answering engine need the user bus to start containers, and is the bus still missing after Kovo tried to
 * start it? Such an engine answers `docker info`, but every container start fails.
 * @param {RuntimeCtx} ctx @param {Ready} engine
 */
async function lacksUserBus(ctx, engine) {
  const { info, dirs } = await cgroupInfo(ctx, engine)
  return (await engineCgroups(ctx, info, dirs)).kind === 'no_user_bus' && (await userBus(ctx, dirs[0])).kind !== 'running'
}

/**
 * The engine's own cgroup report, and the runtime dirs whose user bus it can use (this session's first).
 * @param {RuntimeCtx} ctx @param {Ready} engine
 */
async function cgroupInfo(ctx, engine) {
  const xdg = await runtimeDir(ctx, (await identity(ctx)).uid)
  const [cmd, ...args] = engine.dockerArgv([...CGROUP_INFO_ARGS])
  const socket = /^unix:\/\/(\/.+)$/.exec(engine.dockerHost ?? '')?.[1]
  const dirs = socket === undefined ? [xdg] : [xdg, dirname(socket)]
  return { info: await run(ctx, cmd, args, engineEnv(ctx, engine.dockerHost)), dirs }
}

/** {@link limitsGap} of an answering engine. @param {RuntimeCtx} ctx @param {Ready} engine */
async function engineLimitsGap(ctx, engine) {
  const { info, dirs } = await cgroupInfo(ctx, engine)
  return limitsGap(ctx, info, dirs)
}

/**
 * Stop Kovo's own engine so it can start with other settings. Never one Kovo did not install, nor one with containers.
 * @param {RuntimeCtx} ctx @param {Ready} engine @returns {Promise<boolean>} stopped
 */
async function stopIdleEngine(ctx, engine) {
  const own = await engineProcess(ctx)
  if (own.kind !== 'user_service' && own.kind !== 'background') return false
  // Labs that the service still starts run in it too.
  await endBegunStart(ctx)
  const containers = await runningContainers(ctx, engine)
  return containers !== null && containers.length === 0 && stopOwnEngine(ctx, own)
}

/** @param {RuntimeCtx} ctx @param {Extract<Awaited<ReturnType<typeof engineProcess>>, { kind: 'user_service' | 'background' }>} own */
async function stopOwnEngine(ctx, own) {
  if (own.kind === 'background') {
    // It may have ended while this command waited for its turn, and another program can have its pid by now.
    if (await isOurPid(ctx, own.pid)) await stopEngineProcess(ctx, { pid: own.pid, alive: () => isOurPid(ctx, own.pid) })
    return true
  }
  return (await stopService(ctx, 'stop')).kind === 'stopped'
}

/**
 * The containers that run in the engine, with the compose project and the scan each belongs to; null when it does not say.
 * @param {RuntimeCtx} ctx @param {Ready} engine @returns {Promise<{ project: string, scan: string }[] | null>}
 */
async function runningContainers(ctx, engine) {
  const [cmd, ...args] = engine.dockerArgv(['ps', '--format', CONTAINER_OWNER])
  const listed = await run(ctx, cmd, args, engineEnv(ctx, engine.dockerHost))
  if (listed.code !== 0) return null
  return listed.stdout.split('\n').filter(line => line.trim() !== '').map(line => {
    const [, project = '', scan = ''] = line.trim().split('|')
    return { project, scan }
  })
}

/**
 * May the engine stop for a new start with limits? Also under Kovo's own containers when no scan needs them: setup brings Kovo
 * and its lab back afterwards. Anything else in it stays the user's decision.
 * @param {InstallCtx} ctx @param {Ready} engine @param {string} names the limits it lacks
 * @returns {Promise<{ kind: 'may_stop', own: Parameters<typeof stopOwnEngine>[1] }
 *   | { kind: 'not_ours' | 'other_containers' | 'did_not_stop' }
 *   | { kind: 'scans', scans: Exclude<ScanUse, { kind: 'none' }> }>}
 */
async function mayStopForLimits(ctx, engine, names) {
  const own = await engineProcess(ctx)
  if (own.kind !== 'user_service' && own.kind !== 'background') return { kind: 'not_ours' }
  await endBegunStart(ctx)
  const containers = await runningContainers(ctx, engine)
  if (containers === null) return { kind: 'did_not_stop' }
  if (containers.length > 0) {
    if (containers.some(({ project, scan }) => project === '' && scan === '')) return { kind: 'other_containers' }
    const { project: server, scans } = await ctx.sandboxUse()
    if (containers.some(({ project, scan }) => scan === '' && project !== server && !project.startsWith(LAB_PROJECT_PREFIX)))
      return { kind: 'other_containers' }
    if (scans.kind !== 'none') return { kind: 'scans', scans }
    ctx.notice({ kind: 'engine_restarting', names })
  }
  return { kind: 'may_stop', own }
}

/**
 * Why the engine that has to start again was not stopped, and what the user decides.
 * @param {InstallCtx} ctx @param {Exclude<Awaited<ReturnType<typeof mayStopForLimits>>, { kind: 'may_stop' }>} left @param {string} names
 */
async function askEngineRestart(ctx, left, names) {
  const reason = `Docker started before this computer allowed it to limit containers (${names}), and it reads that only when it ` +
    'starts. Scans cannot run until it starts again.'
  const byHand = `When no scan is running, ${await engineStop(ctx)}`
  const byHandOwn = `${byHand}. This stops everything that runs in Kovo's sandbox; setup starts it again`
  switch (left.kind) {
    case 'not_ours':
      return blocked(`${reason} Kovo did not install it, so Kovo does not stop it.`, 'When no scan is running, restart Docker')
    case 'other_containers':
      return blocked(`${reason} Containers are running in it that are not Kovo's, so Kovo did not stop it.`, byHandOwn)
    case 'did_not_stop':
      return blocked(`${reason} Kovo could not stop it.`, byHandOwn)
    case 'scans': {
      const { scans } = left
      if (scans.kind === 'unknown')
        return blocked(`${reason} Kovo could not check whether a scan is running (${scans.reason}), so Kovo did not stop it.`, byHandOwn)
      return blocked(
        `${reason} A scan has not finished (${scans.ids.join(', ')}), so Kovo did not stop it.`,
        'Ask the user: wait until the scan has finished, or stop it (`kovo runs stop <run-id>`). Setup then starts Docker again by itself',
      )
    }
    default:
      throw new Error(`unhandled engine stop: ${JSON.stringify(left)}`)
  }
}

/** The background dockerd's recorded runtime dir. @returns {Promise<string | null>} */
async function recordedEngineDir(ctx) {
  const dir = (await readOrNull(ctx, linuxPaths(ctx.homedir).engineDir))?.trim()
  return dir ? dir : null
}

/** @param {never} value */
function assertNever(value) {
  throw new Error(`unhandled runtime probe: ${JSON.stringify(value)}`)
}

function blocked(reason, title) {
  return { kind: 'blocked', reason, remediation: userThenSetup(title) }
}

/**
 * Make a Docker engine usable: reuse a working one, else install + start Kovo's rootless Docker.
 * @param {InstallCtx} ctx
 * @param {PinTable} pinTable
 * @returns {Promise<InstallResult>}
 */
async function installWith(ctx, pinTable) {
  const prepared = await oneInstall(ctx, () => prepareEngine(ctx, pinTable))
  const result = prepared.kind === 'ready' ? await withLimits(ctx, prepared, pinTable) : prepared
  if (result.kind !== 'ready') return result
  await dropOfferedScript(ctx)
  await forgetRestart(ctx, 'limits')
  const env = engineEnv(ctx, result.dockerHost)
  const docker = args => {
    const [command, ...argv] = result.dockerArgv(args)
    return run(ctx, command, argv, env)
  }
  const notice = await reusedDockerNote(docker, ctx.homedir)
  return { ...result, reuse: notice === null ? { kind: 'fresh' } : { kind: 'reused', notice } }
}

/**
 * An engine is usable only when it can limit containers: every scan worker runs with limits. One that started before this
 * computer allowed limits starts again, when it is Kovo's own and no scan and nothing of the user's runs in it.
 * @param {InstallCtx} ctx @param {Ready} engine @param {PinTable} pinTable @returns {Promise<InstallResult>}
 */
async function withLimits(ctx, engine, pinTable) {
  const gap = await engineLimitsGap(ctx, engine)
  switch (gap.kind) {
    case 'none':
      return engine
    case 'fixes':
      return needsHuman(ctx, gap.reasons, gap.steps)
    case 'blocked':
      return { kind: 'blocked', reason: gap.reason, remediation: gap.remediation }
    case 'restart': {
      const stop = await mayStopForLimits(ctx, engine, gap.names)
      if (stop.kind !== 'may_stop') return askEngineRestart(ctx, stop, gap.names)
      const again = await oneInstall(ctx, async () => {
        if (!(await stopOwnEngine(ctx, stop.own))) return null
        ctx.log(`linux runtime: starting the engine again so that it can limit containers (${gap.names})`)
        return prepareEngine(ctx, pinTable)
      })
      if (again === null) return askEngineRestart(ctx, { kind: 'did_not_stop' }, gap.names)
      if (again.kind !== 'ready' || (await engineLimitsGap(ctx, again)).kind === 'none') return again
      const still = `Docker still cannot limit containers (${gap.names}) after a new start. Every scan worker needs these limits`
      if (await mayAskRestart(ctx, 'limits')) return blocked(cannotScan(still), 'Restart this computer')
      return blocked(
        cannotScan(`${still}, and a restart of this computer did not help`),
        `Have an administrator of this computer look at why: \`docker info\` lists what is missing as warnings, and \`systemctl --user ` +
          `status ${SERVICE_NAME}\` shows the engine`,
      )
    }
    default:
      throw new Error(`unhandled limits gap: ${JSON.stringify(gap)}`)
  }
}

/**
 * Only for the holder of the start lock ({@link oneStart}).
 * @param {RuntimeCtx} ctx @param {PinTable} pinTable @returns {Promise<InstallResult>}
 */
async function prepareEngine(ctx, pinTable) {
  const found = await probe(ctx)
  if (found.kind === 'blocked') return found
  if (found.kind === 'ready' || found.kind === 'needs_compose' || found.kind === 'needs_buildx') {
    const noBus = found.kind === 'ready' && (await lacksUserBus(ctx, found))
    const chromium = await chromiumFix(ctx)
    // One script for everything this computer needs: the limits' steps have the bus among them.
    const engine = found.kind === 'ready'
      ? found
      : ready(found.engine, found.endpoint, clientArgv(linuxPaths(ctx.homedir), found.client))
    const gap = await engineLimitsGap(ctx, engine)
    const none = { kind: /** @type {const} */ ('fixes'), reasons: [], steps: [] }
    const session = gap.kind === 'fixes' ? gap : noBus ? await userBusFix(ctx, (await identity(ctx)).uid) : none
    const steps = [...chromium.steps, ...session.steps]
    if (steps.length > 0) return needsHuman(ctx, [...chromium.reasons, ...session.reasons], steps)
    if (session.kind === 'blocked') return describeBlocked(session)
    if (found.kind === 'ready') {
      if (!noBus && !(await hasLinkedDataRoot(ctx, found))) {
        await updateUnit(ctx)
        await startLabs(ctx, 'resume')
        return found
      }
      // Kovo knows no package for the bus: its own engine starts again without container limits ({@link withLimits} says so).
      if (!(await stopIdleEngine(ctx, found))) return noBus ? blocked(NO_USER_BUS, USER_BUS_HINT) : found
    }
  }
  const p = linuxPaths(ctx.homedir)
  const arch = /** @type {'x86_64' | 'aarch64'} */ (await linuxArch(ctx))
  const pins = { arch, ...pinTable[arch] }
  if (found.kind === 'needs_compose' || found.kind === 'needs_buildx') {
    // The engine works: put back only the programs that do not run.
    const user = clientUser(p, found.client)
    return (await clientsBroken(ctx, pins, user)) ??
      ready(found.engine, found.endpoint, clientArgv(p, found.client), user === 'other_docker' ? [p.compose] : undefined)
  }
  const ident = await identity(ctx)
  const fixes = await hostFixes(ctx, ident)
  if (fixes.kind === 'blocked') return blockedWithScript(ctx, fixes)
  if (fixes.steps.length > 0) return needsHuman(ctx, fixes.reasons, fixes.steps)

  if (found.kind === 'absent') {
    const hasData = await exists(ctx, p.dataRoot)
    await installBinaries(ctx, pins)
    await ctx.fs.writeFile(p.manifest, `${JSON.stringify({ docker: DOCKER_VERSION, compose: COMPOSE_VERSION, buildx: BUILDX_VERSION, arch })}\n`)
    // The engine can outlive its deleted programs: with a client again it answers, and a second one must not start on its data.
    const again = hasData ? await probe(ctx) : found
    if (again.kind === 'ready') return again
  }
  let started
  try {
    await stopSideEngines(ctx)
    started = await startEngine(ctx, ident)
  } catch (error) {
    return couldNotStart(error)
  }
  const { mode, xdg } = started
  const endpoint = `unix://${join(xdg, 'docker.sock')}`
  ctx.log(`linux runtime: dockerd started (${mode}); waiting for ${endpoint}`)
  if (!(await waitForEngine(ctx, endpoint, mode))) return engineDidNotStart(ctx, ident, mode)
  if (!(await engineIsOn(ctx, endpoint, p.dataRoot))) return couldNotStart(`another Docker answers at ${endpoint}`)
  await startLabs(ctx, 'start')
  return (await clientsBroken(ctx, pins, 'kovo_docker')) ?? ready('kovo-rootless-docker', endpoint, managedDocker(p))
}

/**
 * {@link repairClients}, as a result of the install when that did not help; null when every program runs.
 * @param {RuntimeCtx} ctx @param {ArtifactPins & { arch: string }} pins @param {import('./linux-clients.mjs').ClientUser} user
 * @returns {Promise<Extract<InstallResult, { kind: 'blocked' }> | null>}
 */
async function clientsBroken(ctx, pins, user) {
  const repaired = await repairClients(ctx, pins, user)
  if (repaired.kind === 'run') return null
  return {
    kind: 'blocked',
    reason: repaired.reason,
    remediation: [{ title: 'Re-run setup to repair the sandbox', command: RESUME_COMMAND }],
  }
}

/** @returns {Promise<Extract<InstallResult, { kind: 'needs_human' | 'restart_required' | 'blocked' }>>} */
async function engineDidNotStart(ctx, ident, mode) {
  const p = linuxPaths(ctx.homedir)
  const tail = await engineLogTail(ctx, mode)
  ctx.log(`linux runtime: dockerd did not come up:\n${tail}`)
  if (tail.includes(USERNS_DENIED)) {
    const chromium = await chromiumFix(ctx)
    const reasons = ['AppArmor blocks unprivileged user namespaces', ...chromium.reasons]
    return needsHuman(ctx, reasons, [rootlesskitStep(p.rootlesskit), ...chromium.steps])
  }
  const firewall = await firewallFailure(ctx, tail)
  if (firewall.kind === 'fixes') return needsHuman(ctx, firewall.reasons, firewall.steps)
  if (firewall.kind === 'blocked') return blockedWithScript(ctx, firewall)
  if (firewall.kind === 'restart_required') return firewall
  if (await refusesData(ctx, ident, mode)) {
    await endEngine(ctx, [])
    const aside = await setDataAside(ctx)
    if (aside.kind === 'kept') return keptDataResult(ctx, aside.path, tail)
    ctx.log(`linux runtime: engine data left in ${p.dataRoot}: ${aside.reason}`)
    return leftDataResult(ctx, aside, tail)
  }
  const kvm = await kvmGroupRoute(ctx, ident.user)
  await recordKvmGroupAsk(ctx, ident.user)
  return {
    kind: 'blocked',
    reason: `Kovo's rootless Docker did not start (${mode}). Last log lines:\n${tail.trim()}`,
    remediation: [
      ...(kvm.kind === 'kvm_group' ? [{ title: kvm.title, command: kvm.command }] : []),
      { title: 'Inspect ~/.kovo/logs, fix the engine error, then re-run setup', command: RESUME_COMMAND },
    ],
  }
}

/**
 * Stop Kovo's engine for good and wait until it has ended: its data cannot be deleted under a running engine.
 * @param {RuntimeCtx} ctx @param {string[]} removed gets each path this removes
 */
async function endEngine(ctx, removed) {
  const p = linuxPaths(ctx.homedir)
  const runtimeDirs = await kovosRuntimeDirs(ctx)
  const hasUnit = await exists(ctx, p.unit)
  const unitFolders = hasUnit || (await exists(ctx, p.unitFoldersMade)) ? await kovosUnitFolders(ctx) : []
  if (hasUnit) {
    const stop = await stopService(ctx, 'disable')
    if (stop.kind === 'failed' && stop.running) throw new Error(`the service ${SERVICE_NAME} is still running: ${stop.reason}`)
    await removeUnit(ctx)
    await run(ctx, 'systemctl', ['--user', 'daemon-reload'])
    removed.push(p.unit)
  }
  // `disable` needs the user manager, and an older Kovo deleted the unit without it: then the link is still there.
  await ctx.fs.rm(p.unitLink, { recursive: true, force: true })
  removed.push(...(await removeUnitFolders(ctx, unitFolders)))
  const pid = (await readOrNull(ctx, p.pidfile))?.trim()
  if (pid && /^\d+$/.test(pid)) {
    if (await isOurPid(ctx, pid)) await stopEngineProcess(ctx, { pid, alive: () => isOurPid(ctx, pid) })
    await ctx.fs.rm(p.pidfile, { recursive: true, force: true })
    await ctx.fs.rm(p.engineDir, { recursive: true, force: true })
    removed.push(p.pidfile)
  }
  removed.push(...(await removeRuntimeFolders(ctx, runtimeDirs)))
}

/**
 * Uninstall without --purge: stop Kovo's engine and turn it off, also for later starts of the computer. Its programs and data
 * stay, so a later install finds it stopped and starts it again on the same data.
 * @param {RuntimeCtx} ctx @returns {Promise<{ kind: 'stopped' } | { kind: 'failed', reason: string }>}
 */
export async function retireEngine(ctx) {
  try {
    const endTurn = await engineTurn(ctx)
    try {
      await endEngine(ctx, [])
    } finally {
      endTurn()
    }
    return { kind: 'stopped' }
  } catch (error) {
    return { kind: 'failed', reason: String(error?.message ?? error) }
  }
}

/**
 * Delete the engine's data, also what was set aside. Its image layers belong to subordinate uids, so rootlesskit deletes them
 * inside the user namespace. Lab data can be many gigabytes: there is no time limit, and `ctx.notice` says what goes on. The
 * data is moved aside first, so an engine that starts after a removal that was cut off starts empty, never on half of its data.
 * @param {RuntimeCtx} ctx
 */
async function removeEngineData(ctx) {
  const p = linuxPaths(ctx.homedir)
  const now = Date.now()
  for (const [i, path] of [p.dataRoot, ...(await sideDataFolders(ctx))].entries()) {
    if (!(await exists(ctx, path))) continue
    await ctx.fs.mkdir(p.removedData, { recursive: true, mode: 0o700 })
    await ctx.fs.rename(path, join(p.removedData, `${now}-${i}`))
  }
  if (!(await exists(ctx, p.removedData))) return
  ctx.notice({ kind: 'progress', label: "deleting the data of Kovo's sandbox, which can take several minutes", step: 1, total: 1 })
  if (!(await exists(ctx, p.rootlesskit))) return removeWithoutRootlesskit(ctx, p.removedData)
  const rm = await ctx.exec(p.rootlesskit, ['rm', '-rf', p.removedData], { env: ctx.env })
  if (rm.code === 0) return
  const said = rm.stderr.trim()
  if (!NO_USERNS.some(text => said.includes(text)))
    throw new Error(`could not delete ${p.removedData}: ${said || `rootlesskit exited ${rm.code}`}`)
  ctx.log(`linux runtime: rootlesskit cannot make a user namespace, deleting without it: ${said}`)
  await removeWithoutRootlesskit(ctx, p.removedData)
}

/**
 * rootlesskit is gone (an uninstall by an older Kovo could delete it and leave the data) or this computer denies it a user
 * namespace: the user's own files still go, and only root can delete the rest.
 */
async function removeWithoutRootlesskit(ctx, path) {
  try {
    await ctx.fs.rm(path, { recursive: true, force: true })
  } catch (error) {
    const root = await terminalRunner(ctx)
    const command = root.command(`rm -rf ${shQuote(path)}`)
    throw new Error(`could not delete ${path} (${error?.code ?? error}). Run \`${command}\` (${root.how}), then uninstall again`)
  }
}

/**
 * Stop Kovo's dockerd and remove only what Kovo installed, its programs last: when the engine or its data cannot be removed,
 * they stay for the next try. Lingering is turned off again when Kovo turned it on.
 * With `purge`, root-owned leftovers (AppArmor profiles, sysctl drop-ins) go into `~/.kovo-uninstall-root.sh` for the
 * human, and the kvm group change is named as optional. Packages Kovo's script installed are always named as optional. Kovo
 * never runs sudo itself.
 * @param {RuntimeCtx} ctx
 * @param {{ purge: boolean }} opts
 * @returns {Promise<CleanupResult>}
 */
export async function cleanup(ctx, { purge }) {
  const p = linuxPaths(ctx.homedir)
  const removed = []
  try {
    // Until the programs and the install record are gone too: a command that waited must not start an engine from them.
    const endTurn = await engineTurn(ctx)
    try {
      await endEngine(ctx, removed)
      await removeEngineData(ctx)
      if (await exists(ctx, p.root)) {
        await ctx.fs.rm(p.root, { recursive: true, force: true })
        removed.push(p.root)
      }
      removed.push(...(await endLinger(ctx)))
    } finally {
      endTurn()
    }
  } catch (error) {
    return {
      kind: 'blocked',
      reason: `Kovo could not remove its sandbox: ${error?.message ?? error}`,
      remediation: [{ title: 'Retry the uninstall', command: purge ? 'kovo uninstall --purge --json' : 'kovo uninstall --json' }],
    }
  }
  const rootFollowUp = purge ? await writeRootUninstall(ctx) : { kind: 'none', packages: await keptPackages(ctx) }
  const kvmGroup = purge ? await kvmGroupChange(ctx) : { kind: /** @type {const} */ ('none') }
  // Without purge a later purge still has to name what the admin changed.
  for (const path of [p.enableScript, ...(purge ? [p.rootLedger, p.kvmGroupAsked] : [])]) {
    if (!(await exists(ctx, path))) continue
    await ctx.fs.rm(path, { recursive: true, force: true })
    removed.push(path)
  }
  ctx.log(`linux runtime: cleanup removed ${removed.length} path(s)`)
  return { kind: 'cleaned', removed, rootFollowUp, kvmGroup }
}

/**
 * The runtime bound to a pin table (tests inject digests of their fake artifacts; production uses `PINS`).
 * @param {PinTable} pinTable
 */
export function createLinuxRuntime(pinTable) {
  return { detect, ensureRunning, install: (/** @type {InstallCtx} */ ctx) => installWith(ctx, pinTable), cleanup }
}

/** @param {InstallCtx} ctx */
export const install = ctx => installWith(ctx, PINS)
