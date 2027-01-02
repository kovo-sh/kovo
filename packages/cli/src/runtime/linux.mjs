// Linux sandbox runtime: reuse a working Docker engine, else install rootless Docker (official static binaries,
// pinned + SHA-256 verified) side by side under `~/.kovo/runtime/docker`. Never calls sudo: every one-time root fix
// (uidmap, nftables, the user bus, container limits, subuid range, userns sysctl, the rootlesskit and the scoped Chromium
// AppArmor userns profiles) is written to ONE script the human runs.
// `ensureRunning` restarts Kovo's engine on demand (e.g. after a reboot without linger).
// The pinned downloads are in `linux-clients.mjs`; starting and watching dockerd is in `linux-engine.mjs`; finding an engine is in
// `linux-probe.mjs`, its container limits in `linux-limits.mjs`, and removing it in `linux-engine-removal.mjs`.
// Every process / file / network effect goes through the injected `ctx`, so tests can fake them.
import { join } from 'node:path'
import { cannotScan } from '../container-limits.mjs'
import {
  BUILDX_VERSION, COMPOSE_VERSION, DOCKER_VERSION, installBinaries, managedDocker, PINS, repairClients,
} from './linux-clients.mjs'
import { NEVER_RAN, usersDockerBlocked } from './last-docker.mjs'
import {
  endBegunStop, engineEnv, engineIsOn, engineLogTail, hasLinkedDataRoot, isOurPid, restartEngine, startEngine, startLabs,
  updateUnit, waitForEngine,
} from './linux-engine.mjs'
import { keptDataResult, leftDataResult, refusesData, setDataAside } from './linux-engine-data.mjs'
import { cleanup, endEngine } from './linux-engine-removal.mjs'
import { stopEngineProcess, stopSideEngines } from './linux-engine-stop.mjs'
import { engineTurn } from './linux-engine-turn.mjs'
import {
  exists, identity, linuxArch, linuxPaths, readOrNull, RESUME_COMMAND, run, runtimeDir, SERVICE_NAME,
} from './linux-host.mjs'
import { recordKvmGroupAsk } from './linux-kvm.mjs'
import {
  askEngineRestart, cgroupInfo, engineLimitsGap, mayStopForLimits, stopIdleEngine, stopOwnEngine,
} from './linux-limits.mjs'
import {
  blocked, clientArgv, clientUser, describe, detect, lackedPlugin, probe, ready, recordedEngineDir,
} from './linux-probe.mjs'
import { forgetRestart, mayAskRestart } from './linux-restart.mjs'
import { reusedDockerNote } from './reused-docker.mjs'
import {
  blockedWithScript, chromiumFix, describeBlocked, dropOfferedScript, firewallFailure, hostFixes, needsHuman, rootlesskitStep,
  userBusFix,
} from './linux-root-fixes.mjs'
import { engineCgroups, kvmGroupRoute, NO_USER_BUS, USER_BUS_HINT, userBus } from './linux-session.mjs'
import { startStoppedDocker } from './linux-system-docker.mjs'

export {
  BUILDX_VERSION, clientsInstalled, COMPOSE_VERSION, DOCKER_VERSION, installClients, kovoClientsReady, PINS,
} from './linux-clients.mjs'
export { endLinger, engineProcess, systemdUnit } from './linux-engine.mjs'
export { cleanup, retireEngine } from './linux-engine-removal.mjs'
export { APPARMOR_PROFILE_NAME, linuxPaths, RESUME_COMMAND, SERVICE_NAME, shQuote } from './linux-host.mjs'
export { detect, engineThatAnswers, look, ownEngineOff, systemDocker } from './linux-probe.mjs'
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
 *   beforeRestart(): Promise<() => void>,
 * }} RuntimeCtx `now`: the wall clock; `beforeRestart`: before an engine that is on stops and starts again. It throws when the user has
 *   to answer something first, and answers what to call when the engine did not stop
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
 *   reuse?: import('./macos.mjs').Reuse }} Ready `reuse`: only an install says it; `reused` is a Docker the user already had, and
 *   `beside_stopped` Kovo's own, because the user's is not running
 * @typedef {import('./linux-clients.mjs').ClientReady} ClientReady
 * @typedef {import('./linux-clients.mjs').PinTable} PinTable
 * @typedef {import('./last-docker.mjs').LastDocker} LastDocker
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

const USERNS_DENIED = 'fork/exec /proc/self/exe: permission denied'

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
export const ensureRunning = ctx => oneStart(ctx, () => bringUp(ctx, NEVER_RAN))

/**
 * The runtime for a home whose Kovo already ran in one of the Dockers of this computer: only that one counts, whatever else runs.
 * @param {Exclude<LastDocker, { kind: 'none' }>} last
 */
export const stayIn = last => ({
  detect: async (/** @type {RuntimeCtx} */ ctx) => describe(ctx, await probe(ctx, last)),
  ensureRunning: (/** @type {RuntimeCtx} */ ctx) => oneStart(ctx, () => bringUp(ctx, last)),
  install: (/** @type {InstallCtx} */ ctx) => installWith(ctx, PINS, last),
})

/**
 * {@link ensureRunning} for the holder of the start lock.
 * @param {RuntimeCtx} ctx @param {LastDocker} last @returns {Promise<DetectResult | InstallResult>}
 */
async function bringUp(ctx, last) {
  const found = await probe(ctx, last)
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
  if (alive && recorded !== current) await ctx.beforeRestart()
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
 * Make a Docker engine usable: reuse a working one, else install + start Kovo's rootless Docker.
 * @param {InstallCtx} ctx
 * @param {PinTable} pinTable @param {LastDocker} last
 * @returns {Promise<InstallResult>}
 */
async function installWith(ctx, pinTable, last) {
  const prepared = await oneInstall(ctx, () => prepareEngine(ctx, pinTable, last))
  const result = prepared.kind === 'ready' ? await withLimits(ctx, prepared, pinTable, last) : prepared
  if (result.kind !== 'ready') return result
  await dropOfferedScript(ctx)
  await forgetRestart(ctx, 'limits')
  const env = engineEnv(ctx, result.dockerHost)
  const docker = args => {
    const [command, ...argv] = result.dockerArgv(args)
    return run(ctx, command, argv, env)
  }
  const reused = await reusedDockerNote(docker, ctx.homedir)
  if (reused !== null) return { ...result, reuse: { kind: 'reused', notice: reused } }
  const stopped = result.engine === 'docker' ? null : await besideStopped(ctx, last, 'run `kovo down`, ',
    'kovo setup --reset --runtime native')
  return { ...result, reuse: stopped === null ? { kind: 'fresh' } : { kind: 'beside_stopped', notice: stopped } }
}

/**
 * The sentence of a first setup, the only one that looks for a Docker to reuse, when the one of this computer is off; else null.
 * @param {RuntimeCtx} ctx @param {LastDocker} last @param {string} first what the user does before they start that Docker
 * @param {string} setup the command that then takes it @returns {Promise<string | null>}
 */
async function besideStopped(ctx, last, first, setup) {
  const start = last.kind === 'none' ? await startStoppedDocker(ctx, (await identity(ctx)).user) : null
  if (start === null) return null
  return `The Docker of this computer is not running, so Kovo uses its own; to use that one instead, ${first}${start}, then run ` +
    `\`${setup}\`.`
}

/**
 * An engine is usable only when it can limit containers: every scan worker runs with limits. One that started before this
 * computer allowed limits starts again, when it is Kovo's own and no scan and nothing of the user's runs in it.
 * @param {InstallCtx} ctx @param {Ready} engine @param {PinTable} pinTable @param {LastDocker} last @returns {Promise<InstallResult>}
 */
async function withLimits(ctx, engine, pinTable, last) {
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
        const stays = await ctx.beforeRestart()
        if (!(await stopOwnEngine(ctx, stop.own))) {
          stays()
          return null
        }
        ctx.log(`linux runtime: starting the engine again so that it can limit containers (${gap.names})`)
        return prepareEngine(ctx, pinTable, last)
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
 * @param {RuntimeCtx} ctx @param {PinTable} pinTable @param {LastDocker} last @returns {Promise<InstallResult>}
 */
async function prepareEngine(ctx, pinTable, last) {
  const found = await probe(ctx, last)
  if (found.kind === 'blocked') return found
  if (found.kind === 'users_down') return usersDockerBlocked()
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
  if (fixes.steps.length > 0) {
    const asked = await needsHuman(ctx, fixes.reasons, fixes.steps)
    const stopped = await besideStopped(ctx, last, '', RESUME_COMMAND)
    return stopped === null ? asked : { ...asked, reason: `${asked.reason} ${stopped}` }
  }

  if (found.kind === 'absent') {
    const hasData = await exists(ctx, p.dataRoot)
    await installBinaries(ctx, pins)
    await ctx.fs.writeFile(p.manifest, `${JSON.stringify({ docker: DOCKER_VERSION, compose: COMPOSE_VERSION, buildx: BUILDX_VERSION, arch })}\n`)
    // The engine can outlive its deleted programs: with a client again it answers, and a second one must not start on its data.
    const again = hasData ? await probe(ctx, last) : found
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
 * The runtime bound to a pin table (tests inject digests of their fake artifacts; production uses `PINS`).
 * @param {PinTable} pinTable
 */
export function createLinuxRuntime(pinTable) {
  return { detect, ensureRunning, install: (/** @type {InstallCtx} */ ctx) => installWith(ctx, pinTable, NEVER_RAN), cleanup }
}

/** @param {InstallCtx} ctx */
export const install = ctx => installWith(ctx, PINS, NEVER_RAN)
