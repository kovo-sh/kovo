// Kovo's rootless dockerd on Linux: start it (a systemd user service when the user lingers, else a background process with a
// pidfile), wait for it, and read its log. Effects go through the injected `ctx`.
import { join } from 'node:path'
import { appendSetupLog, setupLogFile } from '../setup-log.mjs'
import { managedDocker } from './linux-clients.mjs'
import { askFolder, assertDataFree, engineRunsOn, folderOf, sameFolder, servesAnother } from './linux-engine-folder.mjs'
import { engineEnded, isOurPid, serviceState, stopService, waitForEngine } from './linux-engine-state.mjs'
import { labsScriptEnv, stopEngineProcess, writeLabsScript } from './linux-engine-stop.mjs'
import { dockerdLaunch, makeUnitFolders, removeUnit, writeUnit } from './linux-engine-unit.mjs'
import {
  engineEnv, exists, identity, isKovoEngine, linuxPaths, QUERY_TIMEOUT_MS, readOrNull, run, runtimeDir, SERVICE_NAME, systemPath,
} from './linux-host.mjs'
import { endLeftContainers } from './linux-left-containers.mjs'
import { waitForUserManager } from './linux-session.mjs'

export {
  endBegunStart, endBegunStop, engineEnded, isOurPid, longEngineWait, stopService, waitForEngine,
} from './linux-engine-state.mjs'
export { kovosUnitFolders, removeUnit, removeUnitFolders, systemdUnit, updateUnit } from './linux-engine-unit.mjs'
export { engineEnv } from './linux-host.mjs'

/** @typedef {import('./linux-host.mjs').RuntimeCtx} RuntimeCtx */

/** @typedef {'engine' | 'vm'} Kept what systemd is to keep running without a login: Kovo's rootless Docker, or its VM */

/**
 * Say once in `~/.kovo/logs/setup.log` why systemd does not keep it running (setup re-runs repeat the refusal).
 * @param {RuntimeCtx} ctx @param {Kept} kept
 * @param {'linger=denied' | 'user_manager=unreachable' | 'service=failed' | 'scope=failed' | 'power_off=failed'} what
 * @param {string} reason
 */
export async function logBackground(ctx, kept, what, reason) {
  const line = `step=runtime ${what} ${kept}=background reason=${JSON.stringify(reason)}`
  ctx.log(`linux runtime: ${line}`)
  const home = join(ctx.homedir, '.kovo')
  if ((await readOrNull(ctx, setupLogFile(home)))?.includes(`${line}\n`)) return
  const written = appendSetupLog(home, line)
  if (written.kind === 'failed') ctx.log(`linux runtime: could not write setup.log: ${written.reason}`)
}

/**
 * How Kovo's own rootless engine runs right now, without starting it (`kovo doctor`).
 * @param {Pick<RuntimeCtx, 'exec' | 'fs' | 'homedir' | 'env'>} ctx
 * @returns {Promise<{ kind: 'not_installed' } | { kind: 'background', pid: string } | { kind: 'user_service' }
 *   | { kind: 'not_running' }>}
 */
export async function engineProcess(ctx) {
  const p = linuxPaths(ctx.homedir)
  if (!(await exists(ctx, p.manifest))) return { kind: 'not_installed' }
  // The pidfile first: a unit file may exist although `systemctl --user start` failed and a background dockerd runs.
  const pid = (await readOrNull(ctx, p.pidfile))?.trim()
  if (pid && /^\d+$/.test(pid) && (await isOurPid(ctx, pid))) return { kind: 'background', pid }
  return ['runs', 'starting'].includes(await serviceState(ctx)) ? { kind: 'user_service' } : { kind: 'not_running' }
}

/**
 * How the user makes the running engine start again with this computer's current settings, in words that continue a
 * sentence. The next `kovo setup` starts it and Kovo.
 * @param {Parameters<typeof engineProcess>[0]} ctx @returns {Promise<string>}
 */
export async function engineStop(ctx) {
  const own = await engineProcess(ctx)
  switch (own.kind) {
    case 'user_service':
      return `run \`systemctl --user stop ${SERVICE_NAME}\``
    case 'background':
      return `run \`kill ${own.pid}\``
    case 'not_installed':
    case 'not_running':
      return 'restart Docker'
    default:
      throw new Error(`unhandled engine process: ${JSON.stringify(own)}`)
  }
}

/**
 * Lingering first, whether or not this session reaches a user manager: it gives a `su` / `sudo -u` / cron session the
 * user slice + `/run/user/<uid>` that rootless dockerd's systemd cgroup driver needs, and keeps dockerd and the Kovo VM past
 * logout.
 * @param {RuntimeCtx} ctx @param {{ user: string, uid: string }} ident @param {Kept} kept @returns {Promise<boolean>} lingering
 */
async function ensureLinger(ctx, ident, kept) {
  const linger = await run(ctx, 'loginctl', ['show-user', ident.user, '--property=Linger', '--value'])
  if (linger.code === 0 && linger.stdout.trim() === 'yes') return true
  const enable = await run(ctx, 'loginctl', ['enable-linger', ident.user])
  if (enable.code !== 0) {
    await logBackground(ctx, kept, 'linger=denied', enable.stderr.trim() || `loginctl exited ${enable.code}`)
    return false
  }
  // Uninstall disables lingering again only when Kovo turned it on.
  const p = linuxPaths(ctx.homedir)
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  await ctx.fs.writeFile(p.lingerMarker, `${ident.user}\n`)
  if (!(await waitForUserManager(ctx, ident.uid))) ctx.log('linux runtime: lingering enabled, but no user manager appeared yet')
  return true
}

/**
 * Turn lingering off again, only when Kovo turned it on (uninstall).
 * @param {RuntimeCtx} ctx @returns {Promise<string[]>} what this undid
 */
export async function endLinger(ctx) {
  const { lingerMarker } = linuxPaths(ctx.homedir)
  const user = (await readOrNull(ctx, lingerMarker))?.trim()
  if (!user) return []
  const off = await run(ctx, 'loginctl', ['disable-linger', user])
  if (off.code !== 0) ctx.log(`linux runtime: loginctl disable-linger failed: ${off.stderr.trim()}`)
  await ctx.fs.rm(lingerMarker, { recursive: true, force: true })
  return off.code === 0 ? [`linger for ${user}`] : []
}

/**
 * systemd --user only when the user lingers (else it would end what it runs at logout) AND this session reaches it.
 * @param {RuntimeCtx} ctx @param {{ user: string, uid: string }} ident @param {Kept} kept
 */
export async function useSystemd(ctx, ident, kept) {
  if (!(await ensureLinger(ctx, ident, kept))) return false
  const manager = await run(ctx, 'systemctl', ['--user', 'show-environment'])
  if (manager.code === 0) return true
  await logBackground(ctx, kept, 'user_manager=unreachable', manager.stderr.trim() || `systemctl exited ${manager.code}`)
  return false
}

/**
 * The runtime dirs whose `docker` folder is of Kovo's engine: the engine runs there now, or its containerd's settings in that
 * folder name Kovo's data. Every rootless Docker of this user uses the same folder, and the last one that started wrote them.
 * Read it before the engine stops.
 * @param {RuntimeCtx} ctx @returns {Promise<string[]>}
 */
export async function kovosRuntimeDirs(ctx) {
  const p = linuxPaths(ctx.homedir)
  const recorded = (await readOrNull(ctx, p.engineDir))?.trim()
  const uid = await run(ctx, 'id', ['-u'])
  const session = uid.code === 0 ? await runtimeDir(ctx, uid.stdout.trim()) : ctx.env.XDG_RUNTIME_DIR?.trim()
  const own = await engineProcess(ctx)
  const live = own.kind === 'background' ? recorded : own.kind === 'user_service' ? session : undefined
  const dirs = []
  for (const dir of new Set([recorded, session])) {
    if (!dir) continue
    const settings = await readOrNull(ctx, join(dir, 'docker', 'containerd', 'containerd.toml'))
    if (settings === null ? dir === live : isKovoEngine(p, settings)) dirs.push(dir)
  }
  return dirs
}

/**
 * Remove what the stopped engine left in its runtime dir: its `docker` folder, and the `runc` folder that its runc makes there.
 * Other programs run runc too, so that one goes only when it is empty.
 * @param {RuntimeCtx} ctx @param {string[]} dirs {@link kovosRuntimeDirs} @returns {Promise<string[]>} the removed folders
 */
export async function removeRuntimeFolders(ctx, dirs) {
  const removed = []
  for (const dir of dirs) {
    const [docker, runc] = [join(dir, 'docker'), join(dir, 'runc')]
    for (const [path, remove] of [
      [docker, () => ctx.fs.rm(docker, { recursive: true, force: true })],
      [runc, () => ctx.fs.rmdir(runc)],
    ]) {
      if (!(await exists(ctx, path))) continue
      try {
        await remove()
        removed.push(path)
      } catch (error) {
        ctx.log(`linux runtime: could not remove ${path}: ${error?.message ?? error}`)
      }
    }
  }
  return removed
}

/** systemctl only says that the service failed; its journal has the engine's own error. */
async function logServiceFailed(ctx, start) {
  const said = start.stderr.trim() || `systemctl exited ${start.code}`
  await logBackground(ctx, 'engine', 'service=failed', `${said}\n${await engineLogTail(ctx, 'systemd')}`.trim())
}

/**
 * Does this answering engine keep its data under a path with a symlink in it? Kovo's own engine does when an older Kovo
 * first started it in a home behind a symlink: it answers, but no container starts until the engine starts again.
 * @param {RuntimeCtx} ctx @param {import('./linux.mjs').Ready} engine
 */
export async function hasLinkedDataRoot(ctx, engine) {
  const p = linuxPaths(ctx.homedir)
  if (p.root === p.rootAsGiven) return false
  const [cmd, ...args] = engine.dockerArgv(['info', '--format', '{{.DockerRootDir}}'])
  const info = await run(ctx, cmd, args, engineEnv(ctx, engine.dockerHost))
  return info.code === 0 && info.stdout.trim() === join(p.rootAsGiven, 'data')
}

/** @typedef {{ mode: 'systemd' | 'background', xdg: string }} Started how the engine runs, and its runtime dir */

/**
 * The engine that already runs in the background, answering or not: it may still start, and is waited for, never doubled.
 * @param {RuntimeCtx} ctx @param {{ uid: string }} ident @returns {Promise<Started | null>}
 */
async function runsInBackground(ctx, ident) {
  const p = linuxPaths(ctx.homedir)
  const pid = (await readOrNull(ctx, p.pidfile))?.trim()
  if (!pid || !/^\d+$/.test(pid) || !(await isOurPid(ctx, pid))) return null
  return { mode: 'background', xdg: (await readOrNull(ctx, p.engineDir))?.trim() || (await runtimeDir(ctx, ident.uid)) }
}

/** Did only `systemctl` give up, and not the service? It can be done with its start by now. @param {RuntimeCtx} ctx */
async function startWentOn(ctx) {
  const active = await run(ctx, 'systemctl', ['--user', 'is-active', SERVICE_NAME])
  return active.stdout.trim() === 'active' || (await serviceState(ctx)) === 'starting'
}

/**
 * Start the service. `systemctl` waits until the labs of the last stop have started again too, and gives up at its time limit;
 * the start goes on, and Docker may answer by then: {@link waitForEngine} is the one that waits.
 * @param {RuntimeCtx} ctx @param {string[]} how `start`, or `enable --now`
 * @returns {Promise<{ kind: 'begun' } | { kind: 'failed' }>} `failed`: it has ended, and systemd does not start it again by itself
 */
async function startService(ctx, how) {
  const p = linuxPaths(ctx.homedir)
  // systemd starts only one of its own. One that it did not start can have the data too.
  if ((await engineRunsOn(ctx, p.dataRoot)) && (await serviceState(ctx)) === 'not_running') await assertDataFree(ctx, p.dataRoot)
  const start = await run(ctx, 'systemctl', ['--user', ...how, SERVICE_NAME])
  if (start.code === 0 || (await startWentOn(ctx))) {
    await ctx.fs.rm(p.serviceOff, { recursive: true, force: true })
    return { kind: 'begun' }
  }
  await logServiceFailed(ctx, start)
  // systemd would try again by itself, next to the engine that Kovo starts instead.
  const stop = await stopService(ctx, how.includes('enable') ? 'disable' : 'stop')
  if (stop.kind === 'failed' && stop.running) throw new Error(`the service ${SERVICE_NAME} is still running: ${stop.reason}`)
  return { kind: 'failed' }
}

/** @returns {Promise<Started>} */
export async function startEngine(ctx, ident) {
  const own = await runsInBackground(ctx, ident)
  if (own !== null) return own
  // Lingering first: it can bring up the user manager the cgroup driver depends on.
  const systemd = await useSystemd(ctx, ident, 'engine')
  const launch = await dockerdLaunch(ctx, ident)
  if (systemd) {
    await makeUnitFolders(ctx)
    await writeUnit(ctx, launch)
    const { kind } = await startService(ctx, ['enable', '--now'])
    if (kind === 'begun') return { mode: 'systemd', xdg: await runtimeDir(ctx, ident.uid) }
    // Turned off before its file goes: `enable` made a link to it, and systemd would keep starting it next to the background dockerd.
    await removeUnit(ctx)
  }
  return spawnBackground(ctx, ident, launch)
}

/**
 * Detached rootless dockerd with a pidfile (hosts without a lingering systemd user manager). Its runtime dir is
 * recorded beside the pidfile: `/run/user/<uid>` may appear later (linger, a login), and the socket stays where it was.
 * @returns {Promise<{ mode: 'background', xdg: string }>}
 */
async function spawnBackground(ctx, ident, launch) {
  const p = linuxPaths(ctx.homedir)
  await assertDataFree(ctx, launch.dataRoot)
  const xdg = await runtimeDir(ctx, ident.uid)
  await ctx.fs.mkdir(join(ctx.homedir, '.kovo', 'logs'), { recursive: true })
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  await ctx.fs.mkdir(xdg, { recursive: true, mode: 0o700 })
  await endLeftContainers(ctx, xdg)
  const path = `${p.bin}:${systemPath(ctx)}`
  const env = { ...ctx.env, ...launch.env, XDG_RUNTIME_DIR: xdg, PATH: path, KOVO_DOCKERD_LOG: p.dockerdLog }
  const spawn = await ctx.exec(
    'sh',
    ['-c', 'nohup setsid "$0" "$@" >>"$KOVO_DOCKERD_LOG" 2>&1 </dev/null & echo $!', p.dockerdRootless, ...launch.args],
    { env, timeoutMs: QUERY_TIMEOUT_MS },
  )
  const pid = spawn.stdout.trim()
  if (spawn.code !== 0 || !/^\d+$/.test(pid)) throw new Error(`could not start dockerd: ${spawn.stderr.trim()}`)
  await ctx.fs.writeFile(p.engineDir, `${xdg}\n`)
  await ctx.fs.writeFile(p.pidfile, `${pid}\n`)
  return { mode: 'background', xdg }
}

/**
 * Is the engine that answers at `endpoint` the one on `dataRoot`?
 * @param {RuntimeCtx} ctx @param {string} endpoint @param {string} dataRoot
 */
export async function engineIsOn(ctx, endpoint, dataRoot) {
  return !(await servesAnother(ctx, managedDocker(linuxPaths(ctx.homedir)), engineEnv(ctx, endpoint), dataRoot))
}

/**
 * Is it shown that the engine that answers at `endpoint` is the one Kovo just started on `dataRoot`? Another engine can answer on
 * the same socket, so an engine that cannot be asked, or a started process that has ended, shows nothing. It is asked once: a
 * second question can fail on a busy computer, and then what the engine said first would be lost.
 * @param {RuntimeCtx} ctx @param {string} endpoint @param {string} dataRoot
 */
async function startedOneAnswers(ctx, endpoint, dataRoot) {
  const p = linuxPaths(ctx.homedir)
  const asked = await askFolder(ctx, managedDocker(p), engineEnv(ctx, endpoint))
  const folder = asked.code === 0 ? await folderOf(ctx, asked) : null
  if (folder === null || !sameFolder(folder, dataRoot)) return false
  const pid = (await readOrNull(ctx, p.pidfile))?.trim()
  return pid !== undefined && /^\d+$/.test(pid) && (await isOurPid(ctx, pid))
}

/**
 * Stop whatever Kovo started its engine as, and wait until it has ended; its service stays set up. Throws when it still runs.
 * @param {RuntimeCtx} ctx @param {'stop' | 'disable'} how {@link stopService}
 */
export async function haltEngine(ctx, how) {
  const p = linuxPaths(ctx.homedir)
  if (await exists(ctx, p.unit)) {
    const stop = await stopService(ctx, how)
    if (stop.kind === 'failed')
      throw new Error(`the service ${SERVICE_NAME} ${stop.running ? 'is still running' : 'did not stop'}: ${stop.reason}`)
    if (how === 'disable' && (await exists(ctx, p.unitLink)))
      throw new Error(`the service ${SERVICE_NAME} has stopped, but systemd would start it again with this computer`)
  }
  const pid = (await readOrNull(ctx, p.pidfile))?.trim()
  if (pid && /^\d+$/.test(pid) && (await isOurPid(ctx, pid))) await stopEngineProcess(ctx, { pid, alive: () => isOurPid(ctx, pid) })
  for (const file of [p.pidfile, p.engineDir]) await ctx.fs.rm(file, { recursive: true, force: true })
}

/**
 * Start the engine alone on `dataRoot`, in the background, see what becomes of it, and stop it.
 * @param {RuntimeCtx} ctx @param {{ user: string, uid: string }} ident @param {string} dataRoot
 * @returns {Promise<'answers' | 'ended' | 'silent'>} `silent`: it still runs at the limit, so it may only be slow, or another
 *   engine answers in its place
 */
export async function tryEngineOn(ctx, ident, dataRoot) {
  await haltEngine(ctx, 'stop')
  try {
    const { mode, xdg } = await spawnBackground(ctx, ident, await dockerdLaunch(ctx, ident, dataRoot))
    const endpoint = `unix://${join(xdg, 'docker.sock')}`
    if (await waitForEngine(ctx, endpoint, mode)) return (await startedOneAnswers(ctx, endpoint, dataRoot)) ? 'answers' : 'silent'
    return (await engineEnded(ctx, mode)) ? 'ended' : 'silent'
  } finally {
    await haltEngine(ctx, 'stop')
  }
}

export async function engineLogTail(ctx, mode) {
  const p = linuxPaths(ctx.homedir)
  if (mode === 'systemd') {
    const res = await run(ctx, 'journalctl', ['--user', '-u', SERVICE_NAME, '-n', '40', '--no-pager'])
    return res.stdout
  }
  return ((await readOrNull(ctx, p.dockerdLog)) ?? '').split('\n').slice(-40).join('\n')
}

/**
 * Start the installed engine again: the existing user unit when present, else a background dockerd.
 * @returns {Promise<Started>}
 */
export async function restartEngine(ctx, ident) {
  const own = await runsInBackground(ctx, ident)
  if (own !== null) return own
  const p = linuxPaths(ctx.homedir)
  const launch = await dockerdLaunch(ctx, ident)
  if (await exists(ctx, p.unit)) {
    // Rewrite the unit so an engine installed by an older Kovo picks up the current launch (e.g. the sandbox DNS).
    await writeUnit(ctx, launch)
    // A service that the user turned off stays so.
    const { kind } = await startService(ctx, (await exists(ctx, p.serviceOff)) ? ['enable', '--now'] : ['start'])
    if (kind === 'begun') return { mode: 'systemd', xdg: await runtimeDir(ctx, ident.uid) }
  }
  return spawnBackground(ctx, ident, launch)
}

/**
 * Start the labs again that the last stop of the engine ended, as the unit does it after the start of the service: here for the engine
 * in the background, which has no unit. It goes on without this command, however long it takes, because Docker can be used meanwhile.
 * @param {RuntimeCtx} ctx @param {'start' | 'resume'} how `resume`: the engine has been running, and only a start of its labs that was cut
 *   off goes on
 */
export async function startLabs(ctx, how) {
  const p = linuxPaths(ctx.homedir)
  if (!(await readOrNull(ctx, p.labsToStart))?.trim()) return
  const own = await runsInBackground(ctx, await identity(ctx))
  // An engine on another folder does not have these containers.
  if (own === null || !(await startedOneAnswers(ctx, `unix://${join(own.xdg, 'docker.sock')}`, p.dataRoot))) return
  await writeLabsScript(ctx)
  const env = { ...labsScriptEnv(ctx, own.xdg), KOVO_DOCKERD_LOG: p.dockerdLog }
  const command = 'setsid "$0" "$1" >>"$KOVO_DOCKERD_LOG" 2>&1 </dev/null &'
  const begun = await ctx.exec('sh', ['-c', command, p.labsScript, how], { env, timeoutMs: QUERY_TIMEOUT_MS })
  if (begun.code !== 0) ctx.log(`linux runtime: could not start the labs again: ${begun.stderr.trim()}`)
}
