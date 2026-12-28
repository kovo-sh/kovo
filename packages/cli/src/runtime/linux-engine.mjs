// Kovo's rootless dockerd on Linux: start it (a systemd user service when the user lingers, else a background process with a
// pidfile), wait for it, and read its log. Effects go through the injected `ctx`.
import { dirname, join } from 'node:path'
import { LAB_PROJECT_PREFIX, PROJECT_LABEL } from '../lab-network.mjs'
import { appendSetupLog, setupLogFile } from '../setup-log.mjs'
import { labWallScript, walledDockerd } from './lab-wall.mjs'
import { managedDocker } from './linux-clients.mjs'
import { dockerdDns } from './linux-dns.mjs'
import { askFolder, folderOf, sameFolder, servesAnother } from './linux-engine-folder.mjs'
import { LAB_SLICE_UNIT, labsScript, STOP_TIME_FORMAT } from './linux-lab-shutdown.mjs'
import {
  commandLineOrNull, commandPath, exists, identity, isKovoEngine, LAB_SLICE, linuxPaths, QUERY_TIMEOUT_MS, readOrNull, realPath, run,
  runtimeDir, SERVICE_NAME, shQuote, systemPath,
} from './linux-host.mjs'
import { firewallTool } from './linux-root-fixes.mjs'
import { cgroupDriverArgs, stopDockerd, waitForUserManager } from './linux-session.mjs'
import { readStopTimes, sayChanges, stopLine } from './stop-wait.mjs'

/** @typedef {import('./linux-host.mjs').RuntimeCtx} RuntimeCtx */

const ENGINE_START_POLLS = 60
const ENGINE_START_POLL_MS = 1_000
/** How long one `systemctl` command waits for the engine to stop. The stop itself may take longer ({@link stopService}). */
const ENGINE_STOP_TIMEOUT_MS = 60_000
const ENGINE_STOP_POLL_MS = 1_000
/**
 * Ends a service that does not stop, and the containers it leaves: they are not among its own processes. systemd does not start it
 * again, because it was told to stop it.
 */
const END_ENGINE = `systemctl --user kill --signal=KILL ${SERVICE_NAME} ${LAB_SLICE}`
/** The service on systemd's bus, which escapes every other character than letters and digits. */
const SERVICE_OBJECT = `/org/freedesktop/systemd1/unit/${SERVICE_NAME.replace(/[^a-zA-Z0-9]/g, c => `_${c.charCodeAt(0).toString(16)}`)}`
/** The folders every unit searches after Kovo's own. */
const UNIT_DIRS = Object.freeze(['/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin'])
/**
 * What dockerd-rootless.sh, rootlesskit and dockerd run from the system. newuidmap comes first, so its folder is searched
 * first: NixOS has a second copy, among its other programs, that lacks the rights it needs.
 */
const ENGINE_TOOLS = Object.freeze([
  'newuidmap', 'newgidmap', 'iptables', 'nft', 'ip', 'nsenter', 'modprobe', 'mount', 'mkdir', 'grep', 'ps',
])

export function engineEnv(ctx, endpoint) {
  const env = { ...ctx.env }
  if (endpoint !== null) {
    env.DOCKER_HOST = endpoint
    delete env.DOCKER_CONTEXT
  }
  return env
}

function systemdQuote(arg) {
  return `"${arg.replaceAll('\\', '\\\\').replaceAll('"', '\\"').replaceAll('%', '%%')}"`
}

/** The folders outside {@link UNIT_DIRS} where this user's PATH has {@link ENGINE_TOOLS}. @returns {Promise<string[]>} */
async function toolDirs(ctx) {
  const dirs = new Set()
  for (const tool of ENGINE_TOOLS) {
    const path = await commandPath(ctx, tool)
    if (path?.startsWith('/')) dirs.add(dirname(path))
  }
  return [...dirs].filter(dir => !UNIT_DIRS.includes(dir))
}

/**
 * systemd --user unit for Kovo's rootless dockerd (mirrors Docker's dockerd-rootless-setuptool.sh unit).
 * @param {ReturnType<typeof linuxPaths>} paths @param {string[]} dockerdArgs @param {Record<string, string>} env
 * @param {string[]} extraDirs more folders for its PATH: a user service does not get the user's own ({@link toolDirs})
 */
export function systemdUnit(paths, dockerdArgs, env, extraDirs) {
  const exec = [paths.dockerdRootless, ...dockerdArgs].map(systemdQuote).join(' ')
  return [
    '[Unit]',
    'Description=Kovo rootless Docker engine',
    // Docker stops containers through the user bus: at a shutdown the bus ends after the engine.
    'After=dbus.service',
    '',
    '[Service]',
    `Environment=${systemdQuote(`PATH=${[paths.bin, ...UNIT_DIRS, ...extraDirs].join(':')}`)}`,
    ...Object.entries(env).map(([k, v]) => `Environment=${systemdQuote(`${k}=${v}`)}`),
    `ExecStart=${exec}`,
    `ExecStartPost=-${systemdQuote(paths.labsScript)} start`,
    `ExecStop=-${systemdQuote(paths.labsScript)} stop`,
    'ExecReload=/bin/kill -s HUP $MAINPID',
    'TimeoutSec=0',
    'RestartSec=2',
    'Restart=always',
    'StartLimitBurst=3',
    'StartLimitInterval=60s',
    'LimitNOFILE=infinity',
    'LimitNPROC=infinity',
    'LimitCORE=infinity',
    'TasksMax=infinity',
    'Delegate=yes',
    'Type=notify',
    'NotifyAccess=all',
    'KillMode=mixed',
    '',
    '[Install]',
    'WantedBy=default.target',
    '',
  ].join('\n')
}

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
  const active = await run(ctx, 'systemctl', ['--user', 'is-active', SERVICE_NAME])
  return active.code === 0 ? { kind: 'user_service' } : { kind: 'not_running' }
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

/** The folders of the unit and its link, the innermost first. @param {RuntimeCtx} ctx */
function unitFolders(ctx) {
  const wants = dirname(linuxPaths(ctx.homedir).unitLink)
  const user = dirname(wants)
  return [wants, user, dirname(user), dirname(dirname(user))]
}

/**
 * The folders of the unit that Kovo noted as made by itself. Without the note (an older Kovo wrote none) nobody knows whose they
 * are, so they are the user's.
 * @param {RuntimeCtx} ctx @returns {Promise<string[]>}
 */
export async function kovosUnitFolders(ctx) {
  const noted = await readOrNull(ctx, linuxPaths(ctx.homedir).unitFoldersMade)
  return noted === null ? [] : noted.split('\n').filter(Boolean)
}

/** Make the folders of the unit, and note which ones Kovo made: an uninstall removes only those. @param {RuntimeCtx} ctx */
async function makeUnitFolders(ctx) {
  const folders = unitFolders(ctx)
  const before = await kovosUnitFolders(ctx)
  const first = await ctx.fs.mkdir(folders[0], { recursive: true })
  const isNew = folder => first !== undefined && (folder === first || folder.startsWith(`${first}/`))
  const made = folders.filter(folder => isNew(folder) || before.includes(folder))
  if (made.length === 0) return
  const p = linuxPaths(ctx.homedir)
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  await ctx.fs.writeFile(p.unitFoldersMade, `${made.join('\n')}\n`)
}

/**
 * Remove the folders Kovo made for its unit, as far as they are empty (uninstall). One with something else in it stays, and so
 * does the note, for a later uninstall.
 * @param {RuntimeCtx} ctx @param {string[]} made {@link kovosUnitFolders}, read while the unit was there
 * @returns {Promise<string[]>} the removed folders
 */
export async function removeUnitFolders(ctx, made) {
  const { unitFoldersMade } = linuxPaths(ctx.homedir)
  const removed = []
  for (const folder of unitFolders(ctx).filter(name => made.includes(name))) {
    try {
      await ctx.fs.rmdir(folder)
      removed.push(folder)
    } catch (error) {
      // `systemctl disable` removes the folder of the link itself.
      if (error?.code === 'ENOENT') continue
      if (error?.code !== 'ENOTEMPTY' && error?.code !== 'EEXIST') ctx.log(`linux runtime: could not remove ${folder}: ${error?.message ?? error}`)
      return removed
    }
  }
  await ctx.fs.rm(unitFoldersMade, { recursive: true, force: true })
  return removed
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

/** @param {RuntimeCtx} ctx @param {ReturnType<typeof linuxPaths>} p */
async function writeLabsScript(ctx, p) {
  await ctx.fs.writeFile(p.labsScript, labsScript(p), { mode: 0o755 })
  await ctx.fs.chmod(p.labsScript, 0o755)
}

/** Write the unit of this launch, with what it needs to stop the labs in order, and make the user manager read it. */
async function writeUnit(ctx, launch) {
  const p = linuxPaths(ctx.homedir)
  await writeLabsScript(ctx, p)
  await ctx.fs.writeFile(p.sliceUnit, LAB_SLICE_UNIT)
  // Without systemd's cgroup driver no container is a unit of its own, and dockerd takes no slice.
  const args = launch.cgroupDriver.length === 0 ? [...launch.args, '--cgroup-parent', LAB_SLICE] : launch.args
  await ctx.fs.writeFile(p.unit, systemdUnit(p, args, launch.env, await toolDirs(ctx)))
  await run(ctx, 'systemctl', ['--user', 'daemon-reload'])
}

/** Remove the unit and its slice. @param {RuntimeCtx} ctx */
export async function removeUnit(ctx) {
  const p = linuxPaths(ctx.homedir)
  for (const file of [p.unit, p.sliceUnit, p.serviceOff]) await ctx.fs.rm(file, { recursive: true, force: true })
}

/**
 * systemd starts the engine with the computer, so the unit an older Kovo wrote, and its script, would stay for good: write them
 * again while the engine runs. From then on a shutdown stops the labs first; their containers move to the slice at the next start
 * of the engine.
 * @param {RuntimeCtx} ctx
 */
export async function updateUnit(ctx) {
  const p = linuxPaths(ctx.homedir)
  const unit = await readOrNull(ctx, p.unit)
  if (unit === null) return
  try {
    if (unit.includes(p.labsScript)) {
      // The unit runs the script by its path, so a new text needs nothing else.
      if ((await readOrNull(ctx, p.labsScript)) !== labsScript(p)) await writeLabsScript(ctx, p)
      return
    }
    await writeUnit(ctx, await dockerdLaunch(ctx, await identity(ctx)))
  } catch (error) {
    // The engine runs as before.
    ctx.log(`linux runtime: could not update ${p.unit}: ${error?.message ?? error}`)
  }
}

/** systemctl only says that the service failed; its journal has the engine's own error. */
async function logServiceFailed(ctx, start) {
  const said = start.stderr.trim() || `systemctl exited ${start.code}`
  await logBackground(ctx, 'engine', 'service=failed', `${said}\n${await engineLogTail(ctx, 'systemd')}`.trim())
}

/**
 * dockerd args (either way it is started) + dockerd-rootless.sh env (the sandbox resolver, {@link dockerdDns}, and
 * {@link writeWalledDockerd}). The data
 * folder is made first: dockerd follows the symlinks of its data root only when the folder is there, and with a symlink in
 * that path no container starts.
 */
async function dockerdLaunch(ctx, ident, dataRoot = linuxPaths(ctx.homedir).dataRoot) {
  const dns = await dockerdDns(ctx)
  await ctx.fs.mkdir(dataRoot, { recursive: true, mode: 0o711 })
  const args = ['--data-root', realPath(dataRoot), ...dns.args]
  if ((await firewallTool(ctx)) !== 'iptables') args.push('--firewall-backend=nftables')
  const cgroupDriver = await cgroupDriverArgs(ctx, ident.uid, await runtimeDir(ctx, ident.uid))
  args.push(...cgroupDriver)
  return { args, cgroupDriver, env: { ...dns.env, DOCKERD: await writeWalledDockerd(ctx) } }
}

/** The program dockerd-rootless.sh starts instead of dockerd (`$DOCKERD`), at every start of the engine. @returns {Promise<string>} */
async function writeWalledDockerd(ctx) {
  const { bin } = linuxPaths(ctx.homedir)
  const [wall, start] = [join(bin, 'kovo-lab-wall'), join(bin, 'kovo-dockerd')]
  await ctx.fs.mkdir(bin, { recursive: true })
  for (const [path, text] of [[wall, labWallScript('machine')], [start, walledDockerd(shQuote(wall), shQuote(join(bin, 'dockerd')))]]) {
    await ctx.fs.writeFile(path, text, { mode: 0o755 })
    await ctx.fs.chmod(path, 0o755)
  }
  return start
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

/** @returns {Promise<{ mode: 'systemd' | 'background', xdg: string }>} */
export async function startEngine(ctx, ident) {
  const p = linuxPaths(ctx.homedir)
  // Lingering first: it can bring up the user manager the cgroup driver depends on.
  const systemd = await useSystemd(ctx, ident, 'engine')
  const launch = await dockerdLaunch(ctx, ident)
  if (systemd) {
    await makeUnitFolders(ctx)
    await writeUnit(ctx, launch)
    const start = await run(ctx, 'systemctl', ['--user', 'enable', '--now', SERVICE_NAME])
    if (start.code === 0) await ctx.fs.rm(p.serviceOff, { recursive: true, force: true })
    if (start.code === 0) return { mode: 'systemd', xdg: await runtimeDir(ctx, ident.uid) }
    await logServiceFailed(ctx, start)
    // Off before its file goes: `enable` made a link to it, and systemd would keep starting it next to the background dockerd.
    await run(ctx, 'systemctl', ['--user', 'disable', '--now', SERVICE_NAME])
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
  const xdg = await runtimeDir(ctx, ident.uid)
  await ctx.fs.mkdir(join(ctx.homedir, '.kovo', 'logs'), { recursive: true })
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  await ctx.fs.mkdir(xdg, { recursive: true, mode: 0o700 })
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
 * Has the engine Kovo started ended for good, so that waiting longer cannot help? A service is given up by systemd in
 * SubState `failed` or `dead` only: between two automatic restarts it has another SubState. A failed query says nothing.
 * @param {RuntimeCtx} ctx @param {string} mode how it was started ({@link startEngine})
 */
export async function engineEnded(ctx, mode) {
  if (mode === 'systemd') {
    const state = await run(ctx, 'systemctl', ['--user', 'show', SERVICE_NAME, '--property=SubState', '--value'])
    return state.code === 0 && ['failed', 'dead'].includes(state.stdout.trim())
  }
  const pid = (await readOrNull(ctx, linuxPaths(ctx.homedir).pidfile))?.trim()
  return pid !== undefined && /^\d+$/.test(pid) && !(await isOurPid(ctx, pid))
}

/**
 * Wait until the engine answers; false at the limit, or as soon as it has ended for good.
 * @param {RuntimeCtx} ctx @param {string} endpoint @param {string} mode @returns {Promise<boolean>}
 */
export async function waitForEngine(ctx, endpoint, mode) {
  const [cmd, ...base] = managedDocker(linuxPaths(ctx.homedir))
  const env = engineEnv(ctx, endpoint)
  for (let i = 0; i < ENGINE_START_POLLS; i++) {
    if ((await run(ctx, cmd, [...base, 'info', '--format', '{{.ServerVersion}}'], env)).code === 0) return true
    if (await engineEnded(ctx, mode)) {
      ctx.log(`linux runtime: the engine (${mode}) has stopped; not waiting for it any longer`)
      return false
    }
    await ctx.sleep(ENGINE_START_POLL_MS)
  }
  return false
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
 * How far systemd is with a stop of the service, and since when; null when it does not stop it. From its bus and not from
 * `systemctl`, whose times are for people.
 * @param {RuntimeCtx} ctx @returns {Promise<{ now: 'stop_script' | 'engine', since: number } | null>}
 */
async function serviceStop(ctx) {
  const manager = 'org.freedesktop.systemd1'
  const asked = await run(ctx, 'busctl', ['--user', 'get-property', manager, SERVICE_OBJECT, `${manager}.Unit`,
    'ActiveState', 'SubState', 'InactiveExitTimestamp', 'ActiveExitTimestamp'])
  const said = /^s "deactivating"\ns "([^"]*)"\nt (\d+)\nt (\d+)$/.exec(asked.stdout.trim())
  if (asked.code !== 0 || said === null) return null
  // A service that never got as far as active has only the first time of this run.
  return { now: said[1] === 'stop' ? 'stop_script' : 'engine', since: Math.max(Number(said[2]), Number(said[3])) / 1_000 }
}

/** The labs that still run and the stop times of every running container, by Docker itself; null when it does not answer. */
async function askEngine(ctx) {
  const p = linuxPaths(ctx.homedir)
  const [cmd, ...base] = managedDocker(p)
  const env = engineEnv(ctx, `unix://${join(await runtimeDir(ctx, (await identity(ctx)).uid), 'docker.sock')}`)
  const listed = await run(ctx, cmd, [...base, 'ps', '--format', `{{.ID}} {{.Label "${PROJECT_LABEL}"}}`], env)
  if (listed.code !== 0) return null
  const containers = listed.stdout.split('\n').filter(Boolean).map(line => line.split(' '))
  const labs = [...new Set(containers.map(([, project]) => project))].filter(name => name?.startsWith(LAB_PROJECT_PREFIX)).sort()
  const written = await writtenStopTimes(ctx)
  if (written.kind === 'known' || containers.length === 0) return { labs, times: written }
  // The stop script is about to write them, or it is of an older Kovo.
  const asked = await run(ctx, cmd, [...base, 'inspect', '--format', STOP_TIME_FORMAT, ...containers.map(([id]) => id)], env)
  return { labs, times: asked.code === 0 ? readStopTimes(asked.stdout) : written }
}

/** What the stop script wrote down: when it began, then the times. @returns {Promise<import('./stop-wait.mjs').StopTimes>} */
async function writtenStopTimes(ctx) {
  const written = await readOrNull(ctx, linuxPaths(ctx.homedir).stopTimes)
  return written === null ? { kind: 'unknown' } : readStopTimes(written.slice(written.indexOf('\n') + 1))
}

/**
 * One line about the stop of the service that goes on ({@link stopLine}).
 * @param {RuntimeCtx} ctx @param {number} since when this command began to wait, for a systemd that does not say when the stop began
 */
async function engineStopLine(ctx, since) {
  const stop = (await serviceStop(ctx)) ?? { now: 'stop_script', since }
  const about = { what: "Kovo's Docker to stop", since: stop.since, force: END_ENGINE }
  if (stop.now === 'engine') {
    const doing = 'the stop of its labs is over, and Docker ends what else runs in it, then itself'
    return stopLine({ ...about, doing, times: await writtenStopTimes(ctx) }, ctx.now())
  }
  const docker = await askEngine(ctx)
  const first = 'it first stops what runs in it, each lab in its own order'
  if (docker === null) {
    return stopLine({ ...about, doing: `${first}, but Docker does not answer`, times: await writtenStopTimes(ctx) }, ctx.now())
  }
  const left = docker.labs.length === 0 ? '' : ` (still running: ${docker.labs.join(', ')})`
  return stopLine({ ...about, doing: `${first}${left}`, times: docker.times }, ctx.now())
}

/**
 * {@link engineStopLine} for a command that waits for the one that stops the engine: null until that one says it too, because most
 * stops are over in seconds.
 * @param {RuntimeCtx} ctx @returns {Promise<string | null>}
 */
export async function longEngineStop(ctx) {
  const stop = await serviceStop(ctx)
  return stop === null || ctx.now() - stop.since < ENGINE_STOP_TIMEOUT_MS ? null : engineStopLine(ctx, stop.since)
}

/**
 * A stop of the service that an earlier command began goes on without that command (Ctrl+C). Wait for its end: until then the engine
 * is no longer one to use, and not yet one to start.
 * @param {RuntimeCtx} ctx @returns {ReturnType<typeof stopService>}
 */
export async function endBegunStop(ctx) {
  if (!(await exists(ctx, linuxPaths(ctx.homedir).unit))) return { kind: 'stopped' }
  const active = await run(ctx, 'systemctl', ['--user', 'is-active', SERVICE_NAME])
  return active.stdout.trim() === 'deactivating' ? stopService(ctx, 'stop') : { kind: 'stopped' }
}

/**
 * Stop the engine's service and wait until it has ended. It stops the labs in it first, so this can take minutes: as long as
 * systemd says that the service is stopping, nothing has failed, and its own stop time is the only limit. When `systemctl` gives up
 * waiting, the stop goes on, and the same command waits for it again. `disable` turns it off before it
 * stops, so after a wait that was interrupted {@link restartEngine} turns it on again.
 * @param {RuntimeCtx} ctx @param {'stop' | 'disable'} how `disable`: also for later starts of the computer
 * @returns {Promise<{ kind: 'stopped' } | { kind: 'failed', running: boolean, reason: string }>} `running`: the engine still runs,
 *   or was stopping when systemd was last able to say
 */
export async function stopService(ctx, how) {
  const args = ['--user', ...(how === 'stop' ? ['stop'] : ['disable', '--now']), SERVICE_NAME]
  if (how === 'disable') {
    const p = linuxPaths(ctx.homedir)
    await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
    await ctx.fs.writeFile(p.serviceOff, '')
  }
  const tell = sayChanges(ctx)
  let since = 0
  for (let waited = false; ; waited = true) {
    const stop = await ctx.exec('systemctl', args, { env: ctx.env, timeoutMs: ENGINE_STOP_TIMEOUT_MS })
    const active = stop.code === 0 ? null : await run(ctx, 'systemctl', ['--user', 'is-active', SERVICE_NAME])
    const state = active?.stdout.trim()
    // `failed`: its processes ended with an error, and `systemctl stop` calls that stopped too.
    if (active === null || state === 'inactive' || state === 'failed') {
      if (waited) tell("Kovo's Docker has stopped; going on")
      return { kind: 'stopped' }
    }
    if (state !== 'deactivating') {
      return { kind: 'failed', running: waited || active.code === 0, reason: stop.stderr.trim() || `systemctl exited ${stop.code}` }
    }
    if (!waited) since = ctx.now()
    tell(await engineStopLine(ctx, since))
    await ctx.sleep(ENGINE_STOP_POLL_MS)
  }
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
  if (pid && /^\d+$/.test(pid) && (await isOurPid(ctx, pid))) await stopDockerd(ctx, pid, () => isOurPid(ctx, pid))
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

/** Start the installed engine again: the existing user unit when present, else a background dockerd. */
export async function restartEngine(ctx, ident) {
  const p = linuxPaths(ctx.homedir)
  const launch = await dockerdLaunch(ctx, ident)
  if (await exists(ctx, p.unit)) {
    // Rewrite the unit so an engine installed by an older Kovo picks up the current launch (e.g. the sandbox DNS).
    await writeUnit(ctx, launch)
    // A service that the user turned off stays so.
    const on = (await exists(ctx, p.serviceOff)) ? ['enable', '--now'] : ['start']
    const start = await run(ctx, 'systemctl', ['--user', ...on, SERVICE_NAME])
    if (start.code === 0) await ctx.fs.rm(p.serviceOff, { recursive: true, force: true })
    if (start.code === 0) return { mode: 'systemd', xdg: await runtimeDir(ctx, ident.uid) }
    await logServiceFailed(ctx, start)
  }
  return spawnBackground(ctx, ident, launch)
}

/** Is `pid` our dockerd-rootless (its cmdline names Kovo's runtime dir)? Guards against a recycled pid. */
export async function isOurPid(ctx, pid) {
  const cmdline = await commandLineOrNull(ctx, pid)
  return cmdline !== null && isKovoEngine(linuxPaths(ctx.homedir), cmdline)
}
