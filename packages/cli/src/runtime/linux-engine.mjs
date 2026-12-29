// Kovo's rootless dockerd on Linux: start it (a systemd user service when the user lingers, else a background process with a
// pidfile), wait for it, and read its log. Effects go through the injected `ctx`.
import { dirname, join } from 'node:path'
import { appendSetupLog, setupLogFile } from '../setup-log.mjs'
import { labWallScript, walledDockerd } from './lab-wall.mjs'
import { managedDocker } from './linux-clients.mjs'
import { dockerdDns } from './linux-dns.mjs'
import { askFolder, assertDataFree, engineRunsOn, folderOf, sameFolder, servesAnother } from './linux-engine-folder.mjs'
import {
  askEngine, labsScriptEnv, stillRunning, stopEngineProcess, STOPS_LABS, STOPS_REST, writeLabsScript, writtenStopTimes,
} from './linux-engine-stop.mjs'
import { LAB_SLICE_UNIT, labsScript } from './linux-lab-shutdown.mjs'
import {
  commandLineOrNull, commandPath, engineEnv, exists, identity, isKovoEngine, LAB_SLICE, linuxPaths, oneEngineEnv, QUERY_TIMEOUT_MS,
  readOrNull, realPath, run, runtimeDir, SERVICE_NAME, shQuote, systemPath,
} from './linux-host.mjs'
import { firewallTool } from './linux-root-fixes.mjs'
import { cgroupDriverArgs, waitForUserManager } from './linux-session.mjs'
import { sayChanges, startLine, stopLine } from './stop-wait.mjs'

export { engineEnv } from './linux-host.mjs'

/** @typedef {import('./linux-host.mjs').RuntimeCtx} RuntimeCtx */

const ENGINE_START_POLLS = 60
const ENGINE_START_POLL_MS = 1_000
/** How long one `systemctl` command waits for the engine to stop. The stop itself may take longer ({@link stopService}). */
const ENGINE_STOP_TIMEOUT_MS = 60_000
const ENGINE_STOP_POLL_MS = 1_000
/**
 * Ends a service that does not stop, or does not get done with its start, and the containers it leaves: they are not among its own
 * processes. systemd does not start it again when it was told to stop it, and starts it once more when it was starting.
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

function systemdQuote(arg) {
  return `"${arg.replaceAll('\\', '\\\\').replaceAll('"', '\\"').replaceAll('%', '%%')}"`
}

/** @param {Record<string, string>} env @returns {string[]} its lines in a unit */
const environmentLines = env => Object.entries(env).map(([k, v]) => `Environment=${systemdQuote(`${k}=${v}`)}`)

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
    ...environmentLines({ PATH: [paths.bin, ...UNIT_DIRS, ...extraDirs].join(':'), ...env }),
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
  return ['runs', 'starting'].includes(await serviceState(ctx)) ? { kind: 'user_service' } : { kind: 'not_running' }
}

/**
 * What systemd says about the service. `starting`: also while it starts the labs again that its last stop ended, when Docker already
 * answers. Between two automatic restarts it is not starting: it has failed, and systemd tries again later.
 * @param {Pick<RuntimeCtx, 'exec' | 'env'>} ctx
 * @returns {Promise<'runs' | 'starting' | 'stopping' | 'not_running'>} `not_running`: also when systemd does not answer
 */
async function serviceState(ctx) {
  const active = await run(ctx, 'systemctl', ['--user', 'is-active', SERVICE_NAME])
  if (active.code === 0) return 'runs'
  switch (active.stdout.trim()) {
    case 'deactivating':
      return 'stopping'
    case 'activating': {
      const sub = await run(ctx, 'systemctl', ['--user', 'show', SERVICE_NAME, '--property=SubState', '--value'])
      return sub.stdout.trim().startsWith('auto-restart') ? 'not_running' : 'starting'
    }
    default:
      return 'not_running'
  }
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

/** Write the unit of this launch, with what it needs to stop the labs in order, and make the user manager read it. */
async function writeUnit(ctx, launch) {
  const p = linuxPaths(ctx.homedir)
  await writeLabsScript(ctx)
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
 * of the engine, and from then on no second engine can start next to it ({@link oneEngineEnv}).
 * @param {RuntimeCtx} ctx
 */
export async function updateUnit(ctx) {
  const p = linuxPaths(ctx.homedir)
  const unit = await readOrNull(ctx, p.unit)
  if (unit === null) return
  try {
    if (unit.includes(p.labsScript)) {
      // The unit runs the script by its path, so a new text needs nothing else.
      if ((await readOrNull(ctx, p.labsScript)) !== labsScript(p)) await writeLabsScript(ctx)
      const lacks = environmentLines(oneEngineEnv(p)).filter(line => !unit.includes(line))
      if (lacks.length === 0) return
      await ctx.fs.writeFile(p.unit, unit.replace(/^(?=ExecStart=)/m, `${lacks.join('\n')}\n`))
      await run(ctx, 'systemctl', ['--user', 'daemon-reload'])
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
 * dockerd args (either way it is started) + dockerd-rootless.sh env (the sandbox resolver, {@link dockerdDns},
 * {@link writeWalledDockerd} and {@link oneEngineEnv}). The data
 * folder is made first: dockerd follows the symlinks of its data root only when the folder is there, and with a symlink in
 * that path no container starts.
 */
async function dockerdLaunch(ctx, ident, dataRoot = linuxPaths(ctx.homedir).dataRoot) {
  const p = linuxPaths(ctx.homedir)
  const dns = await dockerdDns(ctx)
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  await ctx.fs.mkdir(dataRoot, { recursive: true, mode: 0o711 })
  const args = ['--data-root', realPath(dataRoot), ...dns.args]
  if ((await firewallTool(ctx)) !== 'iptables') args.push('--firewall-backend=nftables')
  const cgroupDriver = await cgroupDriverArgs(ctx, ident.uid, await runtimeDir(ctx, ident.uid))
  args.push(...cgroupDriver)
  return { dataRoot, args, cgroupDriver, env: { ...dns.env, ...oneEngineEnv(p), DOCKERD: await writeWalledDockerd(ctx) } }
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
  return (await engineProgress(ctx, mode)) === 'ended'
}

/**
 * {@link engineEnded}, and for a service whether systemd says that it is starting.
 * @param {RuntimeCtx} ctx @param {string} mode @returns {Promise<'ended' | 'starting' | 'unknown'>}
 */
async function engineProgress(ctx, mode) {
  if (mode === 'systemd') {
    const state = await run(ctx, 'systemctl', ['--user', 'show', SERVICE_NAME, '--property=SubState', '--value'])
    const now = state.code === 0 ? state.stdout.trim() : ''
    if (['failed', 'dead'].includes(now)) return 'ended'
    return ['start-pre', 'start', 'start-post'].includes(now) ? 'starting' : 'unknown'
  }
  const pid = (await readOrNull(ctx, linuxPaths(ctx.homedir).pidfile))?.trim()
  return pid !== undefined && /^\d+$/.test(pid) && !(await isOurPid(ctx, pid)) ? 'ended' : 'unknown'
}

/**
 * Wait until the engine answers; false at the limit, or as soon as it has ended for good. As long as systemd says that the service
 * is starting no try counts: nothing has failed, and only the user decides that it takes too long.
 * @param {RuntimeCtx} ctx @param {string} endpoint @param {string} mode @returns {Promise<boolean>}
 */
export async function waitForEngine(ctx, endpoint, mode) {
  const [cmd, ...base] = managedDocker(linuxPaths(ctx.homedir))
  const env = engineEnv(ctx, endpoint)
  const tell = sayChanges(ctx)
  let [told, since] = [false, 0]
  for (let left = ENGINE_START_POLLS; left > 0; left--) {
    if ((await run(ctx, cmd, [...base, 'info', '--format', '{{.ServerVersion}}'], env)).code === 0) {
      if (told) tell("Kovo's Docker answers; going on")
      return true
    }
    const progress = await engineProgress(ctx, mode)
    if (progress === 'ended') {
      ctx.log(`linux runtime: the engine (${mode}) has stopped; not waiting for it any longer`)
      return false
    }
    if (progress === 'starting') {
      if (!told) since = ctx.now()
      told = true
      tell(await engineStartLine(ctx, since, false))
      left++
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
 * How far systemd is with a start or a stop of the service, and since when; null when it does neither. From its bus and not from
 * `systemctl`, whose times are for people.
 * @param {RuntimeCtx} ctx @returns {Promise<{ now: 'start' | 'stop_script' | 'engine_stop', since: number } | null>}
 */
async function serviceChange(ctx) {
  const manager = 'org.freedesktop.systemd1'
  const asked = await run(ctx, 'busctl', ['--user', 'get-property', manager, SERVICE_OBJECT, `${manager}.Unit`,
    'ActiveState', 'SubState', 'InactiveExitTimestamp', 'ActiveExitTimestamp'])
  const said = /^s "(activating|deactivating)"\ns "([^"]*)"\nt (\d+)\nt (\d+)$/.exec(asked.stdout.trim())
  if (asked.code !== 0 || said === null) return null
  if (said[1] === 'activating') return said[2].startsWith('auto-restart') ? null : { now: 'start', since: Number(said[3]) / 1_000 }
  // A service that never got as far as active has only the first time of this run.
  return { now: said[2] === 'stop' ? 'stop_script' : 'engine_stop', since: Math.max(Number(said[3]), Number(said[4])) / 1_000 }
}

/** {@link askEngine} for the service's engine. @param {RuntimeCtx} ctx */
const askServiceEngine = async ctx => askEngine(ctx, await runtimeDir(ctx, (await identity(ctx)).uid))
/** @param {RuntimeCtx} ctx */
const serviceAnswers = async ctx => (await askServiceEngine(ctx)) !== null

/**
 * One line about the start of the service that goes on ({@link startLine}).
 * @param {RuntimeCtx} ctx @param {number} since when this command began to wait, for a systemd that does not say when the start began
 * @param {boolean} answers does Docker answer?
 */
async function engineStartLine(ctx, since, answers) {
  const change = await serviceChange(ctx)
  return startLine({
    what: "Kovo's Docker to start",
    since: change?.now === 'start' ? change.since : since,
    doing: answers ? 'it starts the labs again that ran when it stopped' : 'Docker does not answer yet',
    usualMs: ENGINE_START_POLLS * ENGINE_START_POLL_MS,
    force: END_ENGINE,
  }, ctx.now())
}

/**
 * One line about the stop of the service that goes on ({@link stopLine}).
 * @param {RuntimeCtx} ctx @param {number} since when this command began to wait, for a systemd that does not say when the stop began
 */
async function engineStopLine(ctx, since) {
  const stop = (await serviceChange(ctx)) ?? { now: 'stop_script', since }
  const about = { what: "Kovo's Docker to stop", since: stop.since, force: END_ENGINE }
  if (stop.now === 'engine_stop') return stopLine({ ...about, doing: STOPS_REST, times: await writtenStopTimes(ctx) }, ctx.now())
  const docker = await askServiceEngine(ctx)
  if (docker === null) {
    const doing = `${STOPS_LABS}, but Docker does not answer`
    return stopLine({ ...about, doing, times: await writtenStopTimes(ctx) }, ctx.now())
  }
  return stopLine({ ...about, doing: `${STOPS_LABS}${stillRunning(docker.labs)}`, times: docker.times }, ctx.now())
}

/**
 * {@link engineStopLine} or {@link engineStartLine} for a command that waits for the one that works on the engine: null in the first
 * minute, because most stops and starts are over in seconds.
 * @param {RuntimeCtx} ctx @returns {Promise<string | null>}
 */
export async function longEngineWait(ctx) {
  const change = await serviceChange(ctx)
  if (change === null || ctx.now() - change.since < ENGINE_STOP_TIMEOUT_MS) return null
  if (change.now !== 'start') return engineStopLine(ctx, change.since)
  return engineStartLine(ctx, change.since, await serviceAnswers(ctx))
}

/**
 * Wait until the service is done with its start, also with the labs it starts again: for what stops them, or asks which of them run.
 * systemd does not run the stop script of a service that still starts, so a stop would end those labs all at once.
 * @param {RuntimeCtx} ctx
 */
export async function endBegunStart(ctx) {
  const tell = sayChanges(ctx)
  let [waited, since] = [false, 0]
  while ((await serviceState(ctx)) === 'starting') {
    if (!waited) since = ctx.now()
    waited = true
    tell(await engineStartLine(ctx, since, await serviceAnswers(ctx)))
    await ctx.sleep(ENGINE_START_POLL_MS)
  }
  if (waited) tell("Kovo's Docker is done with its start; going on")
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
 * waiting, the stop goes on, and the same command waits for it again. A service that still starts gets done with that first
 * ({@link endBegunStart}). `disable` turns it off before it stops, so after a wait that was interrupted {@link restartEngine} turns
 * it on again.
 * @param {RuntimeCtx} ctx @param {'stop' | 'disable'} how `disable`: also for later starts of the computer
 * @returns {Promise<{ kind: 'stopped' } | { kind: 'failed', running: boolean, reason: string }>} `running`: the engine still runs,
 *   or was stopping when systemd was last able to say
 */
export async function stopService(ctx, how) {
  await endBegunStart(ctx)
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

/** Is `pid` our dockerd-rootless (its cmdline names Kovo's runtime dir)? Guards against a recycled pid. */
export async function isOurPid(ctx, pid) {
  const cmdline = await commandLineOrNull(ctx, pid)
  return cmdline !== null && isKovoEngine(linuxPaths(ctx.homedir), cmdline)
}
