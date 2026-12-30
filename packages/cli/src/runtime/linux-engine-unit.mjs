// The systemd unit of Kovo's rootless dockerd on Linux, its folders, and what dockerd is started with (`linux-engine.mjs` starts it).
import { dirname, join } from 'node:path'
import { labWallScript, walledDockerd } from './lab-wall.mjs'
import { dockerdDns } from './linux-dns.mjs'
import { writeLabsScript } from './linux-engine-stop.mjs'
import {
  commandPath, identity, LAB_SLICE, linuxPaths, oneEngineEnv, readOrNull, realPath, run, runtimeDir, shQuote,
} from './linux-host.mjs'
import { LAB_SLICE_UNIT, labsScript } from './linux-lab-shutdown.mjs'
import { writeLeftScript } from './linux-left-containers.mjs'
import { firewallTool } from './linux-root-fixes.mjs'
import { cgroupDriverArgs } from './linux-session.mjs'

/** @typedef {import('./linux-host.mjs').RuntimeCtx} RuntimeCtx */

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

/**
 * The lines of a unit that end the containers of an engine that ended hard. The service does that itself, when it stops or dies. At
 * its start there can still be some, of a service without these lines or of an engine in the background.
 * @param {ReturnType<typeof linuxPaths>} paths @returns {string[]}
 */
const leftContainersLines = ({ leftScript }) => ['ExecStartPre', 'ExecStopPost'].map(when => `${when}=-${systemdQuote(leftScript)}`)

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
    ...leftContainersLines(paths),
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
export async function makeUnitFolders(ctx) {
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
      if (error?.code !== 'ENOTEMPTY' && error?.code !== 'EEXIST')
        ctx.log(`linux runtime: could not remove ${folder}: ${error?.message ?? error}`)
      return removed
    }
  }
  await ctx.fs.rm(unitFoldersMade, { recursive: true, force: true })
  return removed
}

/** Write the unit of this launch, with what it needs to stop the labs in order, and make the user manager read it. */
export async function writeUnit(ctx, launch) {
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
 * of the engine, and from then on no second engine can start next to it ({@link oneEngineEnv}), and what an engine that ended hard
 * leaves running is ended ({@link leftContainersLines}).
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
      await writeLeftScript(ctx)
      const lacks = [...environmentLines(oneEngineEnv(p)), ...leftContainersLines(p)].filter(line => !unit.includes(line))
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

/**
 * dockerd args (either way it is started) + dockerd-rootless.sh env (the sandbox resolver, {@link dockerdDns},
 * {@link writeWalledDockerd} and {@link oneEngineEnv}). The data
 * folder is made first: dockerd follows the symlinks of its data root only when the folder is there, and with a symlink in
 * that path no container starts.
 */
export async function dockerdLaunch(ctx, ident, dataRoot = linuxPaths(ctx.homedir).dataRoot) {
  const p = linuxPaths(ctx.homedir)
  const dns = await dockerdDns(ctx)
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  await ctx.fs.mkdir(dataRoot, { recursive: true, mode: 0o711 })
  await writeLeftScript(ctx)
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
