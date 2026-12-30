// @ts-check
// What an uninstall without `--purge` leaves on this computer's disk: how much, where, and what deletes it once Kovo is gone. It is
// looked at before anything stops, because the person at the terminal can still say that the data should go too.
//
//   Linux     the folder, with the disk of the Kovo VM in it, or the data of Kovo's own Docker, whose files belong to the users of
//             containers: only a user namespace like its engine's, or root, can delete them
//   macOS     the folder, and the files of the Kovo VM in `~/.colima`
//   Windows   the folder, with the disk of the WSL distro in it, which Windows also has on its list of distros
//
// What is in a Docker of the user's own is counted there, not here (`uninstall-docker.mjs`).
import { existsSync, lstatSync, realpathSync } from 'node:fs'
import * as fsp from 'node:fs/promises'
import { join } from 'node:path'
import { engineHost } from './doctor-scan-checks.mjs'
import { removeDataCommand, sideDataFolders } from './runtime/linux-engine-data.mjs'
import { linuxPaths } from './runtime/linux.mjs'
import { macPaths } from './runtime/macos.mjs'
import { isKovosMachine, machineFiles } from './runtime/macos-vm-files.mjs'
import { DISTRO } from './runtime/windows.mjs'
import { stackPaths } from './stack.mjs'
import { sizeText } from './uninstall-docker.mjs'
import { keepsSandbox, purgeTarget } from './uninstall.mjs'
import { printedCommand } from './user-command.mjs'

/**
 * @typedef {{ places: string[], bytes: number, isAll: boolean, remove: string[], inDocker: boolean }} Stays
 *   `places`: in words; `isAll`: false when a folder could not be read, so there is more; `remove`: the commands that delete it, in order;
 *   `inDocker`: Kovo ran in a Docker of the user's own, which holds more
 */

/**
 * What `path` takes on the disk, without what is in `gone`. A sparse disk file counts as what it takes, a file with several names once.
 * @param {string} path @param {Set<string>} gone
 */
async function spaceOf(path, gone) {
  let bytes = 0
  let isAll = true
  const seen = new Set()
  const open = [path]
  for (let at = open.pop(); at !== undefined; at = open.pop()) {
    if (gone.has(at)) continue
    try {
      const file = await fsp.lstat(at)
      const id = `${file.dev}:${file.ino}`
      if (file.nlink > 1 && !file.isDirectory() && seen.has(id)) continue
      seen.add(id)
      bytes += file.blocks * 512
      if (file.isDirectory()) for (const name of await fsp.readdir(at)) open.push(join(at, name))
    } catch (error) {
      // Gone meanwhile: Kovo still runs. Anything else is there, and not to be read.
      if (/** @type {any} */ (error)?.code !== 'ENOENT') isAll = false
    }
  }
  return { bytes, isAll }
}

/** The files of Kovo's sandbox outside its folder. @param {any} ctx @returns {Promise<string[]>} */
async function outsideFiles(ctx) {
  if (ctx.platform !== 'darwin') return []
  const paths = macPaths({ homedir: () => ctx.homedir, env: ctx.env })
  if (!(await isKovosMachine({ fs: fsp }, paths))) return []
  return machineFiles(paths).filter(path => existsSync(path))
}

/** What has to be deleted before the folder can be. @param {any} ctx @returns {Promise<string[]>} */
async function removeFirst(ctx) {
  if (ctx.platform === 'win32')
    return existsSync(join(ctx.homedir, '.kovo', 'wsl', 'ext4.vhdx')) ? [printedCommand('wsl', ['--unregister', DISTRO], ctx)] : []
  if (ctx.platform !== 'linux') return []
  const { root, dataRoot } = linuxPaths(ctx.homedir)
  const host = engineHost(ctx)
  return existsSync(dataRoot) || (await sideDataFolders(host)).length > 0 ? [await removeDataCommand(host, root)] : []
}

/** @param {any} ctx @param {string[]} paths at least one */
const removeCommand = (ctx, paths) => (ctx.platform === 'win32'
  ? paths.map(path => printedCommand('Remove-Item', ['-Recurse', '-Force', path], ctx))
  : [printedCommand('rm', ['-rf', ...paths], ctx)])

/**
 * @param {any} ctx CLI context @param {string} home Kovo's folder
 * @returns {Promise<Stays | null>} null: nothing stays that Kovo could name as its own
 */
export async function dataThatStays(ctx, home) {
  const isRefused = path => existsSync(path) && purgeTarget(path, ctx.homedir, ctx.platform).kind === 'refused'
  // A folder that is, or holds, the home folder: `--purge` refuses it too, and no command here names it.
  if (isRefused(home)) return null
  const own = join(ctx.homedir, '.kovo')
  const keepsRuntime = await keepsSandbox(ctx)
  const inDocker = !keepsRuntime && existsSync(stackPaths(home).compose)
  const folders = [...new Set([home, ...(keepsRuntime ? [own] : [])])]
    .filter(path => existsSync(path) && !isRefused(path))
    .flatMap(path => (lstatSync(path).isSymbolicLink() ? [realpathSync(path), path] : [path]))
  const outside = await outsideFiles(ctx)
  const paths = [...folders, ...outside]
  if (paths.length === 0) return null
  const program = path => ['cli', 'bin', join('runtime', keepsRuntime ? 'node' : '')].map(name => join(path, name))
  const gone = new Set(folders.flatMap(program))
  const sizes = await Promise.all(paths.map(path => spaceOf(path, gone)))
  return {
    places: [...folders, ...(outside.length === 0 ? [] : [`${join(ctx.homedir, '.colima')} (the Kovo VM)`])],
    bytes: sizes.reduce((sum, { bytes }) => sum + bytes, 0),
    isAll: sizes.every(size => size.isAll),
    remove: [...(await removeFirst(ctx)), ...removeCommand(ctx, paths)],
    inDocker,
  }
}

/** How much stays and where, and how to delete it once Kovo is gone. @param {Stays} stays */
export function staysText({ places, bytes, isAll, remove }) {
  const commands = remove.map(command => `\`${command}\``).join(', then ')
  const size = `${isAll ? '' : 'at least '}${sizeText(bytes)}`
  return `What stays in ${places.join(' and ')} takes ${size}. To delete it later without Kovo: ${commands}.`
}
