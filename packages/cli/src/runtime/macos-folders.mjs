// Kovo's Colima VM shares no folders with the Mac: Docker and its data are inside, and an app gets in as a copy
// (`../lab-vm.mjs`). Colima's own default is to share the home folder, writable (`environment/vm/lima/yaml.go`, v0.10.3), so every
// new VM is told otherwise. A VM of an older Kovo keeps the default until {@link closeVm} starts it anew.
import { join } from 'node:path'
import { asCommand } from './lab-wall.mjs'
import { COLIMA_PROFILE, firstLine, kovoEnv, run } from './macos-host.mjs'
import { restartVm } from './macos-vm.mjs'

/**
 * @typedef {import('./macos-host.mjs').MacPaths} MacPaths
 * @typedef {import('./macos-host.mjs').RuntimeCtx} RuntimeCtx
 * @typedef {{ kind: 'none' } | { kind: 'shared', folders: string[] } | { kind: 'unknown', reason: string }} SharedFolders
 *   `folders`: where the VM sees them
 */

/** Flags of `colima start`. Colima writes them down for the profile, so every later start of it shares no folder either. */
export const NO_FOLDERS = Object.freeze(['--mount', 'none'])

/** How Lima shares a folder with a VM: with Apple's virtualization, with QEMU, or over ssh. */
const SHARES = new Set(['virtiofs', '9p', 'fuse.sshfs'])
/** Apple's Rosetta, which Lima hands in the same way. It is a program of macOS, no folder of the user's. */
const ROSETTA = 'vz-rosetta'

const inVm = (ctx, paths, command) =>
  run(ctx, paths.colima, ['ssh', '--profile', COLIMA_PROFILE, '--', ...command], { env: kovoEnv(ctx, paths) })

/**
 * The folders of the Mac that the running VM sees, by the list of its own Linux (proc_pid_mounts(5)).
 * @param {RuntimeCtx} ctx @param {MacPaths} paths @returns {Promise<SharedFolders>}
 */
export async function foldersOfVm(ctx, paths) {
  const listed = await inVm(ctx, paths, ['cat', '/proc/mounts'])
  if (listed.code !== 0) return { kind: 'unknown', reason: firstLine(listed.stderr) || `exit ${listed.code}` }
  const folders = listed.stdout.split('\n').map(line => line.split(' '))
    .filter(([source, , type]) => SHARES.has(type) && source !== ROSETTA)
    .map(([, target]) => target.replace(/\\([0-7]{3})/g, (_, octal) => String.fromCharCode(Number.parseInt(octal, 8))))
  return folders.length === 0 ? { kind: 'none' } : { kind: 'shared', folders }
}

/**
 * Whether the next start of the VM would share folders, by what Colima wrote down for the profile: `mounts: null` for
 * {@link NO_FOLDERS}, else a list, where an empty one stands for the home folder (`util/yamlutil/yaml.go`, `config/config.go`). It
 * asks no program. False without a VM.
 * @param {RuntimeCtx} ctx @param {MacPaths} paths @returns {Promise<boolean>}
 */
export async function setToShare(ctx, paths) {
  try {
    return !/^mounts: null$/m.test(await ctx.fs.readFile(join(paths.colimaProfileDir, 'colima.yaml'), 'utf8'))
  } catch (error) {
    if (error?.code === 'ENOENT') return false
    throw error
  }
}

/**
 * The first start wrote the shared folders into the VM's fstab, and nothing removes the lines when the folders are gone: the VM
 * would try to mount them at every start.
 */
const FORGET_MOUNTS = String.raw`sed -i -E '/[[:space:]](virtiofs|9p|sshfs)[[:space:]].*comment=cloudconfig/d' /etc/fstab`

/**
 * Start the VM anew, without the folders. Its disks stay, and with them everything in Docker.
 * @template {{ kind: string }} E
 * @param {RuntimeCtx} ctx @param {MacPaths} paths @param {() => Promise<E | { kind: 'silent', reason: string }>} ask as for `startVm`
 */
export async function closeVm(ctx, paths, ask) {
  const forgot = await inVm(ctx, paths, ['sudo', 'sh', '-c', asCommand(FORGET_MOUNTS)])
  // Without it the VM starts too, and only tries in vain to mount them.
  if (forgot.code !== 0) ctx.log(`[runtime/macos] the VM keeps the shared folders in its fstab: ${firstLine(forgot.stderr)}`)
  return restartVm(ctx, paths, ['start', '--profile', COLIMA_PROFILE, ...NO_FOLDERS], ask)
}
