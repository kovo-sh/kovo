// How files get into Kovo's WSL distro, which sees no drive of Windows (`windows-folders.mjs`): through the standard input of `wsl`.
// They lie there at the path the drive would give them (`/mnt/c/Users/...`), on the distro's own disk, so the paths that Docker has
// written on Kovo's containers stay right. In the distro of an older Kovo, which still has the drives, they are there already, and
// writing them would write into the real folder: nothing is written then.
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { repoTar } from '../lab-repo-copy.mjs'
import { toWslPath } from './windows-engine.mjs'
import { DISTRO, run } from './windows-host.mjs'

/**
 * @typedef {import('./windows-host.mjs').ExecResult} ExecResult
 * @typedef {Pick<import('./windows-host.mjs').RuntimeCtx, 'exec'>} Exec
 * @typedef {import('../feed-input.mjs').Feed} Feed
 */

/** What the scripts below print when the distro still has the drive. */
const ATTACHED = 'KOVO_DRIVE_ATTACHED'
const ENDS_WHERE_ATTACHED = `if mountpoint -q "$1"; then cat >/dev/null; echo ${ATTACHED}; exit 0; fi`

/** Put the files `$3...` into the folder `$2`, each in one step: a command may read them now. One that the archive does not have goes. */
const GIVE_FILES = `set -e; umask 077; ${ENDS_WHERE_ATTACHED}; to=$2; shift 2; new=$to/.given.$$; mkdir -p "$new"; `
  + 'trap \'rm -rf "$new"\' EXIT; tar -xf - -C "$new"; '
  + 'for f; do if [ -e "$new/$f" ]; then mkdir -p "$(dirname "$to/$f")"; mv -f "$new/$f" "$to/$f"; else rm -f "$to/$f"; fi; done'

/** Make the folder `$2` what the archive has. */
const GIVE_FOLDER = `set -e; umask 077; ${ENDS_WHERE_ATTACHED}; rm -rf "$2"; mkdir -p "$2"; tar -xf - -C "$2"`

/** Where the distro would have the drive of a path, by {@link toWslPath}. @param {string} path */
const driveOf = path => /^\/mnt\/[a-z](?=\/)/.exec(path)?.[0] ?? path

const asRoot = argv => ['-d', DISTRO, '-u', 'root', '--exec', ...argv]

/** Run `argv` as root in the distro. @param {Exec} ctx @param {string[]} argv @returns {Promise<ExecResult>} */
export const runInDistro = (ctx, argv) => run(ctx, 'wsl', asRoot(argv))

const archive = (folder, files) => repoTar(folder, files, { prefix: '.', uid: 0, gid: 0 })

/** What the distro has of this process: a digest of each file, '' for one that is gone, by the path there. @type {Map<string, string>} */
const given = new Map()

/** A new distro has nothing yet. */
export const forgetGiven = () => given.clear()

/**
 * Give the distro some files of a folder, unless it has them as they are.
 * @param {Exec} ctx @param {string} folder on this computer @param {string[]} names every file it may have, by its path in the folder
 *   with `/`: one that is not here goes there too
 * @returns {Promise<ExecResult | null>} the command that failed; null when the distro has the files
 */
export async function giveFiles(ctx, folder, names) {
  const to = toWslPath(folder)
  const now = names.map(name => {
    const file = join(folder, ...name.split('/'))
    const isHere = statSync(file, { throwIfNoEntry: false })?.isFile() === true
    return { name, path: `${to}/${name}`, digest: isHere ? createHash('sha256').update(readFileSync(file)).digest('hex') : '' }
  })
  if (now.every(({ path, digest }) => given.get(path) === digest)) return null
  const input = archive(folder, now.filter(({ digest }) => digest !== '').map(({ name }) => name))
  const result = await run(ctx, 'wsl', asRoot(['sh', '-c', GIVE_FILES, 'sh', driveOf(to), to, ...names]), { input })
  if (result.code !== 0) return result
  // A distro that reads the files themselves has got none.
  if (!result.stdout.includes(ATTACHED)) for (const { path, digest } of now) given.set(path, digest)
  return null
}

/**
 * Remove files from the distro that {@link giveFiles} gave it in this process; without one it runs nothing.
 * @param {Exec} ctx @param {string[]} files on this computer @returns {Promise<ExecResult | null>} the command that failed
 */
export async function takeFiles(ctx, files) {
  const there = files.map(toWslPath).filter(path => given.has(path))
  if (there.length === 0) return null
  const taken = await runInDistro(ctx, ['rm', '-f', ...there])
  if (taken.code !== 0) return taken
  for (const path of there) given.delete(path)
  return null
}

/** Give the distro a folder of small files. @param {Exec} ctx @param {string} folder on this computer @returns {Promise<ExecResult>} */
export function giveFolder(ctx, folder) {
  const files = readdirSync(folder, { recursive: true, withFileTypes: true }).filter(entry => entry.isFile())
    .map(entry => join(entry.parentPath, entry.name).slice(folder.length + 1).replaceAll('\\', '/')).sort()
  const to = toWslPath(folder)
  return run(ctx, 'wsl', asRoot(['sh', '-c', GIVE_FOLDER, 'sh', driveOf(to), to]), { input: archive(folder, files) })
}

/** Remove what {@link giveFolder} gave. @param {Exec} ctx @param {string} folder on this computer @returns {Promise<ExecResult>} */
export const takeFolder = (ctx, folder) => runInDistro(ctx, ['rm', '-rf', toWslPath(folder)])

/**
 * Run `argv` as root in the distro with a file of this computer, or what a program of this computer prints, as its input. It is not
 * written down on the way.
 * @param {Exec} ctx @param {Feed} feed @param {string[]} argv @param {(piece: Buffer) => void} onFed gets every piece on its way
 */
export const feedDistro = (ctx, feed, argv, onFed) => run(ctx, 'wsl', asRoot(argv), { feed, onFed })
