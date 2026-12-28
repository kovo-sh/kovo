// Where an app folder is, seen from Windows. Kovo for Windows copies the app from a drive of this computer into its own WSL
// distro; an app inside another WSL distro, or on the network, is refused when it is chosen, before setup installs anything.
import { win32 } from 'node:path'
import { printedCommand } from './user-command.mjs'

const GUIDE = 'https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install.md'
/** `\\wsl.localhost\<distro>\…`, and `\\wsl$\<distro>\…` before Windows 11. Git Bash leaves one backslash of the two. */
const WSL_SHARE = /^\\+(?:wsl\.localhost|wsl\$)\\([^\\]+)(.*)$/i
/** `\\<server>\…`; not `\\?\C:\…` or `\\.\…`, which name something on this computer. */
const NETWORK = /^\\\\[^\\?.]/

/**
 * @typedef {{ kind: 'here' } | { kind: 'wsl', distro: string, path: string } | { kind: 'network', path: string }
 *   | { kind: 'lost' }} FolderPlace
 *   `here`: on this computer, as far as the path says. `wsl`: inside the user's own distro, at `path` there. `lost`: the
 *   current folder is not known (see {@link currentPlace})
 * @typedef {{ kind: 'refused', reason: string, hint: string }} FolderRefusal
 * @typedef {{ platform: string, cwd: string }} PlaceCtx
 */

/** @type {FolderPlace} */
const HERE = Object.freeze({ kind: 'here' })

/** @param {PlaceCtx} ctx @param {string} path absolute, or relative to `ctx.cwd` @returns {FolderPlace} */
export function folderPlace(ctx, path) {
  if (ctx.platform !== 'win32') return HERE
  for (const full of [win32.normalize(path), win32.resolve(ctx.cwd, path)]) {
    const plain = full.replace(/^\\\\\?\\UNC\\/i, '\\\\')
    const wsl = WSL_SHARE.exec(plain)
    if (wsl) return { kind: 'wsl', distro: wsl[1], path: wsl[2].replaceAll('\\', '/').replace(/\/+$/, '') || '/' }
    if (NETWORK.test(plain)) return { kind: 'network', path: plain }
  }
  return HERE
}

/**
 * The place of the current folder. `kovo` is a batch file, and cmd.exe starts one in the Windows folder when the current
 * folder is a `\\server\…` path, so there the user's folder is `lost`.
 * @param {PlaceCtx & { env: Record<string, string | undefined> }} ctx @returns {FolderPlace}
 */
export function currentPlace(ctx) {
  // A copied environment is case-sensitive, and Git Bash exports SYSTEMROOT.
  const root = Object.entries(ctx.env).find(([name]) => name.toUpperCase() === 'SYSTEMROOT')?.[1]
  const lost = ctx.platform === 'win32' && root !== undefined && win32.relative(root, ctx.cwd) === ''
  return lost ? { kind: 'lost' } : folderPlace(ctx, ctx.cwd)
}

/** Why Kovo does not test an app at `place`, and what to do; null when nothing speaks against it.
 * @param {FolderPlace} place @returns {FolderRefusal | null}
 */
export function placeRefusal(place) {
  switch (place.kind) {
    case 'here':
      return null
    case 'wsl': {
      const open = printedCommand('wsl', ['-d', place.distro], { platform: 'win32' })
      return {
        kind: 'refused',
        reason: `This app is inside ${place.distro} (WSL), at ${place.path}, so Kovo has to be installed in ${place.distro}, not in Windows.`,
        hint: `Open ${place.distro} with \`${open}\` and follow the Linux part of ${GUIDE} there.`,
      }
    }
    case 'network':
      return {
        kind: 'refused',
        reason: `${place.path} is on the network, and Kovo needs the app on a drive of this computer.`,
        hint: 'Copy or clone the app to a folder on this computer, then choose that folder.',
      }
    case 'lost':
      return {
        kind: 'refused',
        reason: 'Kovo cannot see your current folder: Windows started it in the Windows folder instead, as it does when the ' +
          'current folder is inside WSL or on the network.',
        hint: 'Name the folder of the app by its full path with --app-folder.',
      }
    default:
      throw new Error(`unknown folder place: ${JSON.stringify(/** @type {never} */ (place))}`)
  }
}
