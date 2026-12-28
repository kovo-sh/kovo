// @ts-check
// One folder is one app, whatever path leads to it: `/home/u/app` and `/var/home/u/app` are the same folder on Fedora Silverblue.
// Kovo names a lab, its job and its files after the path of the app, so it keeps the path it knew the folder by first: every path
// a command gets is turned into that one here, before anything is looked up by it.
import { existsSync, realpathSync, statSync } from 'node:fs'
import { labProjectName } from './lab-engine.mjs'
import { rememberedLabFolders } from './lab-folders.mjs'
import { labRoots, recordPath } from './lab-record.mjs'

/** @typedef {{ real: string, id: string | null }} Folder `id`: device and file number; null where the file system has none */

/** The folder a path leads to; null when it leads to none that Kovo can see. @param {string} path @returns {Folder | null} */
function folderAt(path) {
  try {
    const real = realpathSync.native(path)
    const { dev, ino } = statSync(real, { bigint: true })
    return { real, id: ino === 0n ? null : `${dev}:${ino}` }
  } catch (error) {
    if (typeof (/** @type {any} */ (error)?.code) === 'string') return null
    throw error
  }
}

/** A container can mount one folder at two paths, with no link between them: then only the ids are equal. @param {Folder} a @param {Folder} b */
const isSame = (a, b) => a.real === b.real || (a.id !== null && a.id === b.id)

/** The app folders in setup's state, the chosen one first. @param {import('./setup-state.mjs').SetupState} state @returns {string[]} */
export const appFolders = ({ app, labBoots = {}, leftLabs = [] }) =>
  [...(app === null || app.kind === 'url' ? [] : [app.path]), ...Object.keys(labBoots), ...leftLabs]

/** The app folders of the labs in `<kovoHome>/labs/`. @param {string} home @returns {string[]} */
function labFolders(home) {
  // A record has the path the sandbox sees, which is another one where the sandbox has a copy.
  const recorded = labRoots(home).filter(({ project, root }) => labProjectName(root) === project)
  return [...rememberedLabFolders(home).map(({ repo }) => repo), ...recorded.map(({ root }) => root)]
}

/**
 * The path Kovo knows the folder at `path` by; `path` itself when that is one of them, or when Kovo does not know the folder.
 * An older Kovo could make two apps of one folder: each keeps its own path, and so its lab.
 * @param {string} home @param {string[]} apps {@link appFolders}, or none where only a booted lab counts
 * @param {string} path absolute @returns {string}
 */
export function knownFolder(home, apps, path) {
  if (apps.includes(path) || existsSync(recordPath(home, labProjectName(path)))) return path
  const known = [...apps, ...labFolders(home)]
  if (known.includes(path)) return path
  const folder = folderAt(path)
  if (folder === null) return path
  return known.find(other => {
    const at = folderAt(other)
    return at !== null && isSame(folder, at)
  }) ?? path
}
