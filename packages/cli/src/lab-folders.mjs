// What Kovo remembers per lab beside its record, in `<kovoHome>/labs/`:
//   <project>.folder           the app folder whose `.kovo/` Kovo wrote lab files into (a `.env` with the lab's secrets). It
//                              outlives the lab, its record and a plain uninstall: only a purge deletes the list, with
//                              all of `<kovoHome>`, once it has read which folders to name
//   <project>.stopped-by-down  `kovo down` stopped this running lab; the next start of Kovo brings it back. It holds the app
//                              folder, or nothing when Kovo does not know it
//   <project>.kept-by-uninstall  a plain `kovo uninstall` stopped this lab and kept it; setup restores it once its app is
//                              chosen again. It holds when the lab last booted, or nothing when Kovo does not know that:
//                              setup's own state is reset by then. It goes once a restore ended ready, or when a boot
//                              replaces the lab
import { existsSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { readLabRecord } from './lab-record.mjs'

const FOLDER = '.folder'
const STOPPED = '.stopped-by-down'
const KEPT = '.kept-by-uninstall'

/** @param {string} home @param {string} name */
const file = (home, name) => join(home, 'labs', name)

/** The labs that have a file with this ending: project and content. @param {string} home @param {string} ending */
function marked(home, ending) {
  if (!existsSync(join(home, 'labs'))) return []
  return readdirSync(join(home, 'labs'))
    .filter(name => name.endsWith(ending))
    .sort()
    .map(name => ({ project: name.slice(0, -ending.length), repo: readFileSync(file(home, name), 'utf8') }))
}

/** Call before the first write to the `.kovo/` of `repo`. @param {string} home @param {string} project @param {string} repo */
export function rememberLabFolder(home, project, repo) {
  const path = file(home, `${project}${FOLDER}`)
  if (!existsSync(path)) writeFileDurable(path, repo, 0o600)
}

/** The app folders Kovo wrote lab files into. @param {string} home @returns {{ project: string, repo: string }[]} */
export const rememberedLabFolders = home => marked(home, FOLDER)

/**
 * After an uninstall: forget the folders the user has deleted from an app that is still there. The others stay on the list, so
 * that a later purge names them. @param {string} home
 */
export function forgetLabFolders(home) {
  for (const { project, repo } of rememberedLabFolders(home))
    if (existsSync(repo) && !existsSync(join(repo, '.kovo'))) rmSync(file(home, `${project}${FOLDER}`), { force: true })
}

/** @param {string} home @param {string} project @param {string | null} repo */
export const markStoppedByDown = (home, project, repo) => writeFileDurable(file(home, `${project}${STOPPED}`), repo ?? '', 0o600)

/** The lab starts again, or the user moved on from it. @param {string} home @param {string} project */
export const clearStoppedByDown = (home, project) => rmSync(file(home, `${project}${STOPPED}`), { force: true })

/** Is there a record that says how to start this lab again? @param {string} home @param {string} project */
export function isRestorable(home, project) {
  const record = readLabRecord(home, project)
  return record !== null && record.restore !== null && record.origin !== ''
}

/**
 * A plain uninstall keeps this lab. The start of a later install brings back none: the user has not chosen the app yet.
 * @param {string} home @param {string} project @param {string | null} bootedAt when it last booted
 */
export function markKeptByUninstall(home, project, bootedAt) {
  writeFileDurable(file(home, `${project}${KEPT}`), bootedAt ?? '', 0o600)
  rmSync(file(home, `${project}${STOPPED}`), { force: true })
}

/** The kept lab runs again, or a boot replaces it. @param {string} home @param {string} project */
export const clearKeptByUninstall = (home, project) => rmSync(file(home, `${project}${KEPT}`), { force: true })

/** A plain uninstall kept this lab, and Kovo can restore it. @param {string} home @param {string} project */
export const isKeptByUninstall = (home, project) => existsSync(file(home, `${project}${KEPT}`)) && isRestorable(home, project)

/** When a lab that a plain uninstall kept last booted; null when nothing says so. @param {string} home @param {string} project */
export const keptLabBootedAt = (home, project) =>
  (isKeptByUninstall(home, project) && readFileSync(file(home, `${project}${KEPT}`), 'utf8')) || null

/**
 * The labs `kovo down` stopped that Kovo can bring back: one that `kovo lab down` removed since has no record any more.
 * @param {string} home @returns {{ project: string, repo: string }[]}
 */
export const labsToBringBack = home =>
  marked(home, STOPPED).filter(({ project, repo }) => repo !== '' && isRestorable(home, project))
