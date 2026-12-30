// What Kovo remembers per lab beside its record, in `<kovoHome>/labs/`:
//   <project>.folder           the app folder whose `.kovo/` Kovo wrote lab files into (a `.env` with the lab's secrets). It
//                              outlives the lab, its record and a plain uninstall: only a purge deletes the list, with
//                              all of `<kovoHome>`, once it has read which folders to name
//   <project>.stopped-by-down  `kovo down` stopped this running lab; the next start of Kovo brings it back. It holds the app
//                              folder, or nothing when Kovo does not know it
//   <project>.stopped-by-user  `kovo lab stop` stopped this lab: Kovo brings it back only once somebody asks for it. It goes when
//                              `kovo lab boot` or another start begins, or when the lab is removed
//   <project>.kept-by-uninstall  a plain `kovo uninstall` stopped this lab and kept it; setup restores it once its app is
//                              chosen again. It holds when the lab last booted, or nothing when Kovo does not know that:
//                              setup's own state is reset by then. It goes once a restore ended ready, or when a boot
//                              replaces the lab
//   <project>.started-in     which folder and lab file the lab was last started with: the path of the folder can lead to another one
//                              later. With it the links on that path. A lab that an older Kovo started has none, or one without the
//                              lab file, the real path or the links, until its next start
//   <project>.restarts       the restart policies that a stop took from the lab's containers, by container; its next start puts them back
//   <project>.swaps          the same for the swap limits of those that have a memory limit
import { existsSync, lstatSync, readdirSync, readFileSync, readlinkSync, rmSync, statSync } from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { readLabRecord, writeLabRecord } from './lab-record.mjs'
import { canonicalPath, linksOn, pathWithin } from './path-containment.mjs'

const FOLDER = '.folder'
const STOPPED = '.stopped-by-down'
const STOPPED_BY_USER = '.stopped-by-user'
const KEPT = '.kept-by-uninstall'
const STARTED_IN = '.started-in'
const RESTARTS = '.restarts'
const SWAPS = '.swaps'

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

/**
 * The one rule for where a lab file may be: under the `.kovo/` of its app, as its path reads, `..` resolved. A link counts where it is,
 * not where it leads. A boot refuses any other place, and Kovo remembers no file there.
 * @param {string} repo @param {string} composeFile absolute, or relative to `repo`
 * @returns {string | null} relative to `repo`, `/`-separated; null when a boot refuses the place
 */
export function labFilePlace(repo, composeFile) {
  const rel = relative(resolve(repo), resolve(repo, composeFile))
  return rel.startsWith(`.kovo${sep}`) ? rel.split(sep).join('/') : null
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

/** Call before the stop, so that nothing brings back a lab whose stop ended halfway. @param {string} home @param {string} project */
export function markStoppedByUser(home, project) {
  writeFileDurable(file(home, `${project}${STOPPED_BY_USER}`), '', 0o600)
  clearStoppedByDown(home, project)
}

/** Somebody asked for the lab again. @param {string} home @param {string} project */
export const clearStoppedByUser = (home, project) => rmSync(file(home, `${project}${STOPPED_BY_USER}`), { force: true })

/** Did `kovo lab stop` stop this lab, and nobody start it since? @param {string} home @param {string} project */
export const isStoppedByUser = (home, project) => existsSync(file(home, `${project}${STOPPED_BY_USER}`))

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

/**
 * What tells a folder from another one that has its path later: its file number, and when it was made, because a number is given out
 * again. No device number: the computer can give a disk another one at each start. On a Mac the time does not count: it moves when
 * somebody sets an older change time. @typedef {{ file: string | null, born: string | null }} FolderMark `null`: the system does not say
 */

/** @param {string} repo @returns {FolderMark | 'gone' | 'unreadable'} */
function folderMark(repo) {
  let at
  try {
    at = statSync(repo, { bigint: true, throwIfNoEntry: false })
  } catch (error) {
    if (typeof error?.code === 'string') return 'unreadable'
    throw error
  }
  if (at === undefined) return 'gone'
  // A system that knows no such time gives none, or that of the last change.
  const isKnown = process.platform !== 'darwin' && at.birthtimeNs !== 0n && at.birthtimeNs !== at.ctimeNs
  return { file: at.ino === 0n ? null : String(at.ino), born: isKnown ? String(at.birthtimeNs) : null }
}

/**
 * The lab starts with the folder that is at `repo` now. @param {string} home @param {string} project @param {string} repo
 * @param {string | null} labFile relative to it; null when Kovo does not know it
 */
export function recordStart(home, project, repo, labFile) {
  const mark = folderMark(repo)
  if (typeof mark === 'string') return
  const started = { ...mark, real: leadsTo(repo), links: linksOn(resolve(repo)), labFile }
  writeFileDurable(file(home, `${project}${STARTED_IN}`), JSON.stringify(started), 0o600)
}

/**
 * What the last start wrote down; nothing of it from an older Kovo. @param {string} home @param {string} project
 * @returns {Partial<FolderMark> & { real?: string | null, links?: { at: string, to: string }[], labFile?: string | null }}
 */
function startedIn(home, project) {
  const path = file(home, `${project}${STARTED_IN}`)
  return existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {}
}

/** Where a path leads with every link followed; null when the system does not say. @param {string} path @returns {string | null} */
function leadsTo(path) {
  const at = canonicalPath(path)
  if (at.kind === 'resolved') return at.path
  return at.reason === 'dangling symlink' ? resolve(dirname(at.path), readlinkSync(at.path)) : null
}

/** @param {string} a @param {string} b both with every link followed */
const isSamePath = (a, b) => pathWithin(a, b, process.platform) && pathWithin(b, a, process.platform)

/**
 * Where the path of a lab leads now, beside where it led at the last start. `now`, `then`: real paths.
 * @typedef {{ kind: 'elsewhere', then: string, now: string }} LedElsewhere
 * @typedef {{ kind: 'back', then: string, now: string }} FolderBack it led elsewhere at the last start, and leads to `now` through no link
 *   that was not there then: the lab may have been started with the folder of another app, and the user has to say whose it is
 * @typedef {{ kind: 'unclear', now: string }} FolderUnclear the last start did not write down where it led, and nothing shows that it led
 *   to `now`: the user has to say so
 * @typedef {{ kind: 'same' } | LedElsewhere | FolderBack | FolderUnclear} FolderNow `same`: also a lab that nobody started, and a
 *   folder that was made anew at the same real path ({@link hasOtherFolder})
 */

/** @param {string} home @param {string} project @param {string} repo @returns {FolderNow} */
export function folderNow(home, project, repo) {
  const now = leadsTo(repo)
  if (now === null || !wasStarted(home, project)) return { kind: 'same' }
  const then = startedIn(home, project).real ?? null
  if (then !== null) {
    if (isSamePath(then, now)) return { kind: 'same' }
    return { kind: isBack(home, project, repo, then) ? 'back' : 'elsewhere', then, now }
  }
  // With no folder there is nothing to start.
  return typeof folderMark(repo) === 'string' || ledThereBefore(home, project, repo) ? { kind: 'same' } : { kind: 'unclear', now }
}

/** A link that is moved or made again has a new change time. @param {{ at: string }} link @param {bigint} since */
const isOlder = ({ at }, since) => lstatSync(at, { bigint: true }).ctimeNs < since

/**
 * Whether a folder is at the path of a lab, and every link on the way was there at the last start too, which led elsewhere.
 * @param {string} home @param {string} project @param {string} repo @param {string} then the real path of the last start
 */
function isBack(home, project, repo, then) {
  if (typeof folderMark(repo) === 'string') return false
  const links = linksOn(resolve(repo))
  const { links: before } = startedIn(home, project)
  if (before !== undefined) return links.every(({ at, to }) => before.some(link => link.at === at && link.to === to))
  const since = statSync(file(home, `${project}${STARTED_IN}`), { bigint: true }).mtimeNs
  // No link is on the way to a real path. So one that is there now came later, however old it is: with the folder it is in.
  return links.every(link => isOlder(link, since) && !pathWithin(link.at, then, process.platform))
}

/**
 * Whether the path of a lab that an older Kovo started surely led where it leads now: the folder is the one on record, and no link on the
 * way is newer than what Kovo wrote down before that start.
 * @param {string} home @param {string} project @param {string} repo
 */
function ledThereBefore(home, project, repo) {
  if (hasOtherFolder(home, project, repo)) return false
  const written = [STARTED_IN, FOLDER].map(ending => file(home, `${project}${ending}`)).find(path => existsSync(path))
  const since = written === undefined ? null : statSync(written, { bigint: true }).mtimeNs
  const mark = folderMark(repo)
  if (typeof mark !== 'string' && mark.born !== null && since !== null && BigInt(mark.born) > since) return false
  return linksOn(resolve(repo)).every(link => since !== null && isOlder(link, since))
}

/**
 * Write down where the folder of a lab is that an older Kovo started, when that is certain and its lab file is there too. It starts
 * nothing.
 * @param {string} home @param {string} project @param {string} repo
 */
export function writeDownFolder(home, project, repo) {
  if (!wasStarted(home, project) || startedIn(home, project).real) return
  const labFile = startedLabFile(home, project)
  const hasLabFile = labFile !== null && existsSync(join(repo, labFile))
  if (hasLabFile && folderNow(home, project, repo).kind === 'same') acceptFolder(home, project, repo)
}

/**
 * The folder at `repo` is the one of the lab: somebody said so, or it is certain. When the last start used another folder, the containers
 * and images are from that one: a restore would start them, so only a boot starts the lab now.
 * @param {string} home @param {string} project @param {string} repo
 */
export function acceptFolder(home, project, repo) {
  if (leadsTo(repo) === null) return
  const labFile = startedLabFile(home, project)
  const record = readLabRecord(home, project)
  if (record !== null && folderNow(home, project, repo).kind === 'back') writeLabRecord(home, project, { ...record, restore: null })
  recordStart(home, project, repo, labFile)
}

/**
 * The lab file that the lab was last started with, relative to its folder; null when nobody started it, or Kovo does not know the file.
 * @param {string} home @param {string} project @returns {string | null}
 */
export function startedLabFile(home, project) {
  return startedIn(home, project).labFile ?? readLabRecord(home, project)?.restore?.composeFile ?? null
}

/** Was this lab started, and not removed since? @param {string} home @param {string} project */
export const wasStarted = (home, project) => existsSync(file(home, `${project}${STARTED_IN}`)) || readLabRecord(home, project) !== null

/**
 * Is another folder, or none, at the path of the lab since its last start?
 * @param {string} home @param {string} project @param {string} repo
 */
export function hasOtherFolder(home, project, repo) {
  const path = file(home, `${project}${STARTED_IN}`)
  if (!existsSync(path)) return false
  const now = folderMark(repo)
  if (typeof now === 'string') return now === 'gone'
  const then = /** @type {FolderMark} */ (JSON.parse(readFileSync(path, 'utf8')))
  return ['file', 'born'].some(key => then[key] !== null && now[key] !== null && then[key] !== now[key])
}

/** `kovo lab down` removed the lab's containers. @param {string} home @param {string} project */
export function forgetStart(home, project) {
  for (const ending of [STARTED_IN, RESTARTS, SWAPS, STOPPED_BY_USER]) rmSync(file(home, `${project}${ending}`), { force: true })
}

/** @param {string} path @returns {Record<string, any>} by container id */
const readHeld = path => (existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {})

/** @param {string} path @param {Record<string, string | number>} held none: they are back in place */
function writeHeld(path, held) {
  if (Object.keys(held).length === 0) rmSync(path, { force: true })
  else writeFileDurable(path, JSON.stringify(held), 0o600)
}

/** @param {string} home @param {string} project @returns {Record<string, string>} policy by container id */
export const heldRestarts = (home, project) => readHeld(file(home, `${project}${RESTARTS}`))

/** @param {string} home @param {string} project @param {Record<string, string>} policies none: they are back in place */
export const holdRestarts = (home, project, policies) => writeHeld(file(home, `${project}${RESTARTS}`), policies)

/** @param {string} home @param {string} project @returns {Record<string, number>} memory and swap in bytes by container id, -1: no limit */
export const heldSwaps = (home, project) => readHeld(file(home, `${project}${SWAPS}`))

/** @param {string} home @param {string} project @param {Record<string, number>} swaps none: they are back in place */
export const holdSwaps = (home, project, swaps) => writeHeld(file(home, `${project}${SWAPS}`), swaps)
