// What Kovo remembers per lab beside its record, in `<kovoHome>/labs/`:
//   <project>.folder           the app folder whose `.kovo/` Kovo wrote lab files into (a `.env` with the lab's secrets). It
//                              outlives the lab, its record and a plain uninstall: only a purge deletes the list, with
//                              all of `<kovoHome>`, once it has read which folders to name
//   <project>.stopped-by-down  `kovo down` stopped this running lab; the next start of Kovo brings it back. It holds the app
//                              folder, or nothing when Kovo does not know it
//   <project>.stopped-by-user  `kovo lab stop` stopped this lab: Kovo brings it back only once somebody asks for it. It goes when a
//                              start begins, or when the lab is removed
//   <project>.kept-by-uninstall  a plain `kovo uninstall` stopped this lab and kept it; setup restores it once its app is
//                              chosen again. It holds when the lab last booted, or nothing when Kovo does not know that:
//                              setup's own state is reset by then. It goes once a restore ended ready, or when a boot
//                              replaces the lab
//   <project>.started-in     which folder and lab file the lab was last started with: the path of the folder can lead to another one
//                              later. A lab that an older Kovo started has none, or one without the lab file or the real path, until
//                              its next start; without the real path Kovo does not start it by itself ({@link staysOff})
//   docker-started           Kovo started its own Docker while there were labs without a start record, and Docker may have started those
//                              together with itself. It goes once Kovo has looked (`lab-without-record.mjs`)
//   <project>.restarts       the restart policies that a stop took from the lab's containers, by container; its next start puts them back
import { existsSync, lstatSync, readdirSync, readFileSync, readlinkSync, rmSync, statSync } from 'node:fs'
import { dirname, join, parse, resolve } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { readLabRecord, recordedLabs, recordPath } from './lab-record.mjs'
import { canonicalPath, pathWithin, stepsWithin } from './path-containment.mjs'

const FOLDER = '.folder'
const STOPPED = '.stopped-by-down'
const STOPPED_BY_USER = '.stopped-by-user'
const KEPT = '.kept-by-uninstall'
const STARTED_IN = '.started-in'
const RESTARTS = '.restarts'
const DOCKER_STARTED = 'docker-started'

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

/** Did `kovo down` stop this lab, and nobody start it since? @param {string} home @param {string} project */
export const isStoppedByDown = (home, project) => existsSync(file(home, `${project}${STOPPED}`))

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
 * @param {string} labFile relative to it
 */
export function recordStart(home, project, repo, labFile) {
  const mark = folderMark(repo)
  if (typeof mark === 'string') return
  writeFileDurable(file(home, `${project}${STARTED_IN}`), JSON.stringify({ ...mark, real: leadsTo(repo), labFile }), 0o600)
}

/** Where a path leads with every link followed; null when the system does not say. @param {string} path @returns {string | null} */
function leadsTo(path) {
  const at = canonicalPath(path)
  if (at.kind === 'resolved') return at.path
  return at.reason === 'dangling symlink' ? resolve(dirname(at.path), readlinkSync(at.path)) : null
}

/** The links on the way to `path`, each with the place it names. @param {string} path @returns {{ link: string, target: string }[]} */
export function linksOn(path) {
  const at = canonicalPath(path)
  if (at.kind === 'unresolvable' && at.reason !== 'dangling symlink') return []
  const { root } = parse(resolve(path))
  const steps = at.kind === 'unresolvable' ? [at.path] : existsSync(root) ? stepsWithin(root, resolve(path), process.platform) : []
  return steps.flatMap(link =>
    lstatSync(link, { throwIfNoEntry: false })?.isSymbolicLink() ? [{ link, target: resolve(dirname(link), readlinkSync(link)) }] : [])
}

/** @param {string} a @param {string} b both with every link followed */
const isSamePath = (a, b) => pathWithin(a, b, process.platform) && pathWithin(b, a, process.platform)

/**
 * The record of the lab's last start; null without one, and for one that does not say which real folder that was.
 * @param {string} home @param {string} project @returns {(FolderMark & { real: string }) | null}
 */
function startedIn(home, project) {
  const path = file(home, `${project}${STARTED_IN}`)
  const started = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : null
  return typeof started?.real === 'string' ? started : null
}

/**
 * Was this lab started, and does nothing say in which real folder? @param {string} home @param {string} project
 */
export const hasNoStartRecord = (home, project) => existsSync(recordPath(home, project)) && startedIn(home, project) === null

/**
 * The labs without a record of the real folder of their last start: those that were started, and the folders in which Kovo prepared a lab
 * and wrote down no start. Of these Docker may have containers of a first start that did not end, or nothing at all.
 * @param {string} home @returns {{ started: string[], prepared: string[] }} their projects
 */
export function labsWithoutRecord(home) {
  // Other files of a lab end in `.json` too: `<project>.standing.json`.
  const started = recordedLabs(home).filter(project => !project.includes('.') && hasNoStartRecord(home, project))
  const known = rememberedLabFolders(home).map(({ project }) => project)
  return { started, prepared: known.filter(project => startedIn(home, project) === null && !started.includes(project)) }
}

/** Call before Kovo starts its own Docker. @param {string} home */
export const noteDockerStart = home => writeFileDurable(file(home, DOCKER_STARTED), '', 0o600)

/** Did Kovo start its own Docker since it last looked at the labs without a start record? @param {string} home */
export const isDockerStartNoted = home => existsSync(file(home, DOCKER_STARTED))

/** @param {string} home */
export const forgetDockerStart = home => rmSync(file(home, DOCKER_STARTED), { force: true })

/**
 * Has no start of this lab looked where its folder really is? Else a missing place says that the system did not tell, and the next start
 * would not know more. @param {string} home @param {string} project
 */
export function neverLooked(home, project) {
  const path = file(home, `${project}${STARTED_IN}`)
  return !existsSync(path) || !('real' in JSON.parse(readFileSync(path, 'utf8')))
}

/** @typedef {{ then: string, now: string }} LedElsewhere real paths: at the last start of the lab, and now */

/**
 * Where the path of the lab leads now, when that is not where it led at the last start; else null. A folder that was made anew at the
 * same real path is none of these ({@link hasOtherFolder}).
 * @param {string} home @param {string} project @param {string} repo @returns {LedElsewhere | null}
 */
export function leftItsPlace(home, project, repo) {
  const then = startedIn(home, project)?.real
  const now = leadsTo(repo)
  return then === undefined || now === null || isSamePath(then, now) ? null : { then, now }
}

/** @param {string} repo @param {string} real where it leads */
const isItself = (repo, real) => isSamePath(resolve(repo), real)

/**
 * {@link leftItsPlace} for a start that somebody asks for: a path that leads to itself, with every link followed, is the lab's own place,
 * whatever the record says.
 * @param {string} home @param {string} project @param {string} repo @returns {LedElsewhere | null}
 */
export function ledElsewhere(home, project, repo) {
  const led = leftItsPlace(home, project, repo)
  return led !== null && isItself(repo, led.now) ? null : led
}

/**
 * @typedef {{ kind: 'left_its_place' } & LedElsewhere | { kind: 'no_start_record' | 'other_folder', now: string | null, runs?: true }} StaysOff
 *   `now`: where the path of the lab leads, null when the system does not say; `other_folder`: a first start that did not end was with
 *   another folder at the same path; `runs`: containers of such a start run
 */

/** Whether the lab's last start is on record with the real folder. @param {string} home @param {string} project */
export const hasStartRecord = (home, project) => startedIn(home, project) !== null

/** @param {string} repo @returns {StaysOff} */
export const noStartRecord = repo => ({ kind: 'no_start_record', now: leadsTo(repo) })

/**
 * Why Kovo does not start this lab by itself, as far as it is written down; null when nothing there keeps it off. Of a lab that has neither
 * record, only Docker knows whether an earlier start left something (`whyOff` in `nested-labs.mjs`).
 * @param {string} home @param {string} project @param {string} repo @returns {StaysOff | null}
 */
export function staysOff(home, project, repo) {
  if (startedIn(home, project) !== null) {
    const led = leftItsPlace(home, project, repo)
    return led === null ? null : { kind: 'left_its_place', ...led }
  }
  return hasNoStartRecord(home, project) ? noStartRecord(repo) : null
}

/**
 * The lab file that the lab was last started with, relative to its folder; null when nobody started it, or Kovo does not know the file.
 * @param {string} home @param {string} project @returns {string | null}
 */
export function startedLabFile(home, project) {
  const path = file(home, `${project}${STARTED_IN}`)
  const started = existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {}
  return started.labFile ?? readLabRecord(home, project)?.restore?.composeFile ?? null
}

/** Was this lab started, and not removed since? @param {string} home @param {string} project */
export const wasStarted = (home, project) => existsSync(file(home, `${project}${STARTED_IN}`)) || readLabRecord(home, project) !== null

/**
 * Is another folder, or none, at the path of the lab since its last start?
 * @param {string} home @param {string} project @param {string} repo
 */
export function hasOtherFolder(home, project, repo) {
  const then = startedIn(home, project)
  if (then === null) return false
  const now = folderMark(repo)
  if (typeof now === 'string') return now === 'gone'
  return ['file', 'born'].some(key => then[key] !== null && now[key] !== null && then[key] !== now[key])
}

/** `kovo lab down` removed the lab's containers. @param {string} home @param {string} project */
export function forgetStart(home, project) {
  for (const ending of [STARTED_IN, RESTARTS, STOPPED_BY_USER]) rmSync(file(home, `${project}${ending}`), { force: true })
}

/** @param {string} home @param {string} project @returns {Record<string, string>} policy by container id */
export function heldRestarts(home, project) {
  const path = file(home, `${project}${RESTARTS}`)
  return existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {}
}

/** @param {string} home @param {string} project @param {Record<string, string>} policies none: they are back in place */
export function holdRestarts(home, project, policies) {
  const path = file(home, `${project}${RESTARTS}`)
  if (Object.keys(policies).length === 0) rmSync(path, { force: true })
  else writeFileDurable(path, JSON.stringify(policies), 0o600)
}
