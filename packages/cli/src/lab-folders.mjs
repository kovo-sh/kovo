// What Kovo remembers per lab beside its record, in `<kovoHome>/labs/`:
//   <project>.folder           the app folder whose `.kovo/` Kovo wrote lab files into (a `.env` with the lab's secrets). It outlives the
//                              lab and a plain uninstall: only a purge deletes it, once it has read which folders to name
//   <project>.stopped-by-down  this lab has to come back: `kovo down` stopped it, a restart of the computer ended a part of it
//                              (`labs-after-restart.mjs`), or a start is under way. Each start of Kovo brings it back, or names it as staying off,
//                              until a start that began has ended (`runJobTask`), the user stops the lab, or Kovo leaves the Docker it is in. It holds
//                              the app folder, or nothing when Kovo does not know it
//   <project>.waits-for-turn  Kovo brings this lab back when its turn comes (`labs-after-restart.mjs`), and has started nothing of it yet.
//                              It counts only beside `.stopped-by-down`. It goes when its turn comes, when somebody starts the lab before
//                              that, and with `.stopped-by-down`; `kovo down` ends every turn, and the labs still have to come back
//   <project>.stopped-by-user  `kovo lab stop` stopped this lab: Kovo brings it back only once somebody asks for it. It goes when a start
//                              begins, or when the lab is removed
//   <project>.kept-by-uninstall  a plain `kovo uninstall` kept this lab; setup restores it once its app is chosen again. It holds when the
//                              lab last booted, or nothing. It goes once a restore ended ready, or when a boot replaces the lab
//   <project>.started-in     which folder and lab file the lab was last started with, and the links on that path, which can lead to another
//                              folder later. A lab that an older Kovo started has none, or one that lacks a part, until its next start.
//                              Without the real path that start waits until the user says that the folder is the lab's (`folderNow`)
//   <project>.restarts       the restart policies that Kovo took from the lab's containers, by container, also of those in a Docker that it
//                              has left; the next start of these containers puts them back
//   <project>.swaps          the same for the swap limits of those that have a memory limit
//   <project>.let-go         `kovo upgrade --back` made its containers ones that Docker can start, for an older Kovo. It goes once a start
//                              of this one holds the lab again, or finds it running
//   <project>.held-in-update  what this version took from the containers of a lab without a start record, before its own server had ever
//                              worked: policies, swap limits, and which it keeps from starting. When that server does not
//                              start, the containers have it all back, and the file says so. It goes once the server works, or when this
//                              version starts the lab
//   <project>.taken-since-update  the same from the end of that update on, for a lab that this version has not started yet, and which
//                              folder was at its path when it was first held. While that folder is there, `kovo upgrade --back` gives
//                              the containers all of it back. It goes then, or when this version starts the lab
//   <project>.from-older-kovo  a Kovo that wrote no start record can have begun a start. It goes when the lab is removed or Docker has no
//                              container of it, and says nothing beside a start record
//   looked-for-older-kovo    those marks are written: once, before this Kovo boots a lab, which has a start record before its containers
//   docker-started           Kovo started its own Docker while there were labs without a start record, and Docker may have started those
//                              together with itself. It goes once Kovo has looked (`lab-without-record.mjs`)
//   leaving-docker           the labs that Kovo holds because it leaves its Docker, by project: each container that had a restart policy
//                              or ran, and whether it ran. It goes once Kovo has left, or once they have them again
//   left-while-off           the labs that can be in Kovo's machine, which was off when Kovo left it, so that Docker in it could not be told
//                              to start none. The next start of that machine by Kovo stops and holds them (`lab-without-record.mjs`)
import { existsSync, lstatSync, readdirSync, readFileSync, readlinkSync, rmSync, statSync } from 'node:fs'
import { dirname, join, relative, resolve, sep } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { readLabRecord, recordedLabs, recordPath, writeLabRecord } from './lab-record.mjs'
import { canonicalPath, linksOn, pathWithin } from './path-containment.mjs'
import { firstUnreadable } from './private-file.mjs'
import { isUpdateOpen } from './server-worked.mjs'

const FOLDER = '.folder'
const STOPPED = '.stopped-by-down'
const TURN = '.waits-for-turn'
const STOPPED_BY_USER = '.stopped-by-user'
const KEPT = '.kept-by-uninstall'
const STARTED_IN = '.started-in'
const RESTARTS = '.restarts'
const SWAPS = '.swaps'
const LET_GO = '.let-go'
const IN_UPDATE = '.held-in-update'
const SINCE_UPDATE = '.taken-since-update'
const FROM_OLDER = '.from-older-kovo'
const LOOKED_FOR_OLDER = 'looked-for-older-kovo'
const DOCKER_STARTED = 'docker-started'
const LEAVING = 'leaving-docker'
const LEFT_OFF = 'left-while-off'

/** @param {string} home @param {string} name */
const file = (home, name) => join(home, 'labs', name)

/**
 * The labs that have a file with this ending: project and content. One that another process removes meanwhile has none any more.
 * @param {string} home @param {string} ending
 * @param {(project: string) => string} [unread] what to take for the content of one that this user may not read; without it that throws
 * @returns {{ project: string, repo: string }[]}
 */
function marked(home, ending, unread) {
  if (!existsSync(join(home, 'labs'))) return []
  return readdirSync(join(home, 'labs')).filter(name => name.endsWith(ending)).sort().flatMap(name => {
    const project = name.slice(0, -ending.length)
    try {
      return [{ project, repo: readFileSync(file(home, name), 'utf8') }]
    } catch (error) {
      if (error?.code === 'ENOENT') return []
      if (unread !== undefined && firstUnreadable([file(home, name)]) !== null) return [{ project, repo: unread(project) }]
      throw error
    }
  })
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

/**
 * A start of this lab is under way: whatever kills it, the lab has to come back, when Kovo may restore it by itself.
 * @param {string} home @param {string} project @param {string} repo
 */
export function markComesBack(home, project, repo) {
  const mayRestore = isRestorable(home, project) && hasStartRecord(home, project)
  if (mayRestore && !isStoppedByDown(home, project)) markStoppedByDown(home, project, repo)
}

/** Does this lab have to come back? @param {string} home @param {string} project */
export const isStoppedByDown = (home, project) => existsSync(file(home, `${project}${STOPPED}`))

/** Since when, in milliseconds; 0 when it does not. @param {string} home @param {string} project */
export const stoppedByDownAt = (home, project) =>
  Math.floor(statSync(file(home, `${project}${STOPPED}`), { throwIfNoEntry: false })?.mtimeMs ?? 0)

/** A start of the lab has ended, or the user moved on from it. @param {string} home @param {string} project */
export function clearStoppedByDown(home, project) {
  rmSync(file(home, `${project}${STOPPED}`), { force: true })
  endTurn(home, project)
}

/** Kovo brings this lab back when its turn comes. @param {string} home @param {string} project */
export const giveTurn = (home, project) => writeFileDurable(file(home, `${project}${TURN}`), '', 0o600)

/** The lab waits no more: it is being started, or nobody starts it now. @param {string} home @param {string} project */
export const endTurn = (home, project) => rmSync(file(home, `${project}${TURN}`), { force: true })

/** Does this lab wait for its turn? @param {string} home @param {string} project */
export const hasTurn = (home, project) => existsSync(file(home, `${project}${TURN}`)) && isStoppedByDown(home, project)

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
  clearStoppedByDown(home, project)
}

/** The kept lab runs again, or a boot replaces it. @param {string} home @param {string} project */
export const clearKeptByUninstall = (home, project) => rmSync(file(home, `${project}${KEPT}`), { force: true })

/** A plain uninstall kept this lab, and Kovo can restore it. @param {string} home @param {string} project */
export const isKeptByUninstall = (home, project) => existsSync(file(home, `${project}${KEPT}`)) && isRestorable(home, project)

/** When a lab that a plain uninstall kept last booted; null when nothing says so. @param {string} home @param {string} project */
export const keptLabBootedAt = (home, project) =>
  (isKeptByUninstall(home, project) && readFileSync(file(home, `${project}${KEPT}`), 'utf8')) || null

/**
 * What this user may not read of that which says how the lab comes back, and with which folder. @param {string} home @param {string} project
 */
export const unreadableLab = (home, project) =>
  firstUnreadable([STOPPED, STARTED_IN].map(ending => file(home, `${project}${ending}`)).concat(recordPath(home, project)))

/** @param {string} home @param {string} project @returns {string} its app folder; '' when Kovo does not know it */
function rememberedFolder(home, project) {
  const path = file(home, `${project}${FOLDER}`)
  return existsSync(path) && firstUnreadable([path]) === null ? readFileSync(path, 'utf8') : ''
}

/**
 * The labs that have to come back and that Kovo can bring back: one that `kovo lab down` removed since has no record any more. Also those
 * of which this user may not read everything ({@link unreadableLab}), as far as Kovo knows their folder: of these it says why they stay off.
 * @param {string} home @returns {{ project: string, repo: string }[]}
 */
export const labsToBringBack = home =>
  marked(home, STOPPED, project => rememberedFolder(home, project)).filter(({ project, repo }) =>
    repo !== '' && (unreadableLab(home, project) !== null || isRestorable(home, project)) && !isStoppedByUser(home, project))

/** Those of them that wait for their turn now. @param {string} home */
export const labsInLine = home => labsToBringBack(home).filter(({ project }) => hasTurn(home, project))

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
 * What is at the path of a lab now. @param {string} repo
 * @returns {{ mark: ReturnType<typeof folderMark>, real: string | null, links: { at: string, to: string }[] }} `real`: its real path,
 *   null when the system does not say it; `links`: those on the path
 */
export const placeAt = repo => ({ mark: folderMark(repo), real: leadsTo(repo), links: linksOn(resolve(repo)) })

/** @typedef {ReturnType<typeof placeAt>} Place */

/**
 * The lab starts with the folder of `place`. @param {string} home @param {string} project @param {string} repo
 * @param {string | null} labFile relative to it; null when Kovo does not know it
 * @param {Place} [place] what was at `repo` when Kovo looked whether it may start
 */
export function recordStart(home, project, repo, labFile, { mark, real, links } = placeAt(repo)) {
  if (typeof mark === 'string') return
  const started = { ...mark, real, links, labFile }
  writeFileDurable(file(home, `${project}${STARTED_IN}`), JSON.stringify(started), 0o600)
}

/** Another value after each start that began; null before the first. @param {string} home @param {string} project */
export function lastStart(home, project) {
  const at = statSync(file(home, `${project}${STARTED_IN}`), { bigint: true, throwIfNoEntry: false })
  return at === undefined ? null : `${at.ino} ${at.mtimeNs}`
}

/** When the last start of this lab began, in milliseconds; 0 when nothing says so. @param {string} home @param {string} project */
export const lastStartAt = (home, project) =>
  statSync(file(home, `${project}${STARTED_IN}`), { throwIfNoEntry: false })?.mtimeMs ?? 0

/**
 * What the last start wrote down; nothing of it from an older Kovo. @param {string} home @param {string} project
 * @returns {Partial<FolderMark> & { real?: string | null, links?: { at: string, to: string }[], labFile?: string | null }}
 */
function startedIn(home, project) {
  const path = file(home, `${project}${STARTED_IN}`)
  return existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {}
}

/** Does the record of the lab's last start say which real folder that was? @param {string} home @param {string} project */
export const hasStartRecord = (home, project) => typeof startedIn(home, project).real === 'string'

/** Was this lab started, and does nothing say in which real folder? @param {string} home @param {string} project */
export const hasNoStartRecord = (home, project) => existsSync(recordPath(home, project)) && !hasStartRecord(home, project)

/**
 * Has no start of this lab looked where its folder really is? Else a missing place says that the system did not tell, and the next start
 * would not know more. @param {string} home @param {string} project
 */
export const neverLooked = (home, project) => !('real' in startedIn(home, project))

/**
 * The labs that nothing but the user may start, by project: those whose record does not say the real folder of the last start, those
 * whose first start did not end while another folder is at the path now, and what an older Kovo can have begun.
 * @param {string} home @param {string[] | null} apps the projects of setup's apps; null: its file is damaged
 */
export function labsWithoutRecord(home, apps) {
  // Other files of a lab end in `.json` too: `<project>.standing.json`.
  const started = recordedLabs(home).filter(project => !project.includes('.') && hasNoStartRecord(home, project))
  const unended = rememberedLabFolders(home).filter(({ project, repo }) => !existsSync(recordPath(home, project)) &&
    wasStarted(home, project) && (!hasStartRecord(home, project) || !isOwnFolder(home, project, repo)))
  const older = fromOlderKovo(home, apps).filter(project => !wasStarted(home, project))
  return [...new Set([...started, ...unended.map(({ project }) => project), ...older])]
}

/** The list is complete only with setup's apps. @param {string} home @param {string[] | null} apps */
function fromOlderKovo(home, apps) {
  const looked = file(home, LOOKED_FOR_OLDER)
  if (existsSync(home) && !existsSync(looked)) {
    for (const project of [...rememberedLabFolders(home).map(lab => lab.project), ...(apps ?? [])])
      if (!wasStarted(home, project)) writeFileDurable(file(home, `${project}${FROM_OLDER}`), '', 0o600)
    if (apps !== null) writeFileDurable(looked, '', 0o600)
  }
  return marked(home, FROM_OLDER).map(({ project }) => project)
}

/** Docker has no container of this lab. @param {string} home @param {string} project */
export const leaveOlderKovo = (home, project) => rmSync(file(home, `${project}${FROM_OLDER}`), { force: true })

/** Call before Kovo starts its own Docker. @param {string} home */
export const noteDockerStart = home => writeFileDurable(file(home, DOCKER_STARTED), '', 0o600)

/** Did Kovo start its own Docker since it last looked at the labs without a start record? @param {string} home */
export const isDockerStartNoted = home => existsSync(file(home, DOCKER_STARTED))

/** @param {string} home */
export const forgetDockerStart = home => rmSync(file(home, DOCKER_STARTED), { force: true })

/** What Kovo takes from labs to leave its Docker. @param {string} home @returns {Record<string, Record<string, boolean>>} */
export const leavingLabs = home => readHeld(file(home, LEAVING))

/** Call before it is taken. @param {string} home @param {ReturnType<typeof leavingLabs>} labs none: Kovo gave it back */
export const noteLeaving = (home, labs) => writeHeld(file(home, LEAVING), labs)

/**
 * Kovo has left that Docker. Its labs stay there, also one whose start was under way, and one that `kovo down` had stopped: the next
 * start of Kovo, in another Docker, brings none of them back. @param {string} home
 */
export function hasLeft(home) {
  for (const { project } of marked(home, STOPPED)) clearStoppedByDown(home, project)
  noteLeaving(home, {})
  const { projects } = leftOff(home)
  writeLeftOff(home, { projects, left: true })
}

/**
 * `left`: Kovo has left the machine for certain. Until then a command that was cut off may have left Kovo in it.
 * @param {string} home @returns {{ projects: string[], left: boolean }}
 */
function leftOff(home) {
  const path = file(home, LEFT_OFF)
  return existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : { projects: [], left: false }
}

/** @param {string} home @param {ReturnType<typeof leftOff>} note */
function writeLeftOff(home, note) {
  if (note.projects.length === 0) rmSync(file(home, LEFT_OFF), { force: true })
  else writeFileDurable(file(home, LEFT_OFF), JSON.stringify(note), 0o600)
}

/**
 * Call before Kovo leaves its machine, which is off. What an earlier leaving wrote down still holds: that machine has not run since.
 * @param {string} home @param {string[]} projects
 */
export function noteLeftOff(home, projects) {
  const before = leftOff(home)
  writeLeftOff(home, { projects: [...new Set([...before.projects, ...projects])], left: before.left })
}

/**
 * Kovo's machine runs again, and Kovo in it: the labs to hold there. None when Kovo never left. @param {string} home @returns {string[]}
 */
export function labsLeftOff(home) {
  const { projects, left } = leftOff(home)
  if (!left) writeLeftOff(home, { projects: [], left })
  return left ? projects : []
}

/** This lab is held, or somebody starts it. @param {string} home @param {string} project */
export function dropLeftOff(home, project) {
  const { projects, left } = leftOff(home)
  writeLeftOff(home, { projects: projects.filter(one => one !== project), left })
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
 * @typedef {{ kind: 'unclear', now: string, links: { at: string, to: string }[] }} FolderUnclear the last start did not write down where
 *   it led: the user has to say whether it led to `now`. No file time shows that: a folder that is moved keeps its own, and those of
 *   the links in it. `links`: those on the path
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
  return typeof folderMark(repo) === 'string' ? { kind: 'same' } : { kind: 'unclear', now, links: linksOn(resolve(repo)) }
}

/**
 * Where the path of a lab leads now. `now`: null when the system does not say it; `links`: those on the path; `unread`: the system does
 * not even say which links are on it, `why` as a clause
 * @typedef {{ kind: 'read', now: string | null, links: { at: string, to: string }[] } | { kind: 'unread', why: string }} LeadsNow
 */

/** @param {string} repo @returns {LeadsNow} */
export function leadsNow(repo) {
  const at = canonicalPath(repo)
  // Whoever follows such links never comes to an end.
  if (at.kind === 'unresolvable' && at.reason === 'ELOOP') return { kind: 'unread', why: 'the links on it lead in a circle' }
  try {
    return { kind: 'read', now: leadsTo(repo), links: linksOn(resolve(repo)) }
  } catch (error) {
    if (typeof error?.code !== 'string') throw error
    return { kind: 'unread', why: `the system does not let Kovo read a folder on it (${error.code})` }
  }
}

/** Can another app be at the end of that path: does it lead through a link, or can nobody say? @param {LeadsNow} led */
export const mayLeadAway = led => led.kind === 'unread' || led.links.length > 0

/** Is the folder of the last start at the path of the lab? @param {string} home @param {string} project @param {string} repo */
export const isOwnFolder = (home, project, repo) => folderNow(home, project, repo).kind === 'same' && !hasOtherFolder(home, project, repo)

/**
 * The user's yes that the folder at the path of a lab is the lab's. `real`: where that path led when the user was asked; null when the
 * system did not say. It is written down nowhere but in the task of the job that starts the lab, until that start writes its own record
 * (`beginStart`). It is about the lab of `repo` only: the path of another lab can lead to the same folder.
 * @typedef {{ repo: string, real: string | null }} SameApp
 */

/** The user says yes to what is at `repo` now. @param {string} repo @returns {SameApp} */
export const yesTo = repo => ({ repo, real: leadsTo(repo) })

/** Is this yes about that lab, and does its path still lead there? @param {SameApp | null | undefined} yes @param {string} repo */
export function isYesFor(yes, repo) {
  if (yes === null || yes === undefined || resolve(yes.repo) !== resolve(repo)) return false
  const now = leadsTo(repo)
  return now === null || yes.real === null ? now === yes.real : isSamePath(yes.real, now)
}

/** A link that is moved or made again has a new change time. @param {{ at: string }} link @param {bigint} since */
const isOlder = ({ at }, since) => lstatSync(at, { bigint: true }).ctimeNs < since

/**
 * Is a folder at the path of a lab, by no link that was not there at the last start, which led elsewhere?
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
 * Call before {@link recordStart}. When the last start used another folder, the containers and images are from that one: a restore would
 * start them, so until a boot has ended only a boot starts the lab. @param {string} home @param {string} project @param {Place} place
 */
export function dropRestoreOfOther(home, project, { real }) {
  const record = readLabRecord(home, project)
  const then = startedIn(home, project).real ?? null
  if (record === null || then === null || real === null || isSamePath(then, real)) return
  writeLabRecord(home, project, { ...record, restore: null })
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
  if (!existsSync(file(home, `${project}${STARTED_IN}`))) return false
  const [then, now] = [startedIn(home, project), folderMark(repo)]
  if (typeof now === 'string') return now === 'gone'
  return ['file', 'born'].some(key => then[key] !== null && now[key] !== null && then[key] !== now[key])
}

/** Docker has nothing of the lab any more. @param {string} home @param {string} project */
export function forgetStart(home, project) {
  rmSync(file(home, `${project}${STARTED_IN}`), { force: true })
  leaveOlderKovo(home, project)
  clearLetGo(home, project)
  forgetHeldInUpdate(home, project)
}

/** Call before Docker can start its containers without Kovo. @param {string} home @param {string} project */
export const markLetGo = (home, project) => writeFileDurable(file(home, `${project}${LET_GO}`), '', 0o600)

/** The labs to hold again, by project. @param {string} home @returns {string[]} */
export const labsLetGo = home => marked(home, LET_GO).map(({ project }) => project)

/** The lab is held again, or it runs. @param {string} home @param {string} project */
export const clearLetGo = (home, project) => rmSync(file(home, `${project}${LET_GO}`), { force: true })

/** @param {string} path @returns {Record<string, any>} by container id */
const readHeld = path => (existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : {})

/** @param {string} path @param {Record<string, unknown>} held none: they are back in place */
function writeHeld(path, held) {
  if (Object.keys(held).length === 0) rmSync(path, { force: true })
  else writeFileDurable(path, JSON.stringify(held), 0o600)
}

/**
 * These containers have their settings back, or are gone. @param {string} home @param {string} project
 * @param {string[]} restarts whole ids, or as short as Docker lists them: those with their restart policy
 * @param {string[]} [swaps] those with their swap limit
 */
export function dropHeld(home, project, restarts, swaps = restarts) {
  for (const [ending, ids] of /** @type {const} */ ([[RESTARTS, restarts], [SWAPS, swaps]])) {
    const path = file(home, `${project}${ending}`)
    writeHeld(path, Object.fromEntries(Object.entries(readHeld(path)).filter(([held]) => !ids.some(id => held.startsWith(id)))))
  }
}

/** @param {string} home @param {string} project @returns {Record<string, string>} policy by container id */
export const heldRestarts = (home, project) => readHeld(file(home, `${project}${RESTARTS}`))

/** @param {string} home @param {string} project @returns {Record<string, number>} memory and swap in bytes by container id, -1: no limit */
export const heldSwaps = (home, project) => readHeld(file(home, `${project}${SWAPS}`))

/**
 * A folder that no link leads to. @typedef {{ file: string, born: string | null, real: string }} PlainFolder
 * @typedef {{ restarts: Record<string, string>, swaps: Record<string, number>, locks: Record<string, true> }} TakenById what this version
 *   took from the containers of a lab, by container id. `locks`: those it keeps from starting
 * @typedef {TakenById & { isBack: boolean, place?: PlainFolder | null }} HeldInUpdate in an update whose server has not worked yet.
 *   `isBack`: they have it all again; `place`: {@link plainFolder} when the first of it was taken
 * @typedef {TakenById & { place: PlainFolder }} TakenSinceUpdate
 */

/** @type {TakenById} */
const NOTHING = { restarts: {}, swaps: {}, locks: {} }

/**
 * The folder at the path of a lab, when Kovo can tell it from every other one later; else null, also when a link is on that path: then
 * the folder can have been another app's before Kovo looked. @param {string} repo @returns {PlainFolder | null}
 */
function plainFolder(repo) {
  const led = leadsNow(repo)
  if (led.kind === 'unread' || led.now === null || mayLeadAway(led)) return null
  const mark = folderMark(repo)
  return typeof mark === 'string' || mark.file === null ? null : { file: mark.file, born: mark.born, real: led.now }
}

/** What was taken first counts: that is how the lab was before. @param {TakenById} before @param {Taken} now @returns {TakenById} */
const withMore = (before, { restarts = {}, swaps = {}, unlimited = {}, locks = {} }) => ({
  restarts: { ...restarts, ...before.restarts },
  swaps: { ...swaps, ...unlimited, ...before.swaps },
  locks: { ...locks, ...before.locks },
})

/**
 * Null when there is nothing, and for a lab that this version has started since: that one is its own.
 * @param {string} home @param {string} project @returns {HeldInUpdate | null}
 */
export function heldInUpdate(home, project) {
  const path = file(home, `${project}${IN_UPDATE}`)
  return existsSync(path) && neverLooked(home, project) ? JSON.parse(readFileSync(path, 'utf8')) : null
}

/** The labs that do not have back yet what an update took. @param {string} home @returns {string[]} */
export const labsHeldInUpdate = home =>
  marked(home, IN_UPDATE).map(({ project }) => project).filter(project => heldInUpdate(home, project)?.isBack === false)

/** The containers of this lab have it all back. @param {string} home @param {string} project @param {HeldInUpdate} taken */
export const noteBackFromUpdate = (home, project, taken) =>
  writeFileDurable(file(home, `${project}${IN_UPDATE}`), JSON.stringify({ ...taken, isBack: true }), 0o600)

/** This version starts the lab, or Docker has nothing of it any more. @param {string} home @param {string} project */
export function forgetHeldInUpdate(home, project) {
  rmSync(file(home, `${project}${IN_UPDATE}`), { force: true })
  forgetTakenSinceUpdate(home, project)
}

/** Its containers have it all back. @param {string} home @param {string} project */
export const forgetTakenSinceUpdate = (home, project) => rmSync(file(home, `${project}${SINCE_UPDATE}`), { force: true })

/** Null also for a lab that this version has started. @param {string} home @param {string} project @returns {TakenSinceUpdate | null} */
function takenSinceUpdate(home, project) {
  const path = file(home, `${project}${SINCE_UPDATE}`)
  return existsSync(path) && neverLooked(home, project) ? JSON.parse(readFileSync(path, 'utf8')) : null
}

/** @param {string} home @param {string} project @param {TakenSinceUpdate} taken */
const writeTakenSinceUpdate = (home, project, taken) =>
  writeFileDurable(file(home, `${project}${SINCE_UPDATE}`), JSON.stringify(taken), 0o600)

/**
 * What this version took from a lab of the version before since an update that worked, while the folder at its path is the one that was
 * there then; else null. With all of it back, the lab is as if the update had not been.
 * @param {string} home @param {string} project @param {string | null} repo @returns {TakenById | null}
 */
export function takenInSameFolder(home, project, repo) {
  const taken = takenSinceUpdate(home, project)
  const now = taken === null || repo === null ? null : plainFolder(repo)
  if (taken === null || now === null) return null
  const { file: number, born, real } = taken.place
  return now.file === number && now.born === born && isSamePath(now.real, real) ? taken : null
}

/**
 * The server of this version works for the first time: a start that fails later gives no lab back. What an update took, and what is taken
 * from now on, stays on record for `kovo upgrade --back`. @param {string} home
 */
export function keepHeldInUpdate(home) {
  for (const { project, repo } of rememberedLabFolders(home)) {
    const held = heldInUpdate(home, project)
    const noted = held === null || held.isBack ? null : held
    if (!neverLooked(home, project) || (noted === null && !hasNoStartRecord(home, project))) continue
    const since = takenSinceUpdate(home, project)
    const isTaken = since !== null && [since.restarts, since.swaps, since.locks].some(some => Object.keys(some).length > 0)
    // While nothing is taken, the lab is as the version before left it.
    const place = isTaken ? since.place : noted === null ? plainFolder(repo) : noted.place ?? null
    if (place === null) forgetTakenSinceUpdate(home, project)
    else writeTakenSinceUpdate(home, project, { place, ...withMore(since ?? NOTHING, noted ?? {}) })
  }
  for (const { project } of marked(home, IN_UPDATE)) rmSync(file(home, `${project}${IN_UPDATE}`), { force: true })
}

/** @param {string} home @param {string} project @param {Taken} now */
function noteHeldInUpdate(home, project, now) {
  if (!neverLooked(home, project)) return
  if (!isUpdateOpen(home)) {
    const since = takenSinceUpdate(home, project)
    if (since !== null) writeTakenSinceUpdate(home, project, { place: since.place, ...withMore(since, now) })
    return
  }
  const noted = heldInUpdate(home, project)
  const before = noted === null || noted.isBack ? null : noted
  const repo = rememberedLabFolders(home).find(lab => lab.project === project)?.repo
  const place = before === null ? (repo === undefined ? null : plainFolder(repo)) : before.place ?? null
  const taken = { isBack: false, place, ...withMore(before ?? NOTHING, now) }
  writeFileDurable(file(home, `${project}${IN_UPDATE}`), JSON.stringify(taken), 0o600)
}

/**
 * @typedef {{ restarts?: Record<string, string>, swaps?: Record<string, number>, unlimited?: Record<string, -1>,
 *   locks?: Record<string, true> }} Taken `unlimited`: the swap limits of those without a memory limit, which only {@link TakenById} has
 */

/**
 * Written down before Docker loses them, beside what is held already.
 * @param {string} home @param {string} project @param {Taken} settings
 */
export function hold(home, project, taken) {
  const { restarts = {}, swaps = {} } = taken
  noteHeldInUpdate(home, project, taken)
  writeHeld(file(home, `${project}${RESTARTS}`), { ...heldRestarts(home, project), ...restarts })
  writeHeld(file(home, `${project}${SWAPS}`), { ...heldSwaps(home, project), ...swaps })
}
