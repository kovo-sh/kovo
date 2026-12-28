// What Kovo remembers per lab beside its record, in `<kovoHome>/labs/`:
//   <project>.folder           the app folder whose `.kovo/` Kovo wrote lab files into (a `.env` with the lab's secrets). It
//                              outlives the lab and its record, until an uninstall has told the user about the folder
//   <project>.stopped-by-down  `kovo down` stopped this running lab; the next start of Kovo brings it back. It holds the app
//                              folder, or nothing when Kovo does not know it
import { existsSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { readLabRecord } from './lab-record.mjs'

const FOLDER = '.folder'
const STOPPED = '.stopped-by-down'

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

/** An uninstall has named them. @param {string} home */
export function forgetLabFolders(home) {
  for (const { project } of rememberedLabFolders(home)) rmSync(file(home, `${project}${FOLDER}`), { force: true })
}

/** @param {string} home @param {string} project @param {string | null} repo */
export const markStoppedByDown = (home, project, repo) => writeFileDurable(file(home, `${project}${STOPPED}`), repo ?? '', 0o600)

/** The lab starts again, or the user moved on from it. @param {string} home @param {string} project */
export const clearStoppedByDown = (home, project) => rmSync(file(home, `${project}${STOPPED}`), { force: true })

/**
 * The labs `kovo down` stopped that Kovo can bring back: one that `kovo lab down` removed since has no record any more.
 * @param {string} home @returns {{ project: string, repo: string }[]}
 */
export const labsToBringBack = home =>
  marked(home, STOPPED).filter(({ project, repo }) => repo !== '' && (readLabRecord(home, project)?.restore ?? null) !== null)
