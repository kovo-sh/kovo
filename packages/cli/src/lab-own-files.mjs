// @ts-check
// The one reader of what Kovo writes down of a lab: `<kovoHome>/labs/<project>.<what>`. `sudo kovo` leaves such a file unreadable for the
// user. That is about its own lab and no other one: whoever goes through the labs leaves out what it may not read, and who asks for that
// very lab reads which file it is. Which files a lab has, the folder says ({@link unreadableLab}): no list of them can lack a new one.
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { firstUnreadable, readPrivateFile } from './private-file.mjs'
import { CliError } from './util.mjs'

/** @typedef {import('./private-file.mjs').Unreadable} Unreadable */

/** @param {string} home @param {string} name */
export const labPath = (home, name) => join(home, 'labs', name)

/** @param {Unreadable} unread */
export const mayNotRead = ({ file, owner }) => `this user may not read ${file}, which belongs to ${owner}`

/** For a command that is about that very file. @param {Unreadable} unread */
export const unreadError = unread =>
  new CliError(`Kovo cannot go on, because ${mayNotRead(unread)}. Once this user may read it, run the same command again.`)

/** @param {string} home @param {string} name @returns {Unreadable | null} null also when it is not there */
const unreadableFile = (home, name) => firstUnreadable([labPath(home, name)])

/** What a file there holds; null when it is not there. @param {string} home @param {string} name @returns {string | null} */
export function readLabFile(home, name) {
  try {
    return readPrivateFile(labPath(home, name))
  } catch (error) {
    if (/** @type {any} */ (error)?.code === 'ENOENT') return null
    const unread = unreadableFile(home, name)
    throw unread === null ? error : unreadError(unread)
  }
}

/** {@link readLabFile} for who goes through the labs: null also for one that this user may not read. @type {typeof readLabFile} */
export const readableLabFile = (home, name) => (unreadableFile(home, name) === null ? readLabFile(home, name) : null)

/** The names in that folder. @param {string} home @returns {string[]} */
export function labFileNames(home) {
  try {
    return readdirSync(labPath(home, '')).sort()
  } catch (error) {
    if (/** @type {any} */ (error)?.code === 'ENOENT') return []
    throw error
  }
}

/** What belongs to one start, or to one write: nobody reads it later. @param {string} name */
const isPassing = name => name.endsWith('.tmp') || name.includes('.checked-')

/** @param {string} home @param {string[]} names @returns {Unreadable | null} */
const firstOf = (home, names) => firstUnreadable(names.filter(name => !isPassing(name)).map(name => labPath(home, name)))

/** What this user may not read of this lab. @param {string} home @param {string} project @returns {Unreadable | null} */
export const unreadableLab = (home, project) => firstOf(home, labFileNames(home).filter(name => name.startsWith(`${project}.`)))

/** The labs of which this user may not read everything. @param {string} home @returns {{ project: string, unread: Unreadable }[]} */
export function unreadableLabs(home) {
  const names = labFileNames(home).filter(name => name.includes('.'))
  return [...new Set(names.map(name => name.slice(0, name.indexOf('.'))))].flatMap(project => {
    const unread = firstOf(home, names.filter(name => name.startsWith(`${project}.`)))
    return unread === null ? [] : [{ project, unread }]
  })
}
