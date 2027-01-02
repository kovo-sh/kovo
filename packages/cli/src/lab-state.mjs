// The entry the user (or their agent) chose for a lab with `kovo lab boot [--plan] --service/--port`, kept per lab in
// `<kovoHome>/labs/<project>.entry.json`. It is written as soon as the choice names one entry, so a boot that fails later
// never asks again, and it outlives `kovo lab down`. Only an explicit choice is kept: an entry Kovo picked by probing
// is probed again on the next boot.
// Also where the answer of the last start is kept (`lab-standing.mjs`), and in `<project>.lab-file` which lab file the last
// `kovo lab boot` was asked to start, unless a boot refuses its place: a command that Kovo prints about this lab names it when it is not
// the usual one.
import { existsSync, rmSync } from 'node:fs'
import { resolve } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { labEntryCandidates } from './lab-compose-policy.mjs'
import { LAB_COMPOSE_FILE, labProjectName } from './lab-engine.mjs'
import { labFilePlace, startedLabFile } from './lab-folders.mjs'
import { labPath, readLabFile } from './lab-own-files.mjs'
import { kovoCommand } from './user-command.mjs'

/**
 * @typedef {import('./lab-compose-policy.mjs').LabEntryCandidate} LabEntryCandidate
 * @typedef {{ service: string | null, port: number | null }} WantedEntry
 */

const entryName = project => `${project}.entry.json`

const standingName = project => `${project}.standing.json`

/** @param {string} home @param {string} project */
export const standingFile = (home, project) => labPath(home, standingName(project))

/** What the last start that ended ready kept; null without it. @param {string} home @param {string} project @returns {any} */
export const readStanding = (home, project) => JSON.parse(readLabFile(home, standingName(project)) ?? 'null')

/** @param {string} home @param {string} project @param {string} text */
export const writeStanding = (home, project, text) => writeFileDurable(standingFile(home, project), text, 0o600)

/**
 * The containers of the lab are about to change: whatever stood before is no answer any more. A boot that ends before that changed
 * nothing, and the lab stands as it did. @param {string} home @param {string} project
 */
export const forgetStanding = (home, project) => rmSync(standingFile(home, project), { force: true })

/**
 * {@link forgetStanding} for a restore, which starts the lab as its last boot did: once it ends ready, that boot's answer holds again.
 * After one that failed, or was killed, the lab may run in part. @param {string} home @param {string} project
 * @returns {() => void} call it when the restore ended ready
 */
export function setStandingAside(home, project) {
  const answer = readLabFile(home, standingName(project))
  forgetStanding(home, project)
  return () => {
    if (answer !== null) writeStanding(home, project, answer)
  }
}

const labFileName = repo => `${labProjectName(repo)}.lab-file`

/**
 * Somebody asks for a boot with this lab file. @param {string} home @param {string} repo
 * @param {string} composeFile as `labFilePlace` gives it
 */
export const saveLabFile = (home, repo, composeFile) => writeFileDurable(labPath(home, labFileName(repo)), composeFile, 0o600)

/**
 * The lab file of this app: the one of the last boot somebody asked for, else of the last start, while it is there and a boot accepts
 * its place (an older Kovo wrote down any file); else the usual one, there or not.
 * @param {string} home @param {string} repo @param {string} [unknown] what it is when no such file is there
 * @returns {string} relative to `repo`
 */
export function labFileOf(home, repo, unknown = LAB_COMPOSE_FILE) {
  const known = [readLabFile(home, labFileName(repo)), startedLabFile(home, labProjectName(repo))]
  const places = known.map(file => (file === null ? null : labFilePlace(repo, file)))
  return places.find(place => place !== null && existsSync(resolve(repo, place))) ?? unknown
}

/** What `kovo lab boot` has to name to read this lab file; null for the usual one. @param {string} repo @param {string} composeFile */
export const unusualLabFile = (repo, composeFile) =>
  (resolve(repo, composeFile) === resolve(repo, LAB_COMPOSE_FILE) ? null : composeFile)

/**
 * A `kovo lab boot` to print that names its app folder, and its lab file when that is not the usual one.
 * @param {{ platform: string }} ctx @param {string} repo @param {string} composeFile @param {string[]} flags
 */
export function namedLabBoot(ctx, repo, composeFile, ...flags) {
  const unusual = unusualLabFile(repo, composeFile)
  const labFile = unusual === null ? [] : ['--compose-file', unusual]
  return kovoCommand(['lab', 'boot', '--repo', repo, ...labFile, ...flags, '--json'], ctx)
}

/** @param {string} home @param {string} project @param {LabEntryCandidate} entry */
export function saveLabEntry(home, project, { service, port }) {
  writeFileDurable(labPath(home, entryName(project)), `${JSON.stringify({ service, port }, null, 2)}\n`, 0o600)
}

/** The saved choice as it was written; null without one. @param {string} home @param {string} project */
export const savedLabEntry = (home, project) => JSON.parse(readLabFile(home, entryName(project)) ?? 'null')

/**
 * The entry a boot should test: the given flags, else the saved choice while it still fits the lab file (its service is
 * there and declares that port, or declares none), else no preference.
 * @param {string} home @param {string} project @param {any} model normalized compose model @param {WantedEntry} flags
 * @returns {WantedEntry}
 */
export function wantedLabEntry(home, project, model, flags) {
  if (flags.service !== null || flags.port !== null) return flags
  const { service, port } = savedLabEntry(home, project) ?? {}
  if (typeof service !== 'string' || !Number.isInteger(port) || !Object.hasOwn(model?.services ?? {}, service)) return flags
  const declared = labEntryCandidates(model).filter(c => c.service === service)
  return declared.length === 0 || declared.some(c => c.port === port) ? { service, port } : flags
}
