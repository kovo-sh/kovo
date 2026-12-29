// The entry the user (or their agent) chose for a lab with `kovo lab boot [--plan] --service/--port`, kept per lab in
// `<kovoHome>/labs/<project>.entry.json`. It is written as soon as the choice names one entry, so a boot that fails later
// never asks again, and it outlives `kovo lab down`. Only an explicit choice is kept: an entry Kovo picked by probing
// is probed again on the next boot.
// Also where the answer of the last start is kept (`lab-standing.mjs`).
import { existsSync, readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { labEntryCandidates } from './lab-compose-policy.mjs'

/**
 * @typedef {import('./lab-compose-policy.mjs').LabEntryCandidate} LabEntryCandidate
 * @typedef {{ service: string | null, port: number | null }} WantedEntry
 */

const entryPath = (home, project) => join(home, 'labs', `${project}.entry.json`)

/** @param {string} home @param {string} project */
export const standingFile = (home, project) => join(home, 'labs', `${project}.standing.json`)

/**
 * The containers of the lab are about to change: whatever stood before is no answer any more. A boot that ends before that changed
 * nothing, and the lab stands as it did. @param {string} home @param {string} project
 */
export const forgetStanding = (home, project) => rmSync(standingFile(home, project), { force: true })

/** @param {string} home @param {string} project @param {LabEntryCandidate} entry */
export function saveLabEntry(home, project, { service, port }) {
  writeFileDurable(entryPath(home, project), `${JSON.stringify({ service, port }, null, 2)}\n`, 0o600)
}

/** The saved choice as it was written; null without one. @param {string} home @param {string} project */
export function savedLabEntry(home, project) {
  const file = entryPath(home, project)
  return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null
}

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
