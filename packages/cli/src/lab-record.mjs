// The record of a booted lab (`<kovoHome>/labs/<project>.json`): the Kovo project it registered, its origin, how to
// restart it and the ports forwarded to it.
import { existsSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { parseLabDatabase } from './lab-database.mjs'
import { isProjectId } from './lab-register.mjs'
import { readPrivateFile } from './private-file.mjs'

/**
 * @typedef {{ args: string[], override: string, service: string, network: string, alias: string, root: string,
 *   copied: boolean | null, composeFile: string }} LabRestoreSpec how to bring the booted lab back with `compose up -d` (engine-view compose
 *   args + the alias override); `root`: the repo as the engine sees it, `copied`: whether that is a copy of the repo, null in the
 *   record of an older Kovo, and `composeFile`: the lab file's repo-relative
 *   POSIX path, so a restore re-runs the boot policy on the current lab file (records without them restore nothing)
 * @typedef {{ projectId: string, origin: string, restore: LabRestoreSpec | null, hostPorts: number[],
 *   database: import('./lab-database.mjs').LabDatabase, untoldUsers: UntoldUsers }} LabRecord
 *   `hostPorts`: the lab ports forwarded from host 127.0.0.1 on the Kovo VM (`recordLabHostPorts`); a fresh boot
 *   clears them until its ports are published again
 * @typedef {{ kind: 'none' } | { kind: 'all' } | { kind: 'personas', ids: string[] }} UntoldUsers the accounts made in Clerk that the
 *   app has forgotten with its data and has not been told of since (`lab-clerk-events.mjs`), by Kovo's own id; `all`: every one the
 *   project has: the lab started on new data, or Kovo could not read which those are
 */

const labsDir = home => join(home, 'labs')
/** The record file of a lab. @param {string} home @param {string} project */
export const recordPath = (home, project) => join(labsDir(home), `${project}.json`)

const isStringArray = v => Array.isArray(v) && v.every(x => typeof x === 'string')

/** @returns {LabRestoreSpec | null} */
function parseRestore(raw) {
  if (!raw || typeof raw !== 'object') return null
  const { args, override, service, network, alias, root, composeFile } = raw
  const copied = typeof raw.copied === 'boolean' ? raw.copied : null
  const strings = [override, service, network, alias, root, composeFile].every(v => typeof v === 'string' && v !== '')
  return strings && isStringArray(args) ? { args, override, service, network, alias, root, copied, composeFile } : null
}

/** The record of an older Kovo has none. @returns {UntoldUsers} */
function parseUntoldUsers(raw) {
  if (raw?.kind === 'all') return { kind: 'all' }
  return raw?.kind === 'personas' && isStringArray(raw.ids) && raw.ids.length > 0 ? { kind: 'personas', ids: raw.ids } : { kind: 'none' }
}

/** What the record file holds; nothing without one. @param {string} home @param {string} project @returns {Record<string, any>} */
function readRaw(home, project) {
  const file = recordPath(home, project)
  return (existsSync(file) ? JSON.parse(readPrivateFile(file)) : null) ?? {}
}

/**
 * The lab a previous boot registered (`<kovoHome>/labs/<project>.json`); `restore` is null for records written
 * before Kovo recorded how to restart the lab.
 * @param {string} home @param {string} project @returns {LabRecord | null}
 */
export function readLabRecord(home, project) {
  const parsed = readRaw(home, project)
  if (!isProjectId(parsed.projectId)) return null
  // An older record may spell a default port (`http://app:80`), which no browser origin does.
  const origin = typeof parsed.origin === 'string' && URL.canParse(parsed.origin) ? new URL(parsed.origin).origin : ''
  const ports = Array.isArray(parsed.hostPorts) ? parsed.hostPorts : []
  const hostPorts = ports.filter(p => Number.isInteger(p) && p > 0 && p < 65536)
  return {
    projectId: parsed.projectId, origin, restore: parseRestore(parsed.restore), hostPorts, database: parseLabDatabase(parsed.database),
    untoldUsers: parseUntoldUsers(parsed.untoldUsers),
  }
}

/** The compose projects of the labs with a record file, whatever is in it. @param {string} home @returns {string[]} */
export function recordedLabs(home) {
  if (!existsSync(labsDir(home))) return []
  return readdirSync(labsDir(home)).filter(name => name.endsWith('.json')).map(name => name.slice(0, -'.json'.length))
}

/** The labs with a record, by compose project. @param {string} home @returns {{ project: string, record: LabRecord }[]} */
export const labRecords = home =>
  recordedLabs(home).flatMap(project => {
    const record = readLabRecord(home, project)
    return record === null ? [] : [{ project, record }]
  })

/** The labs Kovo booted (`<kovoHome>/labs/*.json`). @param {string} home @returns {LabRecord[]} */
export const bootedLabs = home => labRecords(home).map(({ record }) => record)

/** The app folder of each lab Kovo can restart, as the sandbox sees it. @param {string} home @returns {{ project: string, root: string }[]} */
export const labRoots = home =>
  labRecords(home).flatMap(({ project, record }) => (record.restore === null ? [] : [{ project, root: record.restore.root }]))

/**
 * Record the lab ports now forwarded from host 127.0.0.1, so a later liveness check reads a missing forward (e.g.
 * after a reboot restarted the Kovo VM) as a down lab. No-op when the lab has no record.
 * @param {string} home @param {string} project @param {number[]} hostPorts
 */
export function recordLabHostPorts(home, project, hostPorts) {
  const record = readLabRecord(home, project)
  if (record !== null) writeLabRecord(home, project, { ...record, hostPorts })
}

/** @param {string} home @param {string} project @param {LabRecord} record */
export function writeLabRecord(home, project, record) {
  writeRaw(home, project, record)
}

/** @param {string} home @param {string} project @param {object} record */
const writeRaw = (home, project, record) =>
  writeFileDurable(recordPath(home, project), `${JSON.stringify(record, null, 2)}\n`, 0o600)

/**
 * Who the app has not been told of, also for a lab that no boot has registered yet: its first start may have failed.
 * @param {string} home @param {string} project @returns {UntoldUsers}
 */
export const readUntoldUsers = (home, project) => parseUntoldUsers(readRaw(home, project).untoldUsers)

/**
 * Write down only that. Without a project the file is still no {@link LabRecord}: {@link readLabRecord} says null, as before.
 * @param {string} home @param {string} project @param {UntoldUsers} untoldUsers
 */
export const writeUntoldUsers = (home, project, untoldUsers) => writeRaw(home, project, { ...readRaw(home, project), untoldUsers })
