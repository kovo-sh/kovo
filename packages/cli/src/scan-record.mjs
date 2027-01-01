// What `kovo scan` was asked, one file per run in `<kovoHome>/scans`. A coding agent's tool can cut the command off while the run goes on
// in Kovo's server, so `kovo wait` reads here how to give the answer that the scan would have given. It holds no secret.
import { existsSync, mkdirSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'
import { runMark, runTurn } from './run-hold.mjs'
import { lockHolder, lockRecord } from './setup-lock.mjs'
import { forgetTold, isTold, toldMark } from './told.mjs'
import { INSTALL_DIR } from './version.mjs'

/**
 * @typedef {{ failOn: string, projectId: string | null, budget: { kind: 'preset' | 'custom', preset: string | null, usd: number },
 *   target: object | null, personas: object | null, sarif: string | null, markdown: string | null }} ScanAsked what the answer needs of
 *   the call; `sarif`, `markdown`: the files it was to write, by their full path
 * @typedef {import('./setup-lock.mjs').LockRecord & { url: string, asked: ScanAsked, answered?: boolean }} ScanRecord the process of that
 *   `kovo scan`; `answered`: only in the record of a Kovo from before `told.mjs`, which noted there whether the end was told
 */

const folder = home => join(home, 'scans')
const fileOf = (home, runId) => join(folder(home), `${runId}.json`)

/** @param {string} home @param {string} runId @returns {ScanRecord | null} null: another way started that run, or the file is damaged */
export function readScan(home, runId) {
  try {
    return JSON.parse(readPrivateFile(fileOf(home, runId)))
  } catch (error) {
    if (error?.code === 'ENOENT' || error instanceof SyntaxError) return null
    throw error
  }
}

/** This process has made the run. @param {string} home @param {string} runId @param {string} url the server @param {ScanAsked} asked */
export function recordScan(home, runId, url, asked) {
  mkdirSync(folder(home), { recursive: true, mode: 0o700 })
  /** @type {ScanRecord} */
  const record = { ...lockRecord(process.pid, Date.now()), url, asked }
  writePrivateFile(fileOf(home, runId), `${JSON.stringify(record)}\n`)
}

/**
 * Whether the `kovo scan` that made the run is still at work: it approves the scope, and answers.
 * @param {string} home @param {string} runId
 */
export const isScanAtWork = (home, runId) =>
  readScan(home, runId) !== null && lockHolder(fileOf(home, runId), process.pid, 'held') !== null

/** @param {string} runId */
const scanThing = runId => `scan:${runId}`
/** @param {string} runId */
const filesThing = runId => `scan_files:${runId}`

/**
 * How far that run is, once nothing goes on without the user. The server gives no time, so `forgetTold` tells a pause from the next.
 * @param {string} runId @param {any} data its `runData` @returns {import('./told.mjs').End}
 */
export const scanEnd = (runId, data) => ({ thing: scanThing(runId), mark: `${runTurn(data).kind} ${runMark(data)}` })

/** `kovo scan` has stopped the run, whose `runData` was `data` before. @param {string} runId @param {any} data */
export const stoppedScan = (runId, data) => scanEnd(runId, { ...data, run: { ...data.run, status: 'stopped' } })

const GONE = 'gone'

/** The server knows that run no more. @param {string} runId @returns {import('./told.mjs').End} */
export const goneScan = runId => ({ thing: scanThing(runId), mark: GONE })

/**
 * The server went away while that run was at work. How the run ends is still to be told.
 * @param {string} runId @returns {import('./told.mjs').End}
 */
export const lostScan = runId => ({ thing: scanThing(runId), mark: 'server_gone' })

/** When this Kovo was installed: an installer writes every file anew, but may keep the time of the release as their `mtime`. */
const installedAt = () => statSync(join(INSTALL_DIR, 'package.json')).ctimeMs

/** Whether that run has its last report from before this Kovo. @param {any} data its `runData` */
function isOlderThanKovo(data) {
  const reportedAt = data.reports?.[0]?.createdAt
  return Number.isFinite(reportedAt) && reportedAt < installedAt()
}

/**
 * Whether the end of a run that is over is no news: an answer has told it. Of a run that `kovo scan` recorded, Kovo knows that, also after
 * an update. Of any other run without a mark nobody may have recorded it, so one that is older than this Kovo is no news either. The
 * server gives no time of an end, but it writes the last report there. A run without one counts as news.
 * @param {string} home @param {string} runId @param {any} data its `runData`
 */
export function isOldEnd(home, runId, data) {
  if (isTold(home, scanEnd(runId, data))) return true
  const record = readScan(home, runId)
  return record === null ? isOlderThanKovo(data) : record.answered === true
}

/**
 * The answer about that end that also writes the files of the run. Apart from {@link scanEnd}: an answer about something else, or a scan
 * that ran out of time, tells the end and writes none. @param {string} runId @param {any} data @returns {import('./told.mjs').End}
 */
export const scanFiles = (runId, data) => ({ thing: filesThing(runId), mark: scanEnd(runId, data).mark })

/** That run is at work: its next end is another one, with files of its own. @param {string} home @param {string} runId */
export const forgetScanEnd = (home, runId) => [scanThing(runId), filesThing(runId)].forEach(thing => forgetTold(home, thing))

/**
 * Whether the files of a run that is over are the user's by now: an answer has written them. An earlier Kovo may have told the end without
 * a mark for the files, so those of an old end from before this Kovo count as written too; an end that nobody has told has none yet.
 * @param {string} home @param {string} runId @param {any} data its `runData`
 */
export const hadFiles = (home, runId, data) =>
  isTold(home, scanFiles(runId, data)) || (isOlderThanKovo(data) && isOldEnd(home, runId, data))

/**
 * The runs that a `kovo scan` of this computer made at the server at `url`, without those whose last end has been told, and those whose
 * `kovo scan` is at work: it tells that itself. @param {string} home @param {string} url
 */
export function untoldScans(home, url) {
  if (!existsSync(folder(home))) return []
  const runs = readdirSync(folder(home)).filter(name => name.endsWith('.json')).map(name => name.slice(0, -'.json'.length))
  return runs.filter(runId => {
    const told = toldMark(home, scanThing(runId))
    if (told === GONE || told?.startsWith('over ')) return false
    return readScan(home, runId)?.url === url && !isScanAtWork(home, runId)
  })
}
