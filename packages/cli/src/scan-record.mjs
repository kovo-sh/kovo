// What `kovo scan` was asked, one file per run in `<kovoHome>/scans`. A coding agent's tool can cut the command off while the run goes on
// in Kovo's server, so `kovo wait` reads here how to give the answer that the scan would have given. It holds no secret.
import { existsSync, mkdirSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'
import { lockHolder, lockRecord } from './setup-lock.mjs'

/**
 * @typedef {{ failOn: string, projectId: string | null, budget: { kind: 'preset' | 'custom', preset: string | null, usd: number },
 *   target: object | null, personas: object | null, sarif: string | null, markdown: string | null }} ScanAsked what the answer needs of
 *   the call; `sarif`, `markdown`: the files it was to write, by their full path
 * @typedef {import('./setup-lock.mjs').LockRecord & { url: string, asked: ScanAsked, answered: boolean }} ScanRecord the process of that
 *   `kovo scan`; `answered`: somebody has got the answer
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

const write = (home, runId, /** @type {ScanRecord} */ record) => writePrivateFile(fileOf(home, runId), `${JSON.stringify(record)}\n`)

/** This process has made the run. @param {string} home @param {string} runId @param {string} url the server @param {ScanAsked} asked */
export function recordScan(home, runId, url, asked) {
  mkdirSync(folder(home), { recursive: true, mode: 0o700 })
  write(home, runId, { ...lockRecord(process.pid, Date.now()), url, asked, answered: false })
}

/** Somebody gets the answer about this run now. @param {string} home @param {string} runId */
export function scanAnswered(home, runId) {
  const record = readScan(home, runId)
  if (record !== null && !record.answered) write(home, runId, { ...record, answered: true })
}

/**
 * Whether the `kovo scan` that made the run is still at work: it approves the scope, and answers.
 * @param {string} home @param {string} runId
 */
export const isScanAtWork = (home, runId) =>
  readScan(home, runId)?.answered === false && lockHolder(fileOf(home, runId), process.pid, 'held') !== null

/** The runs of the server at `url` whose `kovo scan` was cut off before it answered. @param {string} home @param {string} url */
export function cutOffScans(home, url) {
  if (!existsSync(folder(home))) return []
  const runs = readdirSync(folder(home)).filter(name => name.endsWith('.json')).map(name => name.slice(0, -'.json'.length))
  return runs.filter(runId => {
    const record = readScan(home, runId)
    return record !== null && record.url === url && !record.answered && !isScanAtWork(home, runId)
  })
}
