// The one place that knows whether a `kovo wait` of the coding agent is there: each has a file of its own in `<kovoHome>/run` while it
// waits. The process that brings what it waits for (the sign-in's listener, `kovo setup --key-prompt`) reads there whether the agent
// goes on by itself. A wait that was killed leaves its file, which then names no live process.
import { randomUUID } from 'node:crypto'
import { mkdirSync, readdirSync, rmSync } from 'node:fs'
import { uptime } from 'node:os'
import { join } from 'node:path'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'
import { lockHolder, lockRecord } from './setup-lock.mjs'

const PREFIX = 'agent-wait-'

/**
 * @typedef {'model_key'} WaitedFor what a wait is for; the lab, the admin step and scans come next
 * @typedef {import('./setup-lock.mjs').LockRecord & { waitsFor: WaitedFor, cameAt?: string }} WaitRecord `cameAt`: when what it waited
 *   for came. The wait ends then, often before the process that brought it has told the user, so the file stays
 */

/** What an agent runs once the user has the link, or the line for the key. */
export const WAIT_COMMAND = 'kovo wait --json'

/** What the user reads in place of "tell your agent" while a wait is there. */
export const AGENT_GOES_ON = 'Your coding agent goes on by itself. If it does not, write there: continue the Kovo setup.'

const runFolder = home => join(home, 'run')

/** @param {string} home @returns {string[]} */
function waitFiles(home) {
  try {
    const names = readdirSync(runFolder(home)).filter(name => name.startsWith(PREFIX) && name.endsWith('.json'))
    return names.map(name => join(runFolder(home), name))
  } catch (error) {
    if (error?.code === 'ENOENT') return []
    throw error
  }
}

/** @param {string} file @returns {WaitRecord | null} null: it is gone, or damaged */
function readWait(file) {
  try {
    return JSON.parse(readPrivateFile(file))
  } catch (error) {
    if (error?.code === 'ENOENT' || error instanceof SyntaxError) return null
    throw error
  }
}

/** Whether the very process that wrote `file` still waits. A pid from before this start of the computer names another one. */
const stillWaits = file => {
  const owner = lockHolder(file, process.pid, 'held')
  return owner !== null && Date.parse(owner.startedAt) >= Date.now() - uptime() * 1000
}

/**
 * This process waits from now on. The files of waits that are over go.
 * @param {string} home @param {WaitedFor} waitsFor
 * @returns {{ came: () => void, end: () => void }} `came`: what it waited for is there; `end`: the wait is over
 */
export function startWait(home, waitsFor) {
  mkdirSync(runFolder(home), { recursive: true, mode: 0o700 })
  for (const file of waitFiles(home)) if (!stillWaits(file)) rmSync(file, { force: true })
  const file = join(runFolder(home), `${PREFIX}${randomUUID()}.json`)
  /** @type {WaitRecord} */
  const record = { ...lockRecord(process.pid, Date.now()), waitsFor }
  const write = (/** @type {WaitRecord} */ value) => writePrivateFile(file, `${JSON.stringify(value)}\n`)
  write(record)
  let kept = false
  return {
    came: () => {
      kept = true
      write({ ...record, cameAt: new Date().toISOString() })
    },
    end: () => {
      if (!kept) rmSync(file, { force: true })
    },
  }
}

/**
 * Whether the agent goes on by itself once `waitsFor` is there: a wait for it is at work, or got it while this process ran. This
 * process is the one that brought it, so that wait ended because of it.
 * @param {string} home @param {WaitedFor} waitsFor @param {number} [since] when this process started
 */
export const agentWaits = (home, waitsFor, since = Date.now() - process.uptime() * 1000) =>
  waitFiles(home).some(file => {
    const record = readWait(file)
    if (record?.waitsFor !== waitsFor) return false
    return record.cameAt === undefined ? stillWaits(file) : Date.parse(record.cameAt) >= since
  })
