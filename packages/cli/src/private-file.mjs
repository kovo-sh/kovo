// Owner-only state files under `<kovoHome>` (job records, the sign-in state and pidfile, the setup lock), written
// atomically: a same-directory tmp file renamed over the target, so a reader sees the old or the new contents only.
//
// Windows refuses a rename over a file another process has open and briefly refuses opens of a file being replaced,
// answering EPERM / EACCES / EBUSY. Kovo's own readers hold a file only for one read: the CLI opens it with every sharing
// mode, and the "Kovo setup" window (`resume.ps1`) reads `setup-state.json` every 2 s without sharing deletes. Neither sharing
// mode allows the rename while the file is open, so, like graceful-fs, both sides retry those codes with a bounded backoff
// on win32 only; everywhere else they are real errors. A virus scanner or a busy disk can keep a file open for longer than a
// reader does, so a write that must not get lost ({@link MUST_LAND_MS}) waits longer than one that only shows progress.
import { randomUUID } from 'node:crypto'
import { accessSync, constants, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'

/** Error codes Windows returns while another process holds the file open; transient there, real errors elsewhere. */
const WIN32_TRANSIENT = new Set(['EPERM', 'EACCES', 'EBUSY'])
/** Total time one operation keeps retrying a transient code (readers hold the file for milliseconds). */
const WIN32_RETRY_BUDGET_MS = 2_000
/** The same for a write whose loss would lose setup's progress or a job's result. */
export const MUST_LAND_MS = 30_000
const WIN32_BACKOFF_STEP_MS = 10
const WIN32_BACKOFF_MAX_MS = 100

/**
 * @typedef {{ platform: NodeJS.Platform, rename: (from: string, to: string) => void,
 *   read: (file: string) => string, sleep: (ms: number) => void }} PrivateFilePort
 */

const sleepCell = new Int32Array(new SharedArrayBuffer(4))
/** @type {PrivateFilePort} */
const HOST = {
  platform: process.platform,
  rename: (from, to) => renameSync(from, to),
  read: file => readFileSync(file, 'utf8'),
  // Synchronous wait: callers are synchronous and the waits are a few ms; no timer or handle is left behind.
  sleep: ms => void Atomics.wait(sleepCell, 0, 0, ms),
}

/**
 * Run `op`, retrying Windows' transient sharing errors with a linear backoff until `budgetMs` is spent; the last error is
 * rethrown unchanged.
 * @template T @param {() => T} op @param {PrivateFilePort} [port] injected in tests @param {number} [budgetMs] @returns {T}
 */
export function retryWhileOpen(op, port = HOST, budgetMs = WIN32_RETRY_BUDGET_MS) {
  let waited = 0
  for (let attempt = 1; ; attempt++) {
    try {
      return op()
    } catch (error) {
      const delay = Math.min(attempt * WIN32_BACKOFF_STEP_MS, WIN32_BACKOFF_MAX_MS)
      const transient = port.platform === 'win32' && WIN32_TRANSIENT.has(error?.code)
      if (!transient || waited + delay > budgetMs) throw error
      port.sleep(delay)
      waited += delay
    }
  }
}

/**
 * Rename `tmp` over `file`, which another Kovo process may be reading. For files that must not lose the write.
 * @param {string} tmp @param {string} file @param {PrivateFilePort} [port] injected in tests
 */
export function replaceFile(tmp, file, port = HOST) {
  retryWhileOpen(() => port.rename(tmp, file), port, MUST_LAND_MS)
}

/**
 * Atomic owner-only (0600) write of `text` to `file`.
 * @param {string} file @param {string} text @param {PrivateFilePort} [port] injected in tests
 * @param {number} [budgetMs] how long to wait on Windows while another process has `file` open
 */
export function writePrivateFile(file, text, port = HOST, budgetMs = WIN32_RETRY_BUDGET_MS) {
  const tmp = `${file}.${randomUUID()}`
  try {
    writeFileSync(tmp, text, { mode: 0o600, flag: 'wx' })
    retryWhileOpen(() => port.rename(tmp, file), port, budgetMs)
  } finally {
    rmSync(tmp, { force: true })
  }
}

/**
 * Read a file written by {@link writePrivateFile}, retrying Windows' transient sharing errors so a reader never
 * mistakes a concurrent replace for a failure. Other errors (ENOENT included) are thrown unchanged.
 * @param {string} file @param {PrivateFilePort} [port] injected in tests @returns {string}
 */
export function readPrivateFile(file, port = HOST) {
  return retryWhileOpen(() => port.read(file), port)
}

/** @typedef {{ file: string, owner: string }} Unreadable a file that this user may not read, and whose it is */

/**
 * The first of these files that is there and that this user may not read: `sudo kovo` leaves such files of root's in the user's own folder.
 * On Windows the system says that only to who opens the file, and there is no `sudo`: none. @param {string[]} files
 * @returns {Unreadable | null}
 */
export function firstUnreadable(files) {
  for (const file of files) {
    try {
      accessSync(file, constants.R_OK)
    } catch (error) {
      if (error?.code === 'ENOENT') continue
      const uid = error?.code === 'EACCES' ? statSync(file, { throwIfNoEntry: false })?.uid : null
      if (uid === null) throw error
      if (uid !== undefined) return { file, owner: uid === 0 ? 'root' : `the user with the number ${uid}` }
    }
  }
  return null
}
