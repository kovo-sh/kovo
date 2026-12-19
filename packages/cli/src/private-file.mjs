// Owner-only state files under `<kovoHome>` (job records, the sign-in state and pidfile, the setup lock), written
// atomically: a same-directory tmp file renamed over the target, so a reader sees the old or the new contents only.
//
// Windows refuses a rename over a file another process has open (`kovo setup` re-reads a job record every 500 ms) and
// briefly refuses opens of a file being replaced, answering EPERM / EACCES / EBUSY. Like graceful-fs, both sides
// retry those codes with a short, bounded backoff on win32 only; everywhere else they are real errors.
import { randomUUID } from 'node:crypto'
import { readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'

/** Error codes Windows returns while another process holds the file open; transient there, real errors elsewhere. */
const WIN32_TRANSIENT = new Set(['EPERM', 'EACCES', 'EBUSY'])
/** Total time one operation keeps retrying a transient code (readers hold the file for milliseconds). */
const WIN32_RETRY_BUDGET_MS = 2_000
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
  rename: renameSync,
  read: file => readFileSync(file, 'utf8'),
  // Synchronous wait: callers are synchronous and the waits are a few ms; no timer or handle is left behind.
  sleep: ms => void Atomics.wait(sleepCell, 0, 0, ms),
}

/**
 * Run `op`, retrying Windows' transient sharing errors with a linear backoff until {@link WIN32_RETRY_BUDGET_MS}
 * is spent; the last error is rethrown unchanged.
 * @template T @param {PrivateFilePort} port @param {() => T} op @returns {T}
 */
function withWin32Retry(port, op) {
  let waited = 0
  for (let attempt = 1; ; attempt++) {
    try {
      return op()
    } catch (error) {
      const delay = Math.min(attempt * WIN32_BACKOFF_STEP_MS, WIN32_BACKOFF_MAX_MS)
      const transient = port.platform === 'win32' && WIN32_TRANSIENT.has(error?.code)
      if (!transient || waited + delay > WIN32_RETRY_BUDGET_MS) throw error
      port.sleep(delay)
      waited += delay
    }
  }
}

/**
 * Atomic owner-only (0600) write of `text` to `file`.
 * @param {string} file @param {string} text @param {PrivateFilePort} [port] injected in tests
 */
export function writePrivateFile(file, text, port = HOST) {
  const tmp = `${file}.${randomUUID()}`
  try {
    writeFileSync(tmp, text, { mode: 0o600, flag: 'wx' })
    withWin32Retry(port, () => port.rename(tmp, file))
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
  return withWin32Retry(port, () => port.read(file))
}
