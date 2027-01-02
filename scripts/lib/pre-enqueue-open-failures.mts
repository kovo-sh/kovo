/**
 * The open failed pre-enqueue check of each branch: `<queue dir>/pre-enqueue-open-failures/<branch>.json`, one record per
 * branch. The verdict ledger (pre-enqueue-deferral.mts) is keyed by head, and a re-check replaces its row; this record
 * outlives the head, so the repair of a refused branch still knows which test files failed.
 *
 * Writer: pre-enqueue-deferral.mts, beside the verdict row. A check that failed on test files of the branch's own replaces
 * the record and a passed one removes it. Every other outcome leaves it: no verdict, or a failure that names no such file
 * (a type error says nothing about the tests that failed before it).
 * Reader: gate-failure-history.mts, which also closes the record of a branch that landed or was dropped since.
 *
 * `pre-enqueue-open-container-failures/<branch>.json` is the same record for a check that ended with the reason
 * `docker-suite`: a container suite of the branch failed. It is a record of its own because a later failure on other tests
 * replaces the first one, and says nothing about the containers. While it stands, a check whose container suites gave way
 * to a landing's does not let the branch share a group (`preEnqueueStanding`).
 *
 * A leaf (node builtins only) on purpose, like merge-train-failure-ledger.mts: the reader sits in the gate selector's
 * static closure (`gateSelectorFiles`).
 */
import { mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'

/** The directory of each kind of record. */
const OPEN_FAILURES_DIR = {
  tests: 'pre-enqueue-open-failures',
  containers: 'pre-enqueue-open-container-failures',
} as const
export type OpenFailureKind = keyof typeof OPEN_FAILURES_DIR
const RECORD_SUFFIX = '.json'

export interface OpenCheckFailure {
  /** When the check's verdict was recorded. */
  readonly at: string
  readonly branch: string
  readonly sha: string
  /** The main the check merged the head with; null when it named none (the branch's own files are then unknown). */
  readonly main: string | null
  readonly failedTests: readonly string[]
}

const recordPath = (queueDir: string, kind: OpenFailureKind, branch: string): string =>
  join(queueDir, OPEN_FAILURES_DIR[kind], `${encodeURIComponent(branch)}${RECORD_SUFFIX}`)

/** Replace the branch's record (a sibling renamed over it: a reader never sees a torn one from this writer). */
export function writeOpenCheckFailure(
  queueDir: string,
  kind: OpenFailureKind,
  failure: OpenCheckFailure,
): void {
  const file = recordPath(queueDir, kind, failure.branch)
  mkdirSync(dirname(file), { recursive: true })
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`
  writeFileSync(tmp, `${JSON.stringify(failure)}\n`)
  renameSync(tmp, file)
}

export function clearOpenCheckFailure(
  queueDir: string,
  kind: OpenFailureKind,
  branch: string,
): void {
  rmSync(recordPath(queueDir, kind, branch), { force: true })
}

/** The record in `text`; throws on a malformed one. */
function parseRecord(text: string): OpenCheckFailure {
  const o = JSON.parse(text) as Partial<Record<keyof OpenCheckFailure, unknown>> | null
  const { at, branch, sha, main, failedTests } = o ?? {}
  if (
    typeof at !== 'string' ||
    Number.isNaN(Date.parse(at)) ||
    typeof branch !== 'string' ||
    typeof sha !== 'string' ||
    (main !== null && typeof main !== 'string') ||
    !Array.isArray(failedTests) ||
    !failedTests.every((t): t is string => typeof t === 'string')
  )
    throw new Error('malformed open check failure')
  return { at, branch, sha, main, failedTests }
}

/** The record in `file`; null when there is none, `unreadable` when it is damaged or cannot be read. */
function readRecord(file: string): OpenCheckFailure | 'unreadable' | null {
  try {
    return parseRecord(readFileSync(file, 'utf8'))
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT' ? null : 'unreadable'
  }
}

export const readOpenCheckFailure = (
  queueDir: string,
  kind: OpenFailureKind,
  branch: string,
): OpenCheckFailure | 'unreadable' | null => readRecord(recordPath(queueDir, kind, branch))

/** Every branch's record of failed tests; null when nothing was ever recorded here. A damaged one is counted, never thrown. */
export function readOpenCheckFailures(
  queueDir: string,
): { readonly failures: readonly OpenCheckFailure[]; readonly unreadable: number } | null {
  const dir = join(queueDir, OPEN_FAILURES_DIR.tests)
  let names: string[]
  try {
    names = readdirSync(dir)
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT' ? null : { failures: [], unreadable: 1 }
  }
  const failures: OpenCheckFailure[] = []
  let unreadable = 0
  for (const name of names.sort()) {
    if (!name.endsWith(RECORD_SUFFIX)) continue // a writer's sibling before its rename
    const record = readRecord(join(dir, name))
    if (record === 'unreadable') unreadable += 1
    else if (record !== null) failures.push(record) // null: removed since the listing (its branch passed)
  }
  return { failures, unreadable }
}
