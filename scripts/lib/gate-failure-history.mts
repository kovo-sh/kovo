/**
 * Recorded merge-gate failures: the test files the merge train already saw FAIL for a change, and the source files
 * that change touched. The preflight selector (`preflight-test-select.ts`) promotes a recorded failing test to
 * must-run (outside the wall-clock budget) when its change overlaps the diff being checked, so a wide diff whose own
 * suites rank far from the changed files never re-enqueues with the very suite that failed deferred again.
 *
 * Key: changed-file overlap. A record is the changed files of the failed head (`git diff --name-only
 * <failedMainSha>...<sha>`, the branch's own side) and its failing tests. Overlap covers a re-enqueue of the same
 * branch and a renamed re-dispatch (`<stream>-v2`) of the same fix alike, which a branch-name key would miss.
 *
 * Source: the merge-train queue's tickets (`<queue dir>/merge-train-queue.json`, `resolveMergeTrainQueueDir`), whose
 * GATE_FAILED `failure.failedTests` field merge-train-queue.mjs `failureRecord` already read off the gate log
 * (`gateLogFailedTests`, minus main's own base-red tests). The gate log is not re-parsed here: a batch log also holds
 * its batch-mates' verdicts, which the per-ticket record already scoped.
 *
 * Only OPEN failures count: a ticket still `failed` whose stream (`slice.base`, else `streamKeyOf(stream || branch)`)
 * has no ticket that landed at or after the failure. Queue entries are never pruned, so a landed, dropped, superseded
 * or re-queued ticket's failure would otherwise force its once-failing tests to must-run forever; closed tickets are
 * skipped before their `git diff` runs.
 *
 * No queue file (a pool worker running worker-self-check.sh has no train state) is an empty history: selection is
 * exactly the budgeted one. A ticket whose changed files cannot be resolved (unknown objects, no failed main sha) is
 * counted as `unreadable` and shown in the selection summary, never guessed.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'

type Env = Readonly<Record<string, string | undefined>>

export interface RecordedGateFailure {
  /** Files the failed head changed against its gate's main (the overlap key). */
  readonly changedFiles: readonly string[]
  /** Test files the gate recorded failing for that head. */
  readonly failedTests: readonly string[]
}

export interface GateFailureHistory {
  readonly records: readonly RecordedGateFailure[]
  /** GATE_FAILED tickets (or an unparseable queue file) whose record could not be resolved. */
  readonly unreadable: number
}

export const NO_GATE_FAILURE_HISTORY: GateFailureHistory = Object.freeze({
  records: [],
  unreadable: 0,
})

const SHA_RE = /^[0-9a-f]{40}$/
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null
const strings = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((s): s is string => typeof s === 'string' && s !== '') : []

/** `git diff --name-only -z base...head` in `root`; null when git cannot answer. */
export type ChangedFilesOf = (root: string, base: string, head: string) => string[] | null

const gitChangedFiles: ChangedFilesOf = (root, base, head) => {
  const r = spawnSync(
    'git',
    ['-C', root, 'diff', '--name-only', '--no-renames', '-z', `${base}...${head}`],
    {
      encoding: 'utf8',
      maxBuffer: 32 << 20,
    },
  )
  return r.status === 0 ? r.stdout.split('\0').filter(Boolean) : null
}

/** A ticket's stream identity: its declared re-slice base, else its canonical stream key (merge-train-reslice). */
function streamOf(e: Record<string, unknown>): string {
  const slice = e.slice
  if (isObj(slice) && typeof slice.base === 'string' && slice.base !== '') return slice.base
  const name = typeof e.stream === 'string' && e.stream !== '' ? e.stream : e.branch
  return typeof name === 'string' ? streamKeyOf(name) : ''
}

const updatedMs = (e: Record<string, unknown>): number =>
  typeof e.updatedAt === 'string' ? Date.parse(e.updatedAt) : Number.NaN

/** Latest landing time per stream identity (a landed ticket with no parseable time counts as landed forever). */
function landedStreams(entries: readonly unknown[]): Map<string, number> {
  const out = new Map<string, number>()
  for (const e of entries) {
    if (!isObj(e) || e.state !== 'landed') continue
    const at = updatedMs(e)
    const key = streamOf(e)
    out.set(key, Math.max(out.get(key) ?? -Infinity, Number.isNaN(at) ? Infinity : at))
  }
  return out
}

/**
 * Still open: the ticket itself sits `failed` (not landed, dropped, superseded or re-queued) and no ticket of its
 * stream (a re-slice or renamed re-dispatch included) landed at or after its failure.
 */
function isOpenFailure(e: Record<string, unknown>, landedAt: ReadonlyMap<string, number>): boolean {
  if (e.state !== 'failed') return false
  const landed = landedAt.get(streamOf(e))
  if (landed === undefined) return true
  const failed = updatedMs(e)
  return !Number.isNaN(failed) && landed < failed
}

/** The recorded GATE_FAILED tickets of the merge-train queue `env` resolves (module doc). */
export function readGateFailureHistory(
  root: string,
  env: Env,
  changedFilesOf: ChangedFilesOf = gitChangedFiles,
): GateFailureHistory {
  const file = join(resolveMergeTrainQueueDir({ ...env }), 'merge-train-queue.json')
  if (!existsSync(file)) return NO_GATE_FAILURE_HISTORY
  let entries: unknown
  try {
    entries = (JSON.parse(readFileSync(file, 'utf8')) as { entries?: unknown })?.entries
  } catch {
    return { records: [], unreadable: 1 } // a torn / corrupt queue file: counted, the selection stays budgeted
  }
  if (!Array.isArray(entries)) return { records: [], unreadable: 1 }
  const landedAt = landedStreams(entries)
  const records: RecordedGateFailure[] = []
  let unreadable = 0
  for (const e of entries) {
    if (!isObj(e) || !isOpenFailure(e, landedAt)) continue // closed tickets: no git diff, never promoted
    const f = e.failure
    if (!isObj(f) || f.status !== 'GATE_FAILED') continue
    const failedTests = strings(f.failedTests)
    if (failedTests.length === 0) continue
    const { sha, failedMainSha } = f
    const changed =
      typeof sha === 'string' &&
      SHA_RE.test(sha) &&
      typeof failedMainSha === 'string' &&
      SHA_RE.test(failedMainSha)
        ? changedFilesOf(root, failedMainSha, sha)
        : null
    if (!changed) {
      unreadable += 1
      continue
    }
    records.push({ changedFiles: changed, failedTests })
  }
  return { records, unreadable }
}

/** Sorted recorded failing tests whose failed change overlaps `changed`. Pure. */
export function promotedGateFailures(
  history: GateFailureHistory,
  changed: readonly string[],
): string[] {
  const mine = new Set(changed)
  const out = new Set<string>()
  for (const r of history.records)
    if (r.changedFiles.some(f => mine.has(f))) for (const t of r.failedTests) out.add(t)
  return [...out].sort()
}
