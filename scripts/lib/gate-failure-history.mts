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
 * GATE_FAILED `failure.failedTests` field merge-train-settlement.mts `failureRecord` already read off the gate log
 * (`gateLogFailedTests`, minus main's own base-red tests). The gate log is not re-parsed here: a batch log also holds
 * its batch-mates' verdicts, which the per-ticket record already scoped.
 *
 * Only OPEN failures count: a ticket still `failed` whose stream (`slice.base`, else `streamKeyOf(stream || branch)`)
 * has no ticket that landed at or after the failure. Queue entries are never pruned, so a landed, dropped, superseded
 * or re-queued ticket's failure would otherwise force its once-failing tests to must-run forever; closed tickets are
 * skipped before their `git diff` runs.
 *
 * Recent failures of other branches (`recent`): the test files that failed ANY branch's merge gate in the last 24h, from
 * the failure-class ledger (merge-train-failure-ledger.mts, in the same dir), which a later landing does not erase.
 * They carry no overlap key: the selector considers one only when the failing branch is another stream than the one being
 * checked and the change can affect the test. A test that failed two or more other streams is must-run; one that failed a
 * single other stream competes for the wall-clock budget. Streams are counted, never retries or rebuilds of one. The checked tree's own branches (`ownBranches`) are the branch the caller
 * names, or (`CheckedStream` `head`) HEAD's branch plus every local branch HEAD contains and main does not: the
 * pre-enqueue scratch tree is a detached merge of the branch, so its tip is found through the refs the worktree shares.
 * When git names none, every recent failure counts as another branch's, which can only run more tests.
 *
 * Where a history comes from (`GateFailureHistory`):
 *   - `local`: this host's own train state.
 *   - `sent`: a pre-enqueue check placed on a pool node, which has no train state. The coordinator resolves its own
 *     history for the branch and sends the test names (`pre-enqueue-gate-failures.mts`); the node never reads its state.
 *     A dispatched worker's self-check gets the same (`worker-self-check-select.mts`).
 *   - `none`: neither state file exists: selection is exactly the budgeted one.
 * A ticket whose changed files cannot be resolved (unknown objects, no failed main sha) is counted as `unreadable` and
 * shown in the selection summary, never guessed; so is a malformed ledger, while a missing one is empty.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import {
  LEDGER_FILE,
  readRecentTestFailures,
  type RecentTestFailure,
} from './merge-train-failure-ledger.mts'
import { streamFamilyOf } from './merge-train-operator.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'

type Env = Readonly<Record<string, string | undefined>>

export interface RecordedGateFailure {
  /** Files the failed head changed against its gate's main (the overlap key). */
  readonly changedFiles: readonly string[]
  /** Test files the gate recorded failing for that head. */
  readonly failedTests: readonly string[]
}

/** The train state this host holds. */
export interface LocalGateFailures {
  readonly kind: 'local'
  readonly records: readonly RecordedGateFailure[]
  /** Test failures of every branch's gate in the last 24h (landed branches included). */
  readonly recent: readonly RecentTestFailure[]
  /** Branches of the checked tree (read only when `recent` is not empty). */
  readonly ownBranches: readonly string[]
  /** GATE_FAILED tickets (or an unparseable queue file / failure-class ledger) whose record could not be resolved. */
  readonly unreadable: number
}

/** The recorded failures one change may promote: test files only, sorted. */
export interface PromotableGateFailures {
  /** Tests that failed for an open change overlapping this one. */
  readonly overlap: readonly string[]
  /** Tests that recently failed the gates of two or more other streams (must-run when the change can affect them). */
  readonly recent: readonly string[]
  /** Tests that recently failed one other stream's gate (budgeted when the change can affect them). */
  readonly recentOnce: readonly string[]
  /** Records that could not be resolved. */
  readonly unreadable: number
}

/** A history the coordinator already resolved for the checked branch. */
export interface SentGateFailures extends PromotableGateFailures {
  readonly kind: 'sent'
}

export type GateFailureHistory = LocalGateFailures | SentGateFailures | { readonly kind: 'none' }

export const NO_GATE_FAILURE_HISTORY = Object.freeze({ kind: 'none' } as const)

/** The stream under check: the tree at HEAD (its branches come from git), or a branch the caller names. */
export type CheckedStream =
  | { readonly kind: 'head' }
  | { readonly kind: 'branch'; readonly branch: string }

const SHA_RE = /^[0-9a-f]{40}$/
/** Local: a shared helper module would join the gate selector's static closure (`gateSelectorFiles`). */
function assertNever(v: never): never {
  throw new Error(`unexpected gate failure history: ${JSON.stringify(v)}`)
}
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

/** HEAD's branch and every local branch HEAD contains but main does not (module doc). */
function branchesUnderCheck(root: string): string[] {
  const lines = (args: string[]): string[] => {
    const r = spawnSync('git', ['-C', root, ...args], { encoding: 'utf8' })
    return r.status === 0 ? r.stdout.split('\n').filter(Boolean) : []
  }
  const contained = ['--merged', 'HEAD', '--no-merged', 'refs/heads/main', 'refs/heads']
  const names = [
    ...lines(['symbolic-ref', '--quiet', '--short', 'HEAD']),
    ...lines(['for-each-ref', '--format=%(refname:lstrip=2)', ...contained]),
  ]
  return [...new Set(names)].sort()
}

function ownBranchesOf(root: string, checked: CheckedStream): string[] {
  switch (checked.kind) {
    case 'head':
      return branchesUnderCheck(root)
    case 'branch':
      return [checked.branch]
    default:
      return assertNever(checked)
  }
}

type RecentFailures = Pick<LocalGateFailures, 'recent' | 'ownBranches' | 'unreadable'>

/** The failure-class ledger's test failures in `stateDir` (missing: none; malformed: one unreadable record). */
function recentFailures(root: string, stateDir: string, checked: CheckedStream): RecentFailures {
  let recent: RecentTestFailure[]
  try {
    recent = readRecentTestFailures(stateDir, Date.now())
  } catch {
    return { recent: [], ownBranches: [], unreadable: 1 } // counted: the selection stays the budgeted one
  }
  const ownBranches = recent.length > 0 ? ownBranchesOf(root, checked) : []
  return { recent, ownBranches, unreadable: 0 }
}

/** The recorded gate failures of the merge-train state dir `env` resolves (module doc). */
export function readGateFailureHistory(
  root: string,
  env: Env,
  changedFilesOf: ChangedFilesOf = gitChangedFiles,
  checked: CheckedStream = { kind: 'head' },
): Exclude<GateFailureHistory, SentGateFailures> {
  const stateDir = resolveMergeTrainQueueDir({ ...env })
  const queueFile = join(stateDir, 'merge-train-queue.json')
  if (!existsSync(queueFile) && !existsSync(join(stateDir, LEDGER_FILE)))
    return NO_GATE_FAILURE_HISTORY
  const open = openFailures(root, queueFile, changedFilesOf)
  const others = recentFailures(root, stateDir, checked)
  const unreadable = open.unreadable + others.unreadable
  return { kind: 'local', ...others, records: open.records, unreadable }
}

/** The queue's OPEN GATE_FAILED tickets, each keyed by its own changed files. */
function openFailures(
  root: string,
  file: string,
  changedFilesOf: ChangedFilesOf,
): Pick<LocalGateFailures, 'records' | 'unreadable'> {
  if (!existsSync(file)) return { records: [], unreadable: 0 }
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
function overlappingFailures(history: LocalGateFailures, changed: readonly string[]): string[] {
  const mine = new Set(changed)
  const out = new Set<string>()
  for (const r of history.records)
    if (r.changedFiles.some(f => mine.has(f))) for (const t of r.failedTests) out.add(t)
  return [...out].sort()
}

const familyOf = (branch: string): string => streamFamilyOf(streamKeyOf(branch))

/** Sorted recent failing tests of other streams, split by how many; a `-r<N>` / `-v<N>` rebuild is the same stream. Pure. */
function recentFailuresElsewhere(
  history: LocalGateFailures,
): Pick<PromotableGateFailures, 'recent' | 'recentOnce'> {
  const own = new Set(history.ownBranches.map(familyOf))
  const streams = new Map<string, Set<string>>()
  for (const { branch, test } of history.recent) {
    const stream = familyOf(branch)
    if (own.has(stream)) continue
    streams.set(test, (streams.get(test) ?? new Set<string>()).add(stream))
  }
  const tests = [...streams.keys()].sort()
  return {
    recent: tests.filter(t => streams.get(t)!.size >= 2),
    recentOnce: tests.filter(t => streams.get(t)!.size === 1),
  }
}

/** What `history` may promote for a change of `changed`. Pure. */
export function promotableGateFailures(
  history: GateFailureHistory,
  changed: readonly string[],
): PromotableGateFailures {
  switch (history.kind) {
    case 'none':
      return { overlap: [], recent: [], recentOnce: [], unreadable: 0 }
    case 'sent':
      return history
    case 'local':
      return {
        overlap: overlappingFailures(history, changed),
        ...recentFailuresElsewhere(history),
        unreadable: history.unreadable,
      }
    default:
      return assertNever(history)
  }
}
