/**
 * Recorded gate failures: the test files the merge train already saw FAIL for a change, and the source files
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
 * A branch's last failed pre-enqueue check is such an open failure too (pre-enqueue-open-failures.mts; it leaves no
 * ticket): one record per branch, closed by a passing check, or here once the branch landed or was dropped at or after
 * it. Its overlap key is the same diff, against the main the check merged with.
 *
 * Recent failures of other branches (`recent`; merge gates only): the test files that failed ANY branch's merge gate in the last 24h, from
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
 *   - `none`: no state exists: selection is exactly the budgeted one.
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
import {
  type OpenCheckFailure,
  readOpenCheckFailure,
  readOpenCheckFailures,
} from './pre-enqueue-open-failures.mts'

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
  /** GATE_FAILED tickets and failed checks (or an unparseable queue file / ledger) whose record could not be resolved. */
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
  /** The checked branch has an open merge-gate failure of its own (`hasOpenGateFailure`); absent: it has none. */
  readonly ownGateFailed?: true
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
  const checks = readOpenCheckFailures(stateDir)
  if (!existsSync(queueFile) && !existsSync(join(stateDir, LEDGER_FILE)) && checks === null)
    return NO_GATE_FAILURE_HISTORY
  const queue = readQueue(queueFile)
  const landedAt = landedStreams(queue.entries)
  const tickets = openFailures(root, queue.entries, landedAt, changedFilesOf)
  const open = (checks?.failures ?? []).filter(f => isOpenCheck(f, queue, landedAt))
  const failedChecks = checkRecords(root, open, changedFilesOf)
  const others = recentFailures(root, stateDir, checked)
  const unreadable =
    queue.unreadable +
    tickets.unreadable +
    (checks?.unreadable ?? 0) +
    failedChecks.unreadable +
    others.unreadable
  const records = [...tickets.records, ...failedChecks.records]
  return { kind: 'local', ...others, records, unreadable }
}

/**
 * Whether a merge gate failed the stream of `branch` and that failure is still open (module doc). Unlike a record it needs
 * no changed files, and a failed pre-enqueue check does not count.
 */
export function hasOpenGateFailure(env: Env, branch: string): boolean {
  const { entries } = readQueue(
    join(resolveMergeTrainQueueDir({ ...env }), 'merge-train-queue.json'),
  )
  const landedAt = landedStreams(entries)
  const stream = streamKeyOf(branch)
  return entries.some(
    e =>
      isObj(e) &&
      (e.branch === branch || streamOf(e) === stream) &&
      isOpenFailure(e, landedAt) &&
      isObj(e.failure) &&
      e.failure.status === 'GATE_FAILED',
  )
}

interface QueueState {
  readonly entries: readonly unknown[]
  /** Operator drops, the latest per branch (merge-train-operator-drop.mts). */
  readonly drops: readonly unknown[]
  readonly unreadable: number
}

/** The queue file (missing: empty; torn / corrupt: empty and counted, so the selection stays budgeted). */
function readQueue(file: string): QueueState {
  if (!existsSync(file)) return { entries: [], drops: [], unreadable: 0 }
  let q: { entries?: unknown; drops?: unknown } | null
  try {
    q = JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    return { entries: [], drops: [], unreadable: 1 }
  }
  if (!Array.isArray(q?.entries)) return { entries: [], drops: [], unreadable: 1 }
  return { entries: q.entries, drops: Array.isArray(q.drops) ? q.drops : [], unreadable: 0 }
}

/** Still open: its stream did not land, and nobody dropped or retired the branch, at or after the failed check. */
function isOpenCheck(
  f: OpenCheckFailure,
  queue: QueueState,
  landedAt: ReadonlyMap<string, number>,
): boolean {
  const failed = Date.parse(f.at)
  const ofBranch = (e: unknown): e is Record<string, unknown> => isObj(e) && e.branch === f.branch
  const ticket = queue.entries.find(ofBranch)
  const landed = landedAt.get(ticket ? streamOf(ticket) : streamKeyOf(f.branch))
  if (landed !== undefined && landed >= failed) return false
  if (ticket?.state === 'superseded' && updatedMs(ticket) >= failed) return false
  return !queue.drops.some(d => ofBranch(d) && Date.parse(String(d.at)) >= failed)
}

/**
 * Whether a container suite of `branch` failed in a check and nothing closed that record since: no passed check, and no
 * landing or drop (`isOpenCheck`). A record that cannot be read stands.
 */
export function containerFailureStands(queueDir: string, branch: string): boolean {
  const record = readOpenCheckFailure(queueDir, 'containers', branch)
  if (record === null || record === 'unreadable') return record !== null
  const queue = readQueue(join(queueDir, 'merge-train-queue.json'))
  return isOpenCheck(record, queue, landedStreams(queue.entries))
}

type OpenRecords = Pick<LocalGateFailures, 'records' | 'unreadable'>

/** The open failed checks, each keyed by its own changed files. */
function checkRecords(
  root: string,
  open: readonly OpenCheckFailure[],
  changedFilesOf: ChangedFilesOf,
): OpenRecords {
  const records: RecordedGateFailure[] = []
  for (const { main, sha, failedTests } of open) {
    const known = main !== null && SHA_RE.test(main) && SHA_RE.test(sha)
    const changedFiles = known ? changedFilesOf(root, main, sha) : null
    if (changedFiles) records.push({ changedFiles, failedTests })
  }
  return { records, unreadable: open.length - records.length }
}

/** The queue's OPEN GATE_FAILED tickets, each keyed by its own changed files. */
function openFailures(
  root: string,
  entries: readonly unknown[],
  landedAt: ReadonlyMap<string, number>,
  changedFilesOf: ChangedFilesOf,
): OpenRecords {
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
