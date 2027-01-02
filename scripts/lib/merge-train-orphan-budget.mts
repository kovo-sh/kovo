/**
 * Merge-train orphan sweep (merge-train-orphan-sweep.mts): the spent repair budget. A branch whose budget is spent is
 * surfaced ORPHAN_REPAIR_EXHAUSTED (`surfaceExhausted`: print + --status ledger record) instead of re-dispatched.
 *
 * The CONFLICT_DEFERRED budget is re-armed by data rather than a count. Every spawned conflict repair records main's sha and the paths its head conflicts on there
 * (`orphanRepairConflict`; `git merge-tree`, the train's own conflict primitive). A spent CONFLICT_DEFERRED ticket
 * becomes eligible again only when main has since changed at least one of its conflicting files: those recorded at the
 * attempt, or those its current head conflicts on now. The sweep then refunds the branch's budget
 * (`ORPHAN_REPAIR_REARMED`) and the next attempt records afresh. Main moving only other files never re-arms it, so the
 * budget is one attempt per (branch head, conflicting-file set) and ORPHAN_REPAIR_EXHAUSTED fires once per such pair
 * (`exhaustedSurfaced`). Fails closed to a spent budget: an attempt whose main or conflict set was unreadable records
 * nothing (never re-armed), and a main diff git names no verdict for keeps the record and the ticket spent for that
 * sweep (`ORPHAN_REPAIR_REARM_UNREADABLE`; an infra fault, retried on the next sweep, never settled).
 * GATE_FAILED keeps its bounded repair-and-escalate decision; the other statuses keep the one-per-branch budget.
 */
import { gitVerdict, trainGit } from './merge-infra-git.mts'
import { git, recordOrphanRepairFailure } from './merge-train-orphan-lock.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'
import type { EscalateDecision } from './kovo-dispatch-gate-repair.mts'
import { MERGE_STATUS } from './merge-status.mts'
import { assertNever, settleRow } from './merge-infra-verdict.mts'
import type { QueueEntry } from './merge-train-orphan-sweep.mts'

/** main's sha when a conflict repair was spawned + the sorted paths the head conflicted on against it. */
export interface ConflictAttempt {
  readonly mainSha: string
  readonly files: readonly string[]
}

type Env = Record<string, string | undefined>
type Say = (line: string) => void
type Entry = QueueEntry & { orphanRepairDispatch?: unknown }
type WithQueue = <T>(file: string, mutate: (q: { entries: Entry[] }) => T) => T

const MAIN = 'refs/heads/main'
/** Every repair marker of a ticket: cleared when it lands or its repair budget is refunded. */
export const REPAIR_MARKERS = [
  'orphanRepairAt',
  'orphanRepairSha',
  'orphanRepairPendingAt',
  'orphanRepairPendingSha',
  'orphanRepairExhaustedSha',
  'orphanRepairExhaustedFiles',
  'orphanRepairConflict',
  'orphanRepairDispatch',
  'orphanRepairInfraFaults',
  'orphanRepairRounds',
  'orphanRepairEscalation',
] as const
/** The spent-budget markers a re-arm clears (round and infra-fault counts are kept). */
const REARM_CLEARS = [
  'orphanRepairAt',
  'orphanRepairSha',
  'orphanRepairExhaustedSha',
  'orphanRepairExhaustedFiles',
  'orphanRepairConflict',
] as const

/**
 * Sorted paths merging `head` into `main` conflicts on ([] = merges cleanly); null when git merge-tree errored. Its
 * own reader (not merge-train-manifest-conflict `mergeTreeConflictPaths`): that module's imports reach this sweep.
 */
function conflictPaths(repo: string, main: string, head: string): string[] | null {
  const argv = ['merge-tree', '--write-tree', '--name-only', '--no-messages', main, head]
  // merge-tree --write-tree: 0 clean, 1 conflicts; any other end names no verdict.
  const r = gitVerdict(trainGit(repo, argv, process.env), 'git merge-tree', [0, 1])
  if (r.kind !== 'verdict') return null
  if (r.code === 0) return []
  return [...new Set(r.stdout.split('\n').filter(Boolean).slice(1))].sort() // line 1: the tree id
}

/** The record a spawned CONFLICT_DEFERRED repair carries (undefined: another status, or main / merge-tree unreadable). */
export function conflictAttempt(
  repo: string,
  e: Pick<QueueEntry, 'status' | 'sha'>,
): ConflictAttempt | undefined {
  if (e.status !== MERGE_STATUS.CONFLICT_DEFERRED) return undefined
  const mainSha = git(repo, ['rev-parse', '--verify', '--quiet', `${MAIN}^{commit}`])
  const files = mainSha ? conflictPaths(repo, mainSha, e.sha) : null
  return mainSha && files ? { mainSha, files } : undefined
}

/** A failed CONFLICT_DEFERRED ticket whose repair was dispatched and has been reconciled. */
const spentConflict = (e: Entry) =>
  e.state === 'failed' &&
  e.status === MERGE_STATUS.CONFLICT_DEFERRED &&
  e.orphanRepairSha !== undefined &&
  !e.orphanRepairDispatch

const sameFiles = (a: readonly string[], b: readonly string[]) =>
  a.length === b.length && a.every((f, i) => f === b[i])

/** This failing (sha, conflict set) was already surfaced ORPHAN_REPAIR_EXHAUSTED (`current`: rearmConflictRepairs). */
export const exhaustedSurfaced = (e: QueueEntry, current: ReadonlyMap<string, readonly string[]>) =>
  e.orphanRepairExhaustedSha === e.sha &&
  (e.status !== MERGE_STATUS.CONFLICT_DEFERRED ||
    sameFiles(e.orphanRepairExhaustedFiles ?? [], current.get(e.branch) ?? []))

/**
 * Re-arm every spent CONFLICT_DEFERRED ticket whose conflicting files main changed since its attempt (queue file and
 * this sweep's snapshot `entries`). Returns the conflict set each still-spent one has against main now (the
 * ORPHAN_REPAIR_EXHAUSTED key; an unreadable set is []).
 */
export function rearmConflictRepairs(o: {
  repo: string
  file: string
  entries: Entry[]
  withQueue: WithQueue
  say: Say
}): Map<string, readonly string[]> {
  const current = new Map<string, readonly string[]>()
  for (const e of o.entries) {
    if (!spentConflict(e)) continue
    const now = conflictPaths(o.repo, MAIN, e.sha) ?? []
    const touched = mainTouched(o, e, now)
    const stamp = e.orphanRepairAt
    const rearmed =
      touched.length > 0 &&
      o.withQueue(o.file, q => {
        const cur = q.entries.find(x => x.branch === e.branch)
        if (!cur || cur.sha !== e.sha || cur.orphanRepairAt !== stamp || !spentConflict(cur))
          return false
        for (const k of REARM_CLEARS) delete cur[k]
        return true
      })
    if (!rearmed) {
      current.set(e.branch, now)
      continue
    }
    for (const k of REARM_CLEARS) delete e[k] // this sweep's snapshot: owed a repair below
    o.say(
      `merge-train: ORPHAN_REPAIR_REARMED branch=${e.branch} sha=${e.sha.slice(0, 12)} ` +
        `main_changed=${touched.join(',')}`,
    )
  }
  return current
}

/** Conflicting files (recorded at the attempt or conflicting `now`) main changed since the attempt's main sha. */
function mainTouched(o: { repo: string; say: Say }, e: Entry, now: readonly string[]): string[] {
  const attempt = e.orphanRepairConflict
  if (!attempt) return [] // attempted before the record existed, or its main was unreadable: stays spent
  const args = ['diff', '--name-only', '-z', '--no-renames', attempt.mainSha, MAIN]
  // `git diff` (no --exit-code) documents exit 0 only: any other end is an infra fault, never "main changed nothing".
  const r = gitVerdict(trainGit(o.repo, args, process.env), 'git diff', [0])
  if (r.kind !== 'verdict') {
    // No verdict this sweep: the record stays (retried next sweep) and the ticket stays spent meanwhile.
    const range = `${attempt.mainSha.slice(0, 12)}..main`
    o.say(
      `merge-train: ORPHAN_REPAIR_REARM_UNREADABLE branch=${e.branch} main_diff=${range} ` +
        `fault=${r.fault} detail=${JSON.stringify(r.detail)}`,
    )
    return []
  }
  const changed = r.stdout.trim()
  const conflicting = new Set([...attempt.files, ...now])
  return changed
    .split('\0')
    .filter(f => conflicting.has(f))
    .sort()
}

/**
 * A repair dispatch that never ran, rejected or dead before output (under the queue lock): a `setup` head fault through
 * the fault-kind table. Within RETRY_BUDGET the repair budget is refunded (markers cleared, the charge kept); the
 * budget-ending fault leaves the budget spent and the sha surfaced, so the branch is never re-dispatched unattended again.
 */
export function chargeRejection(e: Entry): 'refunded' | 'exhausted' {
  const row = { outcome: 'infra_fault', fault: 'setup', sha: e.orphanRepairSha ?? e.sha }
  const infra = settleRow(row, e.orphanRepairInfraFaults ?? 0)
  switch (infra.kind) {
    case 'infra_retry':
      for (const k of REPAIR_MARKERS) delete e[k]
      e.orphanRepairInfraFaults = infra.infraFaults
      return 'refunded'
    case 'verdict': // a content fault is never refunded (unreachable for `setup`, a head fault)
    case 'infra_exhausted':
      e.orphanRepairExhaustedSha = e.sha
      if (infra.kind === 'infra_exhausted') e.orphanRepairInfraFaults = infra.infraFaults
      return 'exhausted'
    default:
      return assertNever(infra)
  }
}

/**
 * A repair the dispatcher refused at launch (under the queue lock): no round was spent, and the refusal is written on
 * the ticket, so this sha is never dispatched again. A new head earns its own repair.
 */
export function refuseRepair(e: Entry, d: EscalateDecision): 'refused' {
  const sha = e.orphanRepairSha ?? e.sha
  for (const k of REPAIR_MARKERS) delete e[k]
  e.orphanRepairEscalation = { sha, reason: d.reason, detail: d.detail }
  return 'refused'
}

/** One ORPHAN_REPAIR_EXHAUSTED surfacing (print + --status ledger record) for a branch never re-dispatched again. */
export function surfaceExhausted(
  env: Env,
  e: QueueEntry,
  o: { line: string; message: string; nowMs: number; say: Say },
): void {
  const stream = streamKeyOf(e.stream || e.branch)
  o.say(
    `merge-train: ORPHAN_REPAIR_EXHAUSTED branch=${e.branch} sha=${e.sha.slice(0, 12)} ${o.line}`,
  )
  const rec = { ts: new Date(o.nowMs).toISOString(), stream, streams: [stream] }
  const why = { reason: 'ORPHAN_REPAIR_EXHAUSTED', message: o.message }
  recordOrphanRepairFailure(
    env,
    { ...rec, ...why, branch: e.branch, sha: e.sha, pid: process.pid },
    o.say,
  )
}
