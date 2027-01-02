/**
 * When each head of a branch last failed and last passed a whole check, and the one rule read from it: once a gate or a
 * container suite of a branch failed, a head of it shares a landing group only if that same head passed a whole check,
 * containers included, that was asked for after its own last failure. Nothing closes a failure: no landing, drop, revert
 * or pass of another head; and no later check without a failure takes a whole pass away.
 *
 * `<queue dir>/branch-failures/<branch>.jsonl`, one line per failure or whole pass, appended and never rewritten, so two
 * writers at once lose none. Writers: `noteGateVerdict` (every path on which a gate judges one branch: the settlement,
 * merge-batch.mjs run by itself, a direct merge-stream.sh) and every check verdict (pre-enqueue-deferral.mts). What the
 * version before this record knew of failures is brought in once, before the first queue change (`importOldFailures`).
 * Reader of the rule: the claim (merge-train-batch-size.mts `soloReason`).
 */
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import { settleRow } from './merge-infra-verdict.mts'
import { MERGE_STATUS } from './merge-status.mts'

/** The statuses that are a gate's verdict against a branch. */
export const GATE_FAILURES: readonly string[] = [MERGE_STATUS.GATE_FAILED, MERGE_STATUS.FAIL]

interface HeadAt {
  readonly sha: string
  readonly at: string
}
/** `at`: when the head failed, or when its whole pass was asked for. `written`: when the line was. */
type Line = HeadAt & { readonly kind: 'failed' | 'whole_pass'; readonly written: string }

export interface BranchFailures {
  /** The last failure of each head, in epoch ms. */
  readonly lastFailedMs: ReadonlyMap<string, number>
  /** When the last whole pass of each head was asked for. */
  readonly wholePassAskedMs: ReadonlyMap<string, number>
  /** An unreadable line is the failure of an unknown head, at this time at the latest; -Infinity: there is none. */
  readonly unknownFailedMs: number
  /** The record cannot be read at all: any head may have failed, at any time. */
  readonly unreadable: boolean
}

const recordPath = (queueDir: string, branch: string): string =>
  join(queueDir, 'branch-failures', `${encodeURIComponent(branch)}.jsonl`)

function parseLine(text: string): Line | null {
  try {
    const l = JSON.parse(text) as Partial<Line> | null
    const isTimed = [l?.at, l?.written].every(t => !Number.isNaN(Date.parse(String(t))))
    const isKnown = l?.kind === 'failed' || l?.kind === 'whole_pass'
    return isTimed && isKnown && typeof l.sha === 'string' ? (l as Line) : null
  } catch {
    return null // a torn line: the reader counts it as a failure
  }
}

export function readBranchFailures(queueDir: string, branch: string): BranchFailures {
  const [lastFailedMs, wholePassAskedMs] = [new Map<string, number>(), new Map<string, number>()]
  const add = (to: Map<string, number>, { sha, at }: HeadAt) =>
    to.set(sha, Math.max(to.get(sha) ?? -Infinity, Date.parse(at)))
  let unreadable = false
  let unknownFailedMs = -Infinity
  try {
    const file = recordPath(queueDir, branch)
    const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean).map(parseLine)
    const changedMs = statSync(file).mtimeMs
    lines.forEach((line, i) => {
      if (line) return add(line.kind === 'failed' ? lastFailedMs : wholePassAskedMs, line)
      const next = lines.slice(i).find(l => l !== null)
      unknownFailedMs = Math.max(unknownFailedMs, next ? Date.parse(next.written) : changedMs)
    })
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') unreadable = true // the claim names it as its reason
  }
  return { lastFailedMs, wholePassAskedMs, unknownFailedMs, unreadable }
}

export const hasFailed = (f: BranchFailures): boolean =>
  f.unreadable || f.unknownFailedMs > -Infinity || f.lastFailedMs.size > 0

/** Did `sha` pass a whole check that was asked for after its last failure, and after any failure of an unknown head? */
export const hasStandingPass = (f: BranchFailures, sha: string): boolean =>
  (f.wholePassAskedMs.get(sha) ?? -Infinity) >
  Math.max(f.lastFailedMs.get(sha) ?? -Infinity, f.unknownFailedMs)

/** Every append starts on a line of its own: one cut off before it takes nothing with it. */
function append(queueDir: string, branch: string, line: Omit<Line, 'written'>): void {
  const file = recordPath(queueDir, branch)
  mkdirSync(dirname(file), { recursive: true })
  appendFileSync(file, `\n${JSON.stringify({ ...line, written: new Date().toISOString() })}\n`)
}

/** Record that `sha` of `branch` failed at `at`; a time the record already covers adds nothing. */
export function noteBranchFailure(queueDir: string, branch: string, { sha, at }: HeadAt): void {
  const known = readBranchFailures(queueDir, branch).lastFailedMs.get(sha)
  if (known === undefined || known < Date.parse(at))
    append(queueDir, branch, { kind: 'failed', sha, at })
}

/** Record that `sha` of `branch` passed a whole check, containers included, asked for at `at`. */
export const noteWholePass = (queueDir: string, branch: string, { sha, at }: HeadAt): void =>
  append(queueDir, branch, { kind: 'whole_pass', sha, at })

/** Record a gate's verdict on one head: a failure, unless it is another status (a conflict) or an infrastructure fault. */
export function noteGateVerdict(
  queueDir: string,
  row: { readonly branch: string; readonly sha: string; readonly status: string } & Parameters<
    typeof settleRow
  >[0],
): void {
  if (GATE_FAILURES.includes(row.status) && settleRow(row, 0).kind === 'verdict')
    noteBranchFailure(queueDir, row.branch, { sha: row.sha, at: new Date().toISOString() })
}

/** What the version before this record shows of a branch's gate failures. */
interface OldTicket {
  readonly branch: string
  readonly sha: string
  readonly state?: unknown
  readonly status?: unknown
  readonly updatedAt?: unknown
  readonly infraFaults?: unknown
  readonly requeues?: unknown
  readonly failure?: unknown
}

/** The attempts its `requeues` rows replaced, its present state, and a `failure` of a head neither names (by then). */
function oldGateFailures(t: OldTicket): HeadAt[] {
  const present = { prevSha: t.sha, prevState: t.state, prevStatus: t.status }
  const rows = [
    ...(Array.isArray(t.requeues) ? t.requeues : []),
    ...(t.infraFaults ? [] : [{ ...present, prevSettledAt: t.updatedAt }]), // out of infrastructure retries: no verdict
  ]
    .filter(r => r?.prevState === 'failed' && GATE_FAILURES.includes(String(r.prevStatus)))
    .map(r => ({ sha: String(r.prevSha), at: String(r.prevSettledAt ?? r.at) }))
  const last = t.failure as { readonly sha?: unknown; readonly status?: unknown } | null | undefined
  const isNews =
    GATE_FAILURES.includes(String(last?.status)) &&
    !rows.some(r => r.sha === last?.sha) &&
    !(t.infraFaults && last?.sha === t.sha)
  return isNews ? [...rows, { sha: String(last?.sha), at: String(t.updatedAt) }] : rows
}

/**
 * Bring in the failures of the version before this record (`withQueue` calls it before every queue change): those its
 * tickets show, once, and each `pre-enqueue-open-container-failures/<branch>.json`, deleted with that. An empty or torn
 * one names no head: its line has none either, so it counts as the failure of an unknown head (`unknownFailedMs`).
 */
export function importOldFailures(queueDir: string, tickets: readonly OldTicket[]): void {
  const done = join(queueDir, 'branch-failures', 'imported')
  if (!existsSync(done)) {
    for (const t of tickets)
      for (const f of oldGateFailures(t)) noteBranchFailure(queueDir, t.branch, f)
    mkdirSync(dirname(done), { recursive: true })
    writeFileSync(done, '')
  }
  const containers = join(queueDir, 'pre-enqueue-open-container-failures')
  if (!existsSync(containers)) return
  for (const name of readdirSync(containers)) {
    if (!name.endsWith('.json')) continue // a writer's sibling before its rename
    const file = join(containers, name)
    let old: Partial<HeadAt> | null = null
    try {
      old = JSON.parse(readFileSync(file, 'utf8')) as Partial<HeadAt> | null
    } catch {}
    const head = { sha: old?.sha, at: old?.at } as HeadAt
    append(queueDir, decodeURIComponent(name.slice(0, -'.json'.length)), {
      kind: 'failed',
      ...head,
    })
    rmSync(file, { force: true })
  }
}

export type GroupStanding =
  | { readonly kind: 'may_share' }
  | { readonly kind: 'alone'; readonly because: string }

/** May head `sha` of a branch with this record share a group? Pure. */
export function mayShareGroup(failures: BranchFailures, sha: string): GroupStanding {
  if (!hasFailed(failures)) return { kind: 'may_share' }
  if (failures.unreadable)
    return { kind: 'alone', because: "the branch's failure record is unreadable" }
  return hasStandingPass(failures, sha)
    ? { kind: 'may_share' }
    : { kind: 'alone', because: 'the branch failed, and this head passed no whole check since' }
}

// merge-stream.sh's entry.
if (import.meta.main) {
  const [branch, sha, status] = process.argv.slice(2)
  if (!branch || !sha || !status) throw new Error('usage: <branch> <sha> <status>')
  noteGateVerdict(resolveMergeTrainQueueDir(), { branch, sha, status })
}
