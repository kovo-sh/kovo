/**
 * When each head of a branch last failed, and the one rule read from it: once a gate or a container suite of a branch
 * failed, a head of it shares a landing group only if that same head passed a whole check after its own last failure.
 * Nothing closes a failure: no landing, drop, revert or pass of another head.
 *
 * `<queue dir>/branch-failures/<branch>.jsonl`, one `{sha, at}` line per failure, appended and never rewritten, so two
 * writers at once lose none; the latest time of a head counts. Writers: the gate settlement (merge-train-settlement.mts)
 * and every check verdict (pre-enqueue-deferral.mts). `enqueueBranch` adds the gate failure a ticket already carries,
 * which a version without this record settled. That version's container record is a failure too, as it stands.
 * Reader of the rule: the claim (merge-train-batch-size.mts `soloReason`).
 */
import { appendFileSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { readOldContainerFailure } from './pre-enqueue-open-failures.mts'

export interface BranchFailures {
  /** The last failure of each head, in epoch ms. */
  readonly lastFailedMs: ReadonlyMap<string, number>
  /** A failure is recorded that cannot be read: it may be any head's, at any time. */
  readonly unreadable: boolean
}

const recordPath = (queueDir: string, branch: string): string =>
  join(queueDir, 'branch-failures', `${encodeURIComponent(branch)}.jsonl`)

/** The record's lines; null when there is no file. Throws when it cannot be read. */
function readLines(file: string): string[] | null {
  try {
    return readFileSync(file, 'utf8').split('\n').filter(Boolean)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

export function readBranchFailures(queueDir: string, branch: string): BranchFailures {
  const lastFailedMs = new Map<string, number>()
  const add = ({ sha, at }: { readonly sha?: unknown; readonly at?: unknown }) => {
    const ms = Date.parse(String(at))
    if (typeof sha !== 'string' || Number.isNaN(ms)) throw new Error('malformed branch failure')
    lastFailedMs.set(sha, Math.max(lastFailedMs.get(sha) ?? ms, ms))
  }
  const old = readOldContainerFailure(queueDir, branch)
  let unreadable = old === 'unreadable'
  try {
    if (old !== null && old !== 'unreadable') add(old)
    for (const line of readLines(recordPath(queueDir, branch)) ?? []) add(JSON.parse(line) ?? {})
  } catch {
    unreadable = true // said by the claim: `mayShareGroup` names it as its reason
  }
  return { lastFailedMs, unreadable }
}

export const hasFailed = (f: BranchFailures): boolean => f.unreadable || f.lastFailedMs.size > 0

/** Record that `sha` of `branch` failed at `at`; a time the record already covers adds nothing. */
export function noteBranchFailure(
  queueDir: string,
  branch: string,
  failure: { readonly sha: string; readonly at: string },
): void {
  const known = readBranchFailures(queueDir, branch).lastFailedMs.get(failure.sha)
  if (known !== undefined && known >= Date.parse(failure.at)) return
  const file = recordPath(queueDir, branch)
  mkdirSync(dirname(file), { recursive: true })
  appendFileSync(file, `${JSON.stringify(failure)}\n`)
}

/** What the rule reads of a head's verdict row (pre-enqueue-deferral.mts). */
export interface HeadCheck {
  readonly at: string
  /** When the check was asked for; null: not named. */
  readonly askedAt: string | null
  readonly verdict: { readonly kind: string }
  /** Every part of the check ran, its container suites too. */
  readonly isWhole: boolean
}
export type GroupStanding =
  | { readonly kind: 'may_share' }
  | { readonly kind: 'alone'; readonly because: string }

/** May head `sha` of a branch with these failures share a group? `check`: that head's verdict row, null = none. Pure. */
export function mayShareGroup(
  failures: BranchFailures,
  sha: string,
  check: HeadCheck | null,
): GroupStanding {
  if (!hasFailed(failures)) return { kind: 'may_share' }
  if (failures.unreadable)
    return { kind: 'alone', because: "the branch's failure record is unreadable" }
  if (check?.verdict.kind !== 'passed' || !check.isWhole)
    return {
      kind: 'alone',
      because: 'the branch failed before and this head passed no whole check',
    }
  // A check counts from when it was asked for: one under way when the head failed does not answer that failure.
  const failedMs = failures.lastFailedMs.get(sha) ?? -Infinity
  return Date.parse(check.askedAt ?? check.at) > failedMs
    ? { kind: 'may_share' }
    : { kind: 'alone', because: 'this head passed no whole check since it failed' }
}
