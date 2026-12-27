/**
 * Stalled post-merge P0 fix-forward (TRAIN-P0-PROGRESSED-STALL). A dead claimant whose `agents/fix-p0-<id>` branch
 * has commits owns its P0 ONLY while that branch is live in the merge train: a `queued` / `in_flight` (gating,
 * landing) ticket, a `landed` ticket at the branch tip, or a `failed` one its live orphan repair is fixing (a second
 * worker would start over on a fresh branch, 2026-12-26). Otherwise the dispatcher died after committing without
 * enqueueing (e.g. `DONE exit=1` on a pre-enqueue guard) and nothing will ever land the branch: the P0 is stalled.
 * post-merge-p0-dispatch.mts ledgers `p0_stalled`, logs `POST_MERGE_P0_STALLED` and re-dispatches the same stream
 * as a continuation on the existing branch (kovo-dispatch resumes `agents/<stream>`), quoting the failure tail.
 *
 * The train state is read through the queue API (merge-train-queue-store.mts `readQueue`); no new state file.
 */
import { readFileSync } from 'node:fs'
import { legacyPidOnlyAlive } from './boot-safe-lock.mts'
import { gitOut, gitVerdict, trainGit } from './merge-infra-git.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { MergeInfraFault } from './merge-train-thrown-fail.mts'
import type { DispatchObservation } from './merge-train-orphan-dispatch.mts'
import type { MergeTrainTicket } from './merge-train-queue-store.mts'
import { STREAM_BRANCH_PREFIX, streamKeyOf } from './merge-train-stream-key.mts'
import type { FoldedOwner } from './post-merge-review-ledger.mts'
import { isKernelLaneInfraStall } from './post-merge-p0-retry-schedule.mts'

/** Where a progressed fix branch stands in the merge train. */
export type P0TrainPresence =
  | { kind: 'ticket'; state: 'queued' | 'in_flight'; sha: string }
  | { kind: 'landed'; sha: string }
  /** Its failed ticket has a live orphan repair, which resumes this very branch (merge-train-orphan-sweep.mts). */
  | { kind: 'repairing'; sha: string; pid: number }
  | { kind: 'absent'; tip: string; ticketState: string | null }

/** The dead claimant's dispatcher outcome, quoted into the continuation brief. */
export interface P0Stall {
  /** Last `DONE exit=` / `*FAILED` dispatcher line(s), one-lined (`(no dispatcher verdict line)` when none). */
  verdict: string
  /** Redaction-free raw tail of the dispatch log (the caller redacts + caps it). */
  tail: string
  /**
   * The attempt's own last failure is the kernel lane's infra fault (`isKernelLaneInfraStall`): paced, never a counted
   * reclaim. Only an `attempt` slice can say so: a whole-log read may quote an older attempt's line (fail closed).
   */
  laneInfra: boolean
}

/**
 * The bytes of the append-only per-id dispatch log one attempt owns (post-merge-p0-dispatch.mts `AttemptLog`):
 *   attempt       from its `p0_dispatched` row's `logOffset` (the ledger fold, `p0AttemptSlice`);
 *   whole_log     the offset is unknown (a pre-offset `p0_dispatched` row, a claim with no ledgered owner rows, or a
 *                 log outside the P0 ledger): read in full, never an infra excuse;
 *   undispatched  no `p0_dispatched` since the latest ledgered claim: that attempt printed no dispatcher verdict.
 */
export type P0AttemptSlice =
  | { readonly kind: 'attempt'; readonly file: string; readonly offset: number }
  | { readonly kind: 'whole_log'; readonly file: string }
  | { readonly kind: 'undispatched' }

/** The dead claimant's attempt slice, from its folded owner state (post-merge-review-ledger.mts `foldOwner`). */
export function p0AttemptSlice(owner: FoldedOwner | undefined, file: string): P0AttemptSlice {
  if (!owner) return { kind: 'whole_log', file }
  if (!owner.log) return { kind: 'undispatched' }
  if (owner.logOffset === null) return { kind: 'whole_log', file: owner.log }
  return { kind: 'attempt', file: owner.log, offset: owner.logOffset }
}

/** The merge-train queue's tickets (`queuePath(env)`); an unreadable queue throws. */
async function trainTickets(env: NodeJS.ProcessEnv) {
  // Lazy: the queue module's import graph reaches the post-merge backstop, which lazily loads this dispatcher.
  const { queuePath, readQueue } = await import('./merge-train-queue-store.mts')
  return readQueue(queuePath(env)).entries
}
/** The `agents/<stream>` tickets of the merge-train queue. */
const streamTickets = async (stream: string, env: NodeJS.ProcessEnv) =>
  (await trainTickets(env)).filter(e => streamKeyOf(e.branch) === stream)

/**
 * The fix for P0 `id` the train already holds, whatever its branch is called (a hand repair uses its own name): a ticket
 * names the P0s its commits close (`claimedP0s`). A second worker would only race it. An unreadable queue throws.
 */
export async function p0ClaimingTicket(
  id: string,
  env: NodeJS.ProcessEnv,
): Promise<{ readonly stream: string; readonly train: P0TrainPresence } | null> {
  for (const { state, branch, sha, claimedP0s } of await trainTickets(env))
    if ((state === 'queued' || state === 'in_flight') && claimedP0s?.includes(id))
      return { stream: streamKeyOf(branch), train: { kind: 'ticket', state, sha } }
  return null
}

/** The repair the orphan sweep dispatched for a failed ticket (deleted once a sweep saw it exit). */
type RepairableTicket = Pick<MergeTrainTicket, 'state' | 'sha'> & {
  readonly orphanRepairDispatch?: DispatchObservation
}

/**
 * Ticket of `agents/<stream>` in the merge-train queue `queuePath(env)`. Live = queued / in_flight (any sha: the
 * train gates it), landed at the current branch tip, or failed with its orphan repair still running. A missing branch ref or unreadable queue throws (the caller
 * surfaces it as an unowned P0).
 */
export async function p0TrainPresence(
  repo: string,
  stream: string,
  env: NodeJS.ProcessEnv,
): Promise<P0TrainPresence> {
  const branch = `${STREAM_BRANCH_PREFIX}${stream}`
  const tip = gitOut(
    repo,
    ['rev-parse', '--verify', `refs/heads/${branch}^{commit}`],
    process.env,
  ).trim()
  const mine = await streamTickets(stream, env)
  const live = mine.find(e => e.state === 'queued' || e.state === 'in_flight')
  if (live?.state === 'queued' || live?.state === 'in_flight')
    return { kind: 'ticket', state: live.state, sha: live.sha }
  for (const e of mine as readonly RepairableTicket[]) {
    const pid = e.state === 'failed' ? e.orphanRepairDispatch?.pid : undefined
    if (pid !== undefined && legacyPidOnlyAlive(pid)) return { kind: 'repairing', sha: e.sha, pid }
  }
  if (mine.some(e => e.state === 'landed' && e.sha === tip)) return { kind: 'landed', sha: tip }
  return { kind: 'absent', tip, ticketState: mine.at(-1)?.state ?? null }
}

/**
 * Has the fix branch `agents/<stream>` made progress?
 *   unlanded  commits since its own fork point (`git merge-base <branch> main`): not yet in main;
 *   landed    the merge train landed it: a `landed` queue ticket for this stream at the branch tip (once landed the
 *             merge base IS the tip, so the commit count reads 0; an ancestor-of-main test alone would also pass a
 *             branch with zero commits);
 *   none      no branch, no merge base, or zero commits with no landed ticket at its tip.
 * Never measured from the finding's landed head: the branch is cut from a later main, so main commits landed in
 * between would count as progress and a stale claim would never be reclaimed. The queue is read only for a
 * zero-commit branch; an unreadable queue then throws (the caller fails closed and surfaces it).
 */
export type P0BranchProgress =
  | { readonly kind: 'none' }
  | { readonly kind: 'unlanded'; readonly commits: number; readonly tip: string }
  | { readonly kind: 'landed'; readonly sha: string }

export async function p0BranchProgress(
  repo: string,
  stream: string,
  env: NodeJS.ProcessEnv,
): Promise<P0BranchProgress> {
  const branch = `refs/heads/${STREAM_BRANCH_PREFIX}${stream}`
  // Only git's documented answers are verdicts (`--verify --quiet` / `merge-base` exit 1: no such ref / no merge base);
  // any other end throws, so both callers take their fail-closed "progress unreadable" path.
  const answer = (args: string[], what: string) => {
    const v = gitVerdict(trainGit(repo, args, process.env), what, [0, 1])
    if (v.kind === 'infra_fault') throw new MergeInfraFault(v.fault, v.detail)
    return v.code === 0 ? v.stdout.trim() : null
  }
  const tip = answer(
    ['rev-parse', '--verify', '--quiet', `${branch}^{commit}`],
    `git rev-parse ${branch}`,
  )
  if (tip === null) return { kind: 'none' }
  const fork = answer(['merge-base', branch, 'refs/heads/main'], `git merge-base ${branch} main`)
  if (fork === null) return { kind: 'none' }
  const count = gitOut(repo, ['rev-list', '--count', `${fork}..${branch}`], process.env)
  const commits = Number(count.trim())
  if (commits > 0) return { kind: 'unlanded', commits, tip }
  const tickets = await streamTickets(stream, env)
  return tickets.some(e => e.state === 'landed' && e.sha === tip)
    ? { kind: 'landed', sha: tip }
    : { kind: 'none' }
}

const DONE_LINE = /\[kovo-dispatch\] (?:DAG_)?DONE exit=/
const FAILED_TOKEN = /\b[A-Z][A-Z0-9_]*FAILED\b/

/**
 * The dispatcher's verdict from ONE attempt's slice of its append-only log: the last `[kovo-dispatch] DONE exit=`
 * line and the last line carrying an upper-case `*FAILED` token (e.g. `KERNEL_REVIEW_FAILED`), joined when both
 * exist. An older attempt's lines never speak for this one. An unreadable log is itself the verdict (never silently
 * empty).
 */
export function readP0Stall(slice: P0AttemptSlice, tailChars: number): P0Stall {
  if (slice.kind === 'undispatched') {
    const why = '(no dispatcher start since the latest claim)'
    return { verdict: why, tail: why, laneInfra: false }
  }
  let text: string
  try {
    const bytes = readFileSync(slice.file)
    text = (slice.kind === 'attempt' ? bytes.subarray(slice.offset) : bytes).toString('utf8')
  } catch (err) {
    const why = `(dispatch log unreadable: ${String((err as Error)?.message ?? err)})`
    return { verdict: why, tail: why, laneInfra: false }
  }
  const lines = text.split('\n').map(l => l.replace(/\s+/g, ' ').trim())
  const last = (re: RegExp) => lines.findLast(l => re.test(l)) ?? null
  const picked = [last(FAILED_TOKEN), last(DONE_LINE)].filter((l): l is string => l !== null)
  const verdict = [...new Set(picked)].join(' | ') || '(no dispatcher verdict line)'
  const laneInfra = slice.kind === 'attempt' && isKernelLaneInfraStall(verdict)
  return { verdict, tail: text.slice(-tailChars).trim() || '(empty dispatch log)', laneInfra }
}

export const p0StalledLine = (id: string, stream: string, reason: string): string =>
  `POST_MERGE_P0_STALLED id=${id} stream=${stream} reason=${reason}`

export const presenceText = (p: P0TrainPresence): string => {
  switch (p.kind) {
    case 'ticket':
      return `train=${p.state}@${p.sha.slice(0, 12)}`
    case 'landed':
      return `train=landed@${p.sha.slice(0, 12)}`
    case 'repairing':
      return `train=repairing@${p.sha.slice(0, 12)} pid=${p.pid}`
    case 'absent':
      return `train=absent tip=${p.tip.slice(0, 12)} last_ticket=${p.ticketState ?? 'none'}`
    default:
      return assertNever(p)
  }
}
