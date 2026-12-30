/**
 * Merge train: a `failed` ticket whose branch head moved always re-enters the queue. ONE hand-off (`handOffMovedHead`,
 * through the queue's one admission point `enqueueBranch`) serves three writers of a moved head:
 *
 *   1. the orphan sweep's own launched repair (merge-train-orphan-sweep.mts `enqueueRepairHead`: bound to that
 *      dispatch, `ORPHAN_REPAIR_ENQUEUED`);
 *   2. a `kovo-dispatch --target-branch agents/x` DAG that finished ok (`requeueTargetHead`, kovo-dispatch-dag.mjs):
 *      the target's failed ticket takes the head the DAG left at once (`REQUEUE_MOVED_HEAD … by=target-branch`);
 *   3. the general backstop for any other writer (a dispatcher's own repair round, a worker push, a target-branch run
 *      off the train host): every orphan sweep (`requeueMovedHeads`) enqueues a failed ticket's moved head once the
 *      ticket and the head have both been quiet for one sweep interval (the daemon's `--interval`, the same quiet
 *      period the sweep already waits before taking a ticket from an idle declaring dispatcher), no live dispatcher is
 *      working the stream (merge-train-dispatch-owners.mts `liveDispatchOwns`) and the stream's repair claim is free
 *      (`REQUEUE_MOVED_HEAD … by=orphan-sweep`).
 *
 * Never re-armed: operator-parked tickets (DROPPED / HELD_DECISION: the drop ledger), superseded / landed / queued
 * tickets, a head already on main, a head the sweep's own repair is still handing off. The park check runs on an
 * unlocked snapshot first and again where it is final: the enqueue carries the failed generation it read
 * (`movedHeadBinding`, merge-train-moved-head-binding.mts), which `enqueueBranch` verifies under the queue lock, so an
 * operator drop racing the hand-off is never revived. The re-enqueue carries no priority of its own, so
 * `enqueueBranch` keeps the ticket's recorded priority, operator critical reason and lease; its lane facts
 * (`nonKernel`, `trainTooling`, `needsDocker`) are the moved head's own, computed from its real diff by the queue's one classifier
 * (`branchLaneFacts`), so a critical `train_tooling` admission is re-earned, never silently capped.
 *
 * A head that cannot be handed off is a `--status` ledger row (`<state>/dispatch-rejections.jsonl`), never silent.
 * `retry` says when it is tried again:
 *   - `next_push`: a fact of the head itself (a rewritten branch, a commit outside the ticket's lease, an invalid
 *     lease): surfaced ONCE per head (`movedHeadUnqueuedSha` on the ticket) and never retried until the head moves.
 *     A rewrite the sweep's backstop finds is a foreign writer's (a worker force-push, a dispatcher's repair-round
 *     rebase): the sweep's own repair heads hand off through `enqueueRepairHead` and are skipped while in flight, and
 *     the train's sibling rebase merges, so it never rewrites. Every caller ledgers it like any other unqueued head;
 *   - `next_sweep_quiet`: `enqueueBranch` refused it (`ENQUEUE_REFUSED_*`: a pre-enqueue FAIL against the current main,
 *     an unreadable verdict row, the same sha in flight on a sibling, an operator park). Each of these clears with
 *     queue / main state, never with a push, so the head is retried every sweep; the refusal is reported once per
 *     (head, refusal) (`movedHeadRefusal` on the ticket) and again only when it changes;
 *   - `next_sweep`: transient (unreadable git, including an unreadable lease audit, an enqueue error): retried and
 *     reported every sweep.
 */
import type { LiveDispatchOwners } from './merge-train-dispatch-owners.mts'
import { liveDispatchOwns } from './merge-train-dispatch-owners.mts'
import { assertTrainHostLocal } from './merge-train-host.mts'
import { TICKET_BEING_LANDED } from './merge-train-landing-note.mts'
import { ancestry, git, recordOrphanRepairFailure } from './merge-train-orphan-lock.mts'
import type { QueueEntry } from './merge-train-orphan-sweep.mts'
import { recordedLease } from './merge-train-orphan-ticket.mts'
import type { MovedHeadBinding } from './merge-train-moved-head-binding.mts'
import { movedHeadRequeueable as requeueable } from './merge-train-moved-head-binding.mts'
import type { RepairBinding } from './merge-train-repair-binding.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'

type Env = Record<string, string | undefined>
type Say = (line: string) => void
interface Queue {
  entries: QueueEntry[]
}
const sibling = (rel: string) => new URL(rel, import.meta.url).href
const queueLib = {
  ...(await import(sibling('./merge-train-queue-store.mts'))),
  ...(await import(sibling('./merge-train-git-facts.mts'))),
} as {
  enqueueBranch(
    ticket: {
      branch: string
      sha: string
      stream: string
      nonKernel: boolean
      trainTooling: boolean
      needsDocker: boolean | null
      claimedP0s: readonly string[]
      repairBinding?: RepairBinding
      movedHeadBinding?: MovedHeadBinding
    },
    o: { file: string; env: Env },
  ): { readonly refused?: string }
  readonly QUEUE_LOCK_BUSY: string
  branchLaneFacts(
    repo: string,
    base: string,
    head: string,
  ): {
    readonly nonKernel: boolean
    readonly trainTooling: boolean
    readonly needsDocker: boolean | null
    readonly claimedP0s: readonly string[]
  }
  queuePath(env: Env): string
  queueStateDir(env: Env): string
  readQueue(file: string): Queue
  withQueue<T>(file: string, mutate: (q: Queue) => T): T
}
const leaseAudit = (await import(sibling('./kovo-dispatch-dag-lease.mjs'))) as {
  fencedBranchVerdict(
    policy: { lease: readonly string[]; allowLedgers: boolean },
    where: { repoRoot: string; baseSha: string; branch: string },
    touchedFiles: (q: { repoRoot: string; baseSha: string; branch: string }) => string[] | null,
  ): { ok: boolean; note: string | null }
  branchTouchedFiles(q: { repoRoot: string; baseSha: string; branch: string }): string[] | null
}

/** Who hands the moved head over: the sweep's own launched repair (bound to it), or a moved-head requeue. */
export type HandOffCaller =
  | { readonly kind: 'orphan_repair'; readonly binding: RepairBinding }
  | { readonly kind: 'moved_head'; readonly by: 'orphan-sweep' | 'target-branch' }

export type HandOff =
  | { readonly kind: 'unmoved' }
  /** The head is already in main's history: nothing left to land. */
  | { readonly kind: 'on_main' }
  /** This head's refusal was already surfaced (`movedHeadUnqueuedSha`): never re-reported. */
  | { readonly kind: 'surfaced' }
  | { readonly kind: 'enqueued'; readonly head: string }
  /**
   * The enqueue found the queue flock busy (`QUEUE_LOCK_BUSY`) and the caller owns that retry (`ownsLockBusyRetry`):
   * returned unreported, so the caller retries within its lock-wait budget and ledgers a spent budget itself.
   */
  | { readonly kind: 'lock_busy'; readonly why: string }
  | Unqueued

/** When an unqueued head is tried again (module doc). */
type UnqueuedRetry = 'next_push' | 'next_sweep_quiet' | 'next_sweep'

/** A head not handed off, and when it is tried again. */
type Unqueued = {
  readonly kind: 'unqueued'
  readonly why: string
  readonly retry: UnqueuedRetry
}

interface HandOffIo {
  readonly repo: string
  readonly file: string
  readonly env: Env
  readonly nowMs: number
  readonly say: Say
  readonly as: HandOffCaller
}

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))
/** The queue takes the same enqueue a moment later: its flock is held, or the ticket is being landed. */
const isLockBusy = (err: unknown) =>
  [queueLib.QUEUE_LOCK_BUSY, TICKET_BEING_LANDED].some(
    code => (err as { code?: unknown } | null)?.code === code,
  )
/** The `--target-branch` requeue retries a busy flock on the dispatcher's lock-wait budget (kovo-dispatch-dag-requeue). */
const ownsLockBusyRetry = (as: HandOffCaller) =>
  as.kind === 'moved_head' && as.by === 'target-branch'
const short = (sha: string | null) => (sha ?? 'unreadable').slice(0, 12)

/** `refs/heads/<branch>` as a commit sha; null when the branch is gone or git failed. */
export function branchHead(repo: string, branch: string): string | null {
  return git(repo, ['rev-parse', '--verify', '-q', `refs/heads/${branch}^{commit}`])
}

/**
 * Hand `head` (the branch's current head, null = unreadable) of the still-failed ticket `cur` to `enqueueBranch`.
 * `cur.stream` is the canonical stream key. Prints / ledgers its outcome (module doc).
 */
export function handOffMovedHead(cur: QueueEntry, head: string | null, io: HandOffIo): HandOff {
  if (head === cur.sha) return { kind: 'unmoved' }
  if (head !== null && cur.movedHeadUnqueuedSha === head) return { kind: 'surfaced' }
  const admitted = admitHead(cur, head, io)
  if (admitted.kind === 'lock_busy' && ownsLockBusyRetry(io.as)) return admitted
  // Every other caller retries a busy flock on its next sweep: a transient, ledgered unqueued head.
  const out =
    admitted.kind === 'lock_busy'
      ? unqueued(`enqueue_failed: ${admitted.why}`, 'next_sweep')
      : admitted
  if (out.kind === 'enqueued') {
    const shas = `from=${short(cur.sha)} to=${short(out.head)}`
    io.say(
      io.as.kind === 'orphan_repair'
        ? `merge-train: ORPHAN_REPAIR_ENQUEUED branch=${cur.branch} sha=${short(out.head)} from=${short(cur.sha)}`
        : `merge-train: REQUEUE_MOVED_HEAD branch=${cur.branch} ${shas} by=${io.as.by}`,
    )
  }
  if (out.kind !== 'unqueued') return out
  if (head !== null && out.retry === 'next_push') markSurfaced(io.file, cur, { unqueuedSha: head })
  if (head !== null && out.retry === 'next_sweep_quiet') {
    const seen = cur.movedHeadRefusal
    if (seen?.sha === head && seen.why === out.why) return out // reported once already; retried every sweep
    markSurfaced(io.file, cur, { refusal: { sha: head, why: out.why } })
  }
  reportUnqueued(cur, head, out.why, io)
  return out
}

const unqueued = (why: string, retry: Unqueued['retry']): Unqueued => ({
  kind: 'unqueued',
  why,
  retry,
})

function admitHead(cur: QueueEntry, head: string | null, io: HandOffIo): HandOff {
  if (head === null) return unqueued('branch_head_unreadable', 'next_sweep')
  const onMain = ancestry(io.repo, head, 'refs/heads/main')
  if (onMain === true) return { kind: 'on_main' }
  if (onMain === null) return unqueued('main_ancestry_unreadable', 'next_sweep')
  const blocker = movedHeadBlocker(io.repo, cur, head)
  if (blocker) return blocker
  // The orphan repair's dispatch binding, or the failed generation this moved head replaces: enqueueBranch re-checks
  // either under the queue lock, so a drop / park racing this hand-off is never revived (module doc).
  const binding =
    io.as.kind === 'orphan_repair'
      ? { repairBinding: io.as.binding }
      : { movedHeadBinding: { branch: cur.branch, failedSha: cur.sha } }
  let r: { readonly refused?: string }
  try {
    const facts = queueLib.branchLaneFacts(io.repo, 'main', head) // the head's own lane, as every enqueuer
    const ticket = { branch: cur.branch, sha: head, stream: cur.stream, ...facts, ...binding }
    r = queueLib.enqueueBranch(ticket, { file: io.file, env: io.env })
  } catch (err) {
    if (isLockBusy(err)) return { kind: 'lock_busy', why: errText(err) }
    return unqueued(`enqueue_failed: ${errText(err)}`, 'next_sweep')
  }
  // ENQUEUE_REFUSED_*: each clears with queue / main state, not a push (module doc): retried every sweep.
  if (r.refused) return unqueued(`refused: ${r.refused}`, 'next_sweep_quiet')
  return { kind: 'enqueued', head }
}

/** Why `head` may not replace the failed ticket (null = enqueue it), and when it is tried again. */
function movedHeadBlocker(repo: string, cur: QueueEntry, head: string): Unqueued | null {
  const anc = ancestry(repo, cur.sha, head)
  if (anc === null) return unqueued('ancestry_unreadable', 'next_sweep')
  if (anc === false) return unqueued('branch_rewritten', 'next_push')
  const read = recordedLease(cur)
  if (read.kind === 'invalid') return unqueued(read.reason, 'next_push')
  const { lease } = read
  if (!lease) return null
  const where = { repoRoot: repo, baseSha: cur.sha, branch: cur.branch }
  const policy = { lease: lease.globs, allowLedgers: lease.allowLedgers }
  // Unreadable history (a transient git failure) is no lease verdict: retried next sweep, never surfaced as `next_push`.
  let unreadable = false
  const touched = (q: typeof where) => {
    const files = leaseAudit.branchTouchedFiles(q)
    unreadable ||= files === null
    return files
  }
  const verdict = leaseAudit.fencedBranchVerdict(policy, where, touched) // S-P1-01: fenced commits never enqueue
  if (verdict.ok) return null
  return unqueued(`lease: ${verdict.note}`, unreadable ? 'next_sweep' : 'next_push')
}

type Surfaced =
  | { readonly unqueuedSha: string }
  | { readonly refusal: { readonly sha: string; readonly why: string } }

/** Record a surfaced head on the ticket (only while it still fails at the same sha). */
function markSurfaced(file: string, cur: QueueEntry, mark: Surfaced): void {
  queueLib.withQueue(file, q => {
    const e = q.entries.find(x => x.branch === cur.branch)
    if (!e || e.sha !== cur.sha || e.state !== 'failed') return
    if ('unqueuedSha' in mark) e.movedHeadUnqueuedSha = mark.unqueuedSha
    else e.movedHeadRefusal = mark.refusal
  })
}

function reportUnqueued(cur: QueueEntry, head: string | null, why: string, io: HandOffIo): void {
  const at = new Date(io.nowMs).toISOString()
  const headTag = head !== null ? ` head=${short(head)}` : ''
  const orphan = io.as.kind === 'orphan_repair'
  const message = orphan
    ? `repair_head_unqueued:${why}${headTag}`
    : `moved_head_unqueued:${why}${headTag} by=${io.as.kind === 'moved_head' ? io.as.by : ''}`
  const reason = orphan ? 'ORPHAN_REPAIR_FAILED' : 'REQUEUE_MOVED_HEAD_FAILED'
  const { stream, branch, sha } = cur
  const rec = { ts: at, stream, streams: [stream], reason, message, branch, sha, pid: process.pid }
  recordOrphanRepairFailure(io.env, rec, io.say)
  io.say(`merge-train: ${reason} branch=${branch} reason=${JSON.stringify(message)}`)
}

/** Committer time of `head` (ms); null when unreadable. */
function headCommittedMs(repo: string, head: string): number | null {
  const out = git(repo, ['show', '-s', '--format=%ct', head])
  const s = out === null ? Number.NaN : Number(out)
  return Number.isFinite(s) ? s * 1000 : null
}

export interface MovedHeadSweep {
  readonly repo: string
  readonly file: string
  readonly env: Env
  readonly nowMs: number
  /** The sweep interval: the quiet period a ticket and its moved head must both have been idle for. */
  readonly intervalMs: number
  readonly say: Say
  /** The sweep's own repair still owns this ticket's hand-off (a launched dispatch or a fresh pending marker). */
  readonly repairInFlight: (e: QueueEntry) => boolean
  readonly owners: () => LiveDispatchOwners
  readonly acquireClaim: (stream: string) => { release(): void } | null
}

/** The orphan sweep's backstop (module doc, 3): enqueue every quiet, unowned failed ticket's moved head. */
export function requeueMovedHeads(d: MovedHeadSweep): ReadonlySet<string> {
  const enqueued = new Set<string>()
  const quiet = (ms: number | null) => ms !== null && d.nowMs - ms >= d.intervalMs
  for (const stored of queueLib.readQueue(d.file).entries) {
    if (!requeueable(stored) || d.repairInFlight(stored)) continue
    if (!quiet(Date.parse(stored.updatedAt))) continue
    const head = branchHead(d.repo, stored.branch)
    // A deleted branch moved nothing; an already-surfaced head waits for the next push.
    if (head === null || head === stored.sha || stored.movedHeadUnqueuedSha === head) continue
    if (!quiet(headCommittedMs(d.repo, head))) continue // a writer may still be about to enqueue it itself
    const entry = { ...stored, stream: streamKeyOf(stored.stream || stored.branch) }
    if (liveDispatchOwns(d.owners(), entry)) continue
    const claim = d.acquireClaim(entry.stream) // held by a live repair: it owns the hand-off
    if (!claim) continue
    try {
      const as = { kind: 'moved_head', by: 'orphan-sweep' } as const
      const r = handOffMovedHead(entry, head, { ...d, as })
      if (r.kind === 'enqueued') enqueued.add(entry.branch)
    } finally {
      claim.release()
    }
  }
  return enqueued
}

/**
 * `--target-branch` completion (module doc, 2): after a DAG finished ok onto `branch`, its failed ticket takes the
 * head the DAG left. Off the train host the queue here is not the train's: the train host's sweep backstop requeues.
 */
export function requeueTargetHead(
  branch: string,
  o: { readonly repo: string; readonly env: Env; readonly say: Say },
): HandOff | { readonly kind: 'skipped'; readonly why: string } {
  const skip = (why: string) => {
    o.say(`[kovo-dispatch] TARGET_HEAD_REQUEUE_SKIPPED target=${branch} reason=${why}`)
    return { kind: 'skipped', why } as const
  }
  try {
    assertTrainHostLocal(queueLib.queueStateDir(o.env))
  } catch (err) {
    return skip(`off_train_host (the train host's orphan sweep requeues it): ${errText(err)}`)
  }
  const file = queueLib.queuePath(o.env)
  const cur = queueLib.readQueue(file).entries.find(e => e.branch === branch)
  if (!cur) return skip('no_ticket')
  if (!requeueable(cur)) return skip(`ticket_${cur.state}${cur.status ? `:${cur.status}` : ''}`)
  const entry = { ...cur, stream: streamKeyOf(cur.stream || cur.branch) }
  const as = { kind: 'moved_head', by: 'target-branch' } as const
  const io = { repo: o.repo, file, env: o.env, nowMs: Date.now(), say: o.say, as }
  return handOffMovedHead(entry, branchHead(o.repo, branch), io)
}
