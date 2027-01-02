/**
 * The DAG dispatcher's merge train (`createDagMergeTrain`): enqueues each finished branch at its current tip, kicks one
 * shared queue sweep and waits for that exact ticket's verdict.
 */
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import type { MainRedFact } from './merge-batch-main-red.mts'
import type { TicketLanding } from './merge-batch-ticket-landing.mts'
import { MERGE_STATUS } from './merge-status.mts'
import { coalesceWindowMs } from './merge-train-coalesce.mts'
import { enqueueRefusalOf, settleEnqueueRefusal } from './merge-train-enqueue-refusal.mts'
import { TICKET_BEING_LANDED } from './merge-train-landing-note.mts'
import { followFreshMergeWait } from './merge-train-fresh-wait.mts'
import { branchLaneFacts, gitOut, mainHead } from './merge-train-git-facts.mts'
import {
  FLAKE_RETRY_REARM,
  MAIN_MOVED_REARM,
  type RearmRequest,
} from './merge-train-head-refusal.mts'
import { assertTrainHostLocal } from './merge-train-host.mts'
import type { Sweep } from './merge-train-dag-wait.mts'
import { runOnceDrain } from './merge-train-once-kick.mts'
import { jobStartFor } from './merge-train-operator-drop.mts'
import type { TicketPriority } from './merge-train-priority.mts'
import {
  enqueueBranch,
  type EnqueueResult,
  type EnqueueTicket,
  QUEUE_LOCK_BUSY,
  queuePath,
  queueStateDir,
  readQueue,
} from './merge-train-queue-store.mts'
import { describeRedLock } from './merge-train-red-lock.mts'
import {
  type DeclaredNodeTicket,
  type RemergeTicketOpts,
  remergeFacts,
} from './merge-train-remerge-facts.mts'
import { recordRepairEnqueueRefusal, repairBindingFor } from './merge-train-repair-binding.mts'
import { preEnqueueAskedAt } from './pre-enqueue-deferral.mts'
import { describeStandingConsumer, standingConsumerPath } from './merge-train-standing-consumer.mts'
import { PRIVATE_CONTENT_UNCHECKED } from './public-push-entry.mts'

type Env = Record<string, string | undefined>
export interface MergeTrainOutcome {
  readonly exit: number
  readonly status: string
  readonly line: string
  readonly logPath?: string
  /** merge-batch's structured red-main fact beside a non-red verdict (set only when the batch emitted one). */
  readonly mainRed?: MainRedFact
  readonly summary?: string
}
export interface MergeTrain {
  /**
   * A job that will enqueue `branch` starts now. The first call per branch counts: a repair or escalation of the job is
   * the same job, so an operator drop since its first pass stops every later enqueue (merge-train-operator-drop.mts).
   */
  jobStarted(branch: string): void
  enqueue(
    branch: string,
    opts: {
      readonly stream: string
      readonly preflightVerified: boolean
      readonly priority?: TicketPriority
      /** Value-stream drum id a `high` ticket feeds (merge-train-drum.mts); null = none requested. */
      readonly drum: string | null
      /** Stored on the ticket; the consumer lands with it (never the waiter's env). */
      readonly landing: TicketLanding
      /** Declared re-slice lineage (merge-train-reslice.mts): this branch supersedes slices of that stream. */
      readonly resliceOf?: string | null
    },
  ): Promise<MergeTrainOutcome>
  /**
   * Re-enqueue at the branch's CURRENT tip (a stale pinned SHA is dropped) and wait for that ticket. `node`: the
   * owning DAG node's declared ticket facts (null = no DAG node declares the branch; a ticket-less remerge refuses).
   */
  remerge(branch: string, node: DeclaredNodeTicket | null): Promise<MergeTrainOutcome>
  /** `remerge` of an unchanged failed head as its one flake re-arm (kernel-branch-flake-retry.mts): main need not move. */
  flakeRetry(branch: string, node: DeclaredNodeTicket | null): Promise<MergeTrainOutcome>
}

const SCRIPT_DIR = dirname(dirname(fileURLToPath(import.meta.url)))
const COALESCE_MS = 50

/**
 * The ONE standing-consumer liveness record path for the queue at `queuePath(env)`: the `--daemon` consumer that
 * drains this queue writes it (merge-queue-daemon.mjs) and ticket waiters read it (createDagMergeTrain).
 */
export function queueStandingConsumerPath(env: Env = process.env): string {
  return standingConsumerPath(queueStateDir(env))
}

/** One landing's ticket facts: a first enqueue's options or a re-merge's recovered ones. */
type EnqueueTipOpts = Omit<RemergeTicketOpts, 'drum' | 'resliceOf' | 'priority' | 'lease'> & {
  readonly priority?: string
  readonly criticalReason?: string | null
  readonly drum?: string | null
  readonly lease?: RemergeTicketOpts['lease']
  readonly resliceOf?: string | null
}

/** One `enqueueBranch`: `{ kind: 'busy' }` while the queue flock is held, the branch's older head is being landed, or the
 *  private content check cannot run on this host (retry: no verdict on the branch), else the upserted `ticket`. */
function tryEnqueueBranch(
  ticket: EnqueueTicket,
  o: { readonly file: string; readonly repo: string; readonly env: Env },
):
  | { readonly kind: 'ticket'; readonly ticket: EnqueueResult }
  | { readonly kind: 'busy'; readonly why: string; readonly message: string } {
  try {
    return { kind: 'ticket', ticket: enqueueBranch(ticket, o) }
  } catch (err) {
    const e = err as (Error & { code?: unknown }) | null | undefined
    if (e?.code === QUEUE_LOCK_BUSY || e?.code === TICKET_BEING_LANDED)
      return { kind: 'busy', why: 'MERGE_QUEUE_LOCK_BUSY', message: e.message }
    if (e?.code === PRIVATE_CONTENT_UNCHECKED)
      return { kind: 'busy', why: 'MERGE_ENQUEUE_UNCHECKED', message: e.message }
    throw err
  }
}

/** Share a daemon invocation across concurrently completing DAG nodes and wait for their exact tickets. */
export function createDagMergeTrain({
  repo,
  env,
  say,
  lockTimeoutMs,
  lockPollMs,
}: {
  readonly repo: string
  readonly env: Env
  readonly say: (line: string) => void
  readonly lockTimeoutMs: number
  readonly lockPollMs: number
}): MergeTrain {
  // ONE resolved queue dir: the ticket file and its consumer-liveness record (queueStandingConsumerPath) live under it.
  const file = queuePath(env)
  /** branch -> { sha, opts, since } of its last enqueue; `since` = this train's first enqueue (run-scoped). */
  const tickets = new Map<string, { sha: string; opts: RemergeTicketOpts; since: string }>()
  const startedAt = new Date().toISOString()
  /** branch -> the start of its job in this run (`jobStarted`). */
  const jobStarts = new Map<string, string>()
  let tick: Promise<Sweep> | undefined
  const kick = () => {
    tick ??= delay(COALESCE_MS)
      .then(async () => {
        const args = [
          join(SCRIPT_DIR, 'merge-queue-daemon.mjs'),
          '--once',
          '--queued-only',
          '--json',
        ]
        // Streamed, never buffered: an unbounded drain log never kills the drain (merge-train-once-kick.mts).
        return runOnceDrain(process.execPath, args, { cwd: repo, env, say }) as Promise<Sweep>
      })
      .finally(() => {
        tick = undefined
      })
    return tick
  }
  const outcome = (
    branch: string,
    status: string,
    exit: number,
    note = '',
    logPath: string | null = null,
    mainRed: MainRedFact | null = null,
  ): MergeTrainOutcome => {
    const line = `merge-train: ${status} ${branch}${note ? ` — ${note}` : ''}`
    say(`[kovo-dispatch] ${line}`)
    return {
      exit,
      status,
      line,
      ...(logPath ? { logPath } : {}),
      ...(mainRed ? { mainRed } : {}),
      ...(exit ? { summary: line } : {}),
    }
  }
  // Same path merge-queue-daemon.mjs checks (its child inherits `env`); never kick a sweep while present.
  const gateDir = resolveKovoStatePath('gate', env)
  const redLockFile = join(gateDir, 'main-red.lock')
  // A live `--daemon` consumer of THIS queue wakes on our enqueue and drains: waiters then only re-read their
  // ticket. One registered for another queue dir is no driver here: the waiter kicks sweeps on its own queue.
  const standingFile = queueStandingConsumerPath(env)
  // No-driver kick backoff is capped by the lone-ticket coalesce window (a sweep may hold it that long anyway).
  const backoffCapMs = coalesceWindowMs(env)
  // Long-lived waits re-enter on freshly loaded wait code when merge-train code changes (merge-train-fresh-wait.mts).
  const wait = (branch: string, sha: string): Promise<MergeTrainOutcome> =>
    followFreshMergeWait({ lockTimeoutMs, now: Date.now, say }, step =>
      step.impl.waitForTicket(branch, sha, {
        readTicket: b => readQueue(file).entries.find(e => e.branch === b),
        redLock: () => (existsSync(redLockFile) ? describeRedLock(redLockFile) : null),
        sweepDriver: () => describeStandingConsumer(standingFile),
        backoffCapMs,
        kick,
        outcome,
        say,
        checkCode: step.checkCode,
        now: Date.now,
        sleep: delay,
        lockTimeoutMs: step.lockTimeoutMs,
        lockPollMs,
      }),
    )
  // The ONE landing wait: always keyed by the branch's CURRENT tip (rev-parsed here), never a remembered SHA.
  const enqueueTip = async (
    branch: string,
    {
      stream,
      preflightVerified,
      priority,
      criticalReason = null,
      drum = null,
      lease, // a typed LeaseSource (owner / derived) or undefined
      landing,
      resliceOf = null,
    }: EnqueueTipOpts,
    rearm: RearmRequest,
    remerge: boolean,
  ): Promise<MergeTrainOutcome> => {
    assertTrainHostLocal(dirname(file)) // off the train host: a typed refusal, never a ticket in a retired queue
    const { out: sha } = gitOut(repo, ['rev-parse', '--verify', `refs/heads/${branch}^{commit}`])
    if (!sha) return outcome(branch, 'MISSING', 1, 'finished branch tip does not resolve')
    const prior = tickets.get(branch)
    // A preflight attestation covers only the tree it reviewed: a rebased / repaired tip re-earns it.
    const verified = preflightVerified && (!prior || prior.sha === sha)
    const facts = branchLaneFacts(repo, 'main', sha)
    const skipPreflightReview = !verified && facts.nonKernel
    if (prior && prior.sha !== sha)
      say(
        `[kovo-dispatch] MERGE_REMERGE_TIP job=${stream} pinned=${prior.sha.slice(0, 12)} ` +
          `tip=${sha.slice(0, 12)} (stale pin dropped; enqueueing the current tip)`,
      )
    const opts = {
      stream,
      preflightVerified: verified,
      priority,
      criticalReason, // admitTicketLane: a requested critical lane keeps its operator reason (never capped to high)
      drum,
      lease,
      landing,
      resliceOf,
    }
    const since = prior?.since ?? (remerge ? startedAt : new Date().toISOString())
    tickets.set(branch, { sha, opts, since })
    // An orphan repair is bound to its ticket generation; a remerge to the generation this train enqueued (since its
    // first enqueue, else since the train started): enqueueBranch re-checks an operator park under the queue lock, so
    // a drop / held decision landing while the auto-repair ran is never revived (merge-train-repair-binding.mts).
    const repairBinding = repairBindingFor(env, branch)
    const remergeBinding = remerge && !repairBinding ? { branch, dispatchedAt: since } : null
    // Every enqueue here is a job's: started where it was handed down from, else `jobStarted`, else with this train.
    const jobStartedAt = jobStartFor(env, branch) ?? jobStarts.get(branch) ?? startedAt
    // The check this job asked for on this head (its job-done ran it); an earlier job's check gives no place in line.
    const checkAskedAt = preEnqueueAskedAt(dirname(file), { branch, sha }, jobStartedAt)
    // A busy queue flock is transient (a holder frozen mid-mutation): retry on the landing wait's poll cadence
    // within its lock budget, never settle the node on it. Only a real ticket (or the spent budget) is a result.
    const deadline = Date.now() + lockTimeoutMs
    let ticket: EnqueueResult
    for (;;) {
      const attempt = tryEnqueueBranch(
        {
          branch,
          sha,
          ...opts,
          skipPreflightReview,
          ...facts,
          mainSha: mainHead(repo),
          repairBinding,
          remergeBinding,
          jobStartedAt,
          checkAskedAt,
          rearm,
        },
        { file, repo, env },
      )
      if (attempt.kind === 'ticket') {
        ticket = attempt.ticket
        break
      }
      if (Date.now() >= deadline)
        return outcome(branch, MERGE_STATUS.LOCK_TIMEOUT, 1, `enqueue: ${attempt.message}`)
      say(
        `[kovo-dispatch] ${attempt.why} job=${stream} retry_in=${lockPollMs}ms (${attempt.message})`,
      )
      await delay(lockPollMs)
    }
    // Only a real refusal is ledgered and DROPPED; a SHA another ticket carries follows it (merge-train-enqueue-refusal).
    const refusal = enqueueRefusalOf(ticket)
    if (refusal.kind !== 'admitted')
      return settleEnqueueRefusal(refusal, { branch, sha, stream }, { env, say, wait, outcome })
    say(
      `[kovo-dispatch] MERGE_ENQUEUED job=${stream} sha=${sha.slice(0, 12)} state=${ticket.state}`,
    )
    return wait(branch, sha)
  }
  /** Re-enqueue with the first enqueue's ticket facts (see `remerge`), under the `rearm` request. */
  const reenqueue = async (
    branch: string,
    node: DeclaredNodeTicket | null,
    rearm: RearmRequest,
  ): Promise<MergeTrainOutcome> => {
    assertTrainHostLocal(dirname(file))
    const ticket = readQueue(file).entries.find(e => e.branch === branch) ?? null
    const facts = remergeFacts(branch, tickets.get(branch)?.opts ?? null, ticket, node)
    if (facts.kind !== 'refused') return enqueueTip(branch, facts.opts, rearm, true)
    const { out: sha } = gitOut(repo, ['rev-parse', '--verify', `refs/heads/${branch}^{commit}`])
    const rec = { branch, sha: sha || '', stream: facts.stream, message: facts.message }
    await recordRepairEnqueueRefusal(env, rec, say)
    return outcome(branch, MERGE_STATUS.DROPPED, 1, `remerge refused: ${facts.message}`)
  }
  return {
    jobStarted: branch => {
      if (!jobStarts.has(branch)) jobStarts.set(branch, new Date().toISOString())
    },
    enqueue: async (branch, opts) => enqueueTip(branch, opts, MAIN_MOVED_REARM, false),
    /**
     * Re-merge after an auto-repair / red-main wait: re-enqueue at the branch's CURRENT tip with the first
     * enqueue's ticket facts (merge-train-remerge-facts.mts: this train's enqueue, else the queue ticket's recorded
     * facts, else the owning DAG node's declared `node` facts, else a ledgered refusal; `node` null = no DAG node
     * declares the branch). A same-SHA re-enqueue only re-queues a failed ticket once main moved, so an
     * unchanged tip returns its honest verdict.
     */
    remerge: async (branch, node) => reenqueue(branch, node, MAIN_MOVED_REARM),
    /**
     * `remerge` of an unchanged failed head whose gate failed only on non-kernel cross-host flakes
     * (kernel-branch-flake-retry.mts): re-arms it ONCE per head even though main has not moved.
     */
    flakeRetry: async (branch, node) => reenqueue(branch, node, FLAKE_RETRY_REARM),
  }
}
