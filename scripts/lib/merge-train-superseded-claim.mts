/**
 * One branch, one gate: why a claim leaves a branch's ticket queued although nothing is wrong with it (`oneGateHold`).
 *
 * 1. A live claim whose ticket was re-enqueued at a newer head (merge-train-queue-store.mts `enqueueBranch`): the gate on the
 * old head keeps running after the ticket re-arms as `queued`, so the queue records it here instead of nulling the
 * claim. While its claimant lives the new head stays queued (never two gates on one branch); every other ticket is
 * claimed as usual, whatever the old head's pre-enqueue fact. The old gate's own settle (stale: the head moved), the
 * release of that exact claim (`releaseOwnedClaim`) or its claimant's death ends it.
 *
 * 2. A live `enqueue` of another head of the branch (`EnqueueAtWork`, on the queue document: the branch may have no
 * ticket yet). Its pre-enqueue check runs for minutes before it writes the ticket, and a gate on the old head meanwhile
 * is wasted, with every ticket batched or stacked on it (2026-12-30). It ends when that enqueue is taken or refused
 * (`enqueueBranch`), when it stops earlier (merge-train-queue-store.mts `whileEnqueueAtWork`) or when its process dies.
 */
import { parseBootIdentity, type BootIdentity } from './boot-safe-lock.mts'

/** The still-running claim on a ticket's previous head. */
export interface SupersededClaim {
  readonly sha: string
  readonly claimedBy: number
  readonly claimOwner: unknown
  readonly claimedAt: unknown
}

interface ClaimFacts {
  readonly sha?: unknown
  readonly state?: unknown
  readonly claimedBy?: unknown
  readonly claimOwner?: unknown
  readonly claimedAt?: unknown
  readonly supersededClaim?: SupersededClaim | null
}

/**
 * The superseded claim a re-enqueue of `cur` at `sha` records: an in-flight claim on another head becomes one;
 * an earlier one still recorded is kept (its gate has not settled yet); else null.
 */
export function supersededClaimOf(
  cur: ClaimFacts | null | undefined,
  sha: string,
): SupersededClaim | null {
  if (cur && cur.state === 'in_flight' && cur.sha !== sha && typeof cur.claimedBy === 'number')
    return {
      sha: String(cur.sha),
      claimedBy: cur.claimedBy,
      claimOwner: cur.claimOwner ?? null,
      claimedAt: cur.claimedAt ?? null,
    }
  return cur?.supersededClaim ?? null
}

/** Ends the superseded claim on `sha` (its gate settled stale); true when one was recorded. */
export function settleSupersededClaim(
  e: { supersededClaim?: SupersededClaim | null },
  sha: string,
): boolean {
  if (e.supersededClaim?.sha !== sha) return false
  e.supersededClaim = null
  return true
}

/** Ends the superseded claim only when it is exactly `claim` (head, claimant pid and claim time); true when it was. */
export function endSupersededClaim(
  e: { supersededClaim?: SupersededClaim | null },
  claim: { readonly sha: string; readonly claimedBy: number; readonly claimedAt: string },
): boolean {
  const c = e.supersededClaim
  if (c?.claimedBy !== claim.claimedBy || c.claimedAt !== claim.claimedAt) return false
  return settleSupersededClaim(e, claim.sha)
}

/** A running `enqueue` of `sha`: recorded before its checks start, so no claim gates another head of the branch. */
export interface EnqueueAtWork {
  readonly branch: string
  readonly sha: string
  readonly pid: number
  readonly owner: BootIdentity
  readonly since: string
}

interface EnqueuesAtWork {
  enqueues?: EnqueueAtWork[]
}

function keepEnqueues(q: EnqueuesAtWork, kept: EnqueueAtWork[]): void {
  if (kept.length > 0) q.enqueues = kept
  else delete q.enqueues
}

/** Record a running enqueue. Every process has its own record, so two enqueues of one branch both count. */
export function beginEnqueue(q: EnqueuesAtWork, work: EnqueueAtWork): void {
  endEnqueue(q, work.branch, work.pid)
  keepEnqueues(q, [...(q.enqueues ?? []), work])
}

/** The enqueue of `branch` by process `pid` ended: taken, refused or failed. */
export function endEnqueue(q: EnqueuesAtWork, branch: string, pid: number): void {
  keepEnqueues(
    q,
    (q.enqueues ?? []).filter(w => w.branch !== branch || w.pid !== pid),
  )
}

/**
 * `held` = the branches whose ticket a claim leaves queued: the old head's gate still runs, or another head is being
 * enqueued. `lines`: one per ticket left queued and reason. A dead owner's record is dropped with one line. Mutates `q`.
 */
export function oneGateHold<
  T extends {
    readonly branch: string
    readonly sha?: unknown
    readonly state?: unknown
    supersededClaim?: SupersededClaim | null
  },
>(
  q: EnqueuesAtWork & { readonly entries: readonly T[] },
  alive: (pid: unknown, owner: BootIdentity | null) => boolean,
): {
  readonly held: ReadonlySet<string>
  readonly lines: readonly string[]
} {
  const held = new Set<string>()
  const lines: string[] = []
  for (const e of q.entries) {
    const c = e.supersededClaim
    if (!c) continue
    if (!alive(c.claimedBy, parseBootIdentity(c.claimOwner))) {
      e.supersededClaim = null
      lines.push(
        `SUPERSEDED_CLAIM_ENDED branch=${e.branch} sha=${c.sha.slice(0, 12)} from_pid=${c.claimedBy} cause=dead`,
      )
      continue
    }
    held.add(e.branch)
    lines.push(
      `CLAIM_HELD reason=superseded_claim_in_flight branch=${e.branch} sha=${c.sha.slice(0, 12)} pid=${c.claimedBy} (left queued)`,
    )
  }
  const live: EnqueueAtWork[] = []
  for (const w of q.enqueues ?? []) {
    if (alive(w.pid, parseBootIdentity(w.owner))) live.push(w)
    else
      lines.push(
        `ENQUEUE_AT_WORK_ENDED branch=${w.branch} sha=${w.sha.slice(0, 12)} from_pid=${w.pid} cause=dead`,
      )
  }
  keepEnqueues(q, live)
  for (const e of q.entries) {
    const newer = live.filter(w => w.branch === e.branch && w.sha !== e.sha)
    if (newer.length === 0) continue
    held.add(e.branch)
    if (e.state !== 'queued') continue // in flight or settled: no claim leaves it queued
    lines.push(
      `CLAIM_HELD reason=newer_head_enqueue_at_work branch=${e.branch} sha=${String(e.sha).slice(0, 12)} ` +
        `new_sha=${newer.map(w => w.sha.slice(0, 12)).join(',')} pid=${newer.map(w => w.pid).join(',')} (left queued)`,
    )
  }
  return { held, lines }
}
