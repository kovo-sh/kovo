/**
 * A live claim whose ticket was re-enqueued at a newer head (merge-train-queue-store.mts `enqueueBranch`): the gate on the
 * old head keeps running after the ticket re-arms as `queued`, so the queue records it here instead of nulling the
 * claim. While its claimant lives the new head stays queued (never two gates on one branch); every other ticket is
 * claimed as usual, whatever the old head's pre-enqueue fact. The old gate's own settle (stale: the head moved), the
 * release of that exact claim (`releaseOwnedClaim`) or its claimant's death ends it.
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

/**
 * The live superseded claims: `held` = branches whose new head stays queued. A dead claimant's record is dropped with
 * one line. Mutates `entries`.
 */
export function supersededClaimHold<
  T extends { readonly branch: string; supersededClaim?: SupersededClaim | null },
>(
  entries: readonly T[],
  alive: (pid: unknown, owner: BootIdentity | null) => boolean,
): {
  readonly held: ReadonlySet<string>
  readonly lines: readonly string[]
} {
  const held = new Set<string>()
  const lines: string[] = []
  for (const e of entries) {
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
  return { held, lines }
}
