/**
 * Top-up of a red batch's retest (E2L-P50-1226-19 a). A red batch whose culprits were named (merge-batch-smart-triage.mts)
 * re-gates its other members together. That retest costs one gate whatever its size, so on the merge train the waiting
 * tickets join each retest up to the claim's own batch size, instead of waiting for it and then gating:
 *   - merge-batch asks its `topUp` port for tickets that may join the kept members (merge-train-speculative.mts claims
 *     them; a hand run has no queue: NO_TOP_UP), gives each the same preflight as a claimed member and gates kept +
 *     joined as one group;
 *   - green lands them all; red on a new failing test names culprits again, else the whole group splits as usual;
 *   - the named culprits still gate on their own afterwards, without joined tickets.
 * Only the culprit-named retest is topped up: the line / failing-test blame proves its owner by "red with it, green
 * without it", and a joined ticket would change the second half of that proof.
 */
import { entryPriority } from './merge-train-priority.mts'

/** The per-ticket batch options of queue claims: branch names pinned to their claimed SHAs, with lane + review facts. */
export interface ClaimOpts {
  readonly branches: readonly string[]
  readonly pins: Record<string, string>
  readonly priorities: Record<string, unknown>
  readonly opusReviewShas: Record<string, unknown>
}

/** Claim waiting tickets that may gate with `kept` (branch names); null: none join. */
export type TopUp = (kept: readonly string[]) => Promise<ClaimOpts | null>
/** A run no queue claimed: nothing waits. */
export const NO_TOP_UP: TopUp = async () => null

interface ToppedClaim {
  readonly branch: string
  readonly sha: string
  readonly priority?: unknown
  readonly opusReviewSha?: unknown
}

/** The batch options of `claims`, pinned to the exact claimed SHAs. */
export function claimOpts(claims: readonly ToppedClaim[]): ClaimOpts {
  return {
    branches: claims.map(c => c.branch),
    pins: Object.fromEntries(claims.map(c => [c.branch, c.sha])),
    /** Each claim's train lane: main-landing-bus events carry it (merge-batch-landing.mts announceMainLanding). */
    priorities: Object.fromEntries(claims.map(c => [c.branch, c.priority])),
    opusReviewShas: Object.fromEntries(
      claims.filter(c => c.opusReviewSha).map(c => [c.branch, c.opusReviewSha]),
    ),
  }
}

/**
 * May waiting tickets join a retest of red batch `batch`? Never one that holds a critical ticket, kept or blamed: a
 * joined ticket that fails would add gate rounds the critical one waits for.
 */
export const mayTopUp = (batch: readonly ToppedClaim[]): boolean =>
  !batch.some(c => entryPriority(c) === 'critical')
