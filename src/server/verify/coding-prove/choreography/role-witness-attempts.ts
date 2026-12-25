/**
 * What one role-denial ledger's witness reads already spent (`layer: verify`; `ProveRoleWitnessPort.attempts`). Each
 * bound port opens its own, so the record lives and dies with its run, and a fork's never answers for the live target.
 */

/** What one exact owner request already answered in this run. */
export interface OwnerReplayRecord {
  /** Items a send was already spent on (a listing that still omits one is never refreshed for it again). */
  readonly spentOn: Set<string>
  /** The ids of the latest served listing, else `null` (unanswered, refused or no listing: never refreshed). */
  listed: ReadonlySet<string> | null
}

export interface RoleWitnessAttempts {
  /** Next-round witness pairs already sent, by (shape, origin, target, member, owner). */
  readonly pairs: Set<string>
  /** `(origin, member)` soft denials already corroborated. */
  readonly corroborated: Set<string>
  /** Exact owner wire requests already sent. */
  readonly ownerReplays: Map<string, OwnerReplayRecord>
}

export const newRoleWitnessAttempts = (): RoleWitnessAttempts => ({
  pairs: new Set(),
  corroborated: new Set(),
  ownerReplays: new Map(),
})
