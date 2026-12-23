/**
 * Per-profile isolation of hard (auth / quota) provider failures in a multi-profile pool.
 *
 * A hard failure is THAT profile's death, never the pool's: the profile leaves routing for its hard cooldown
 * (`FAILURE_POLICY.cooldown.hardMs`) while any non-hard sibling remains, and it types an exhausted call only when no
 * profile failed soft. Shared by the runtime `providerPool` and the v9 turn driver (one primitive, both callers).
 */
import { type HostRuntime, liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { FAILURE_POLICY } from './failure-policy.ts'

/** Profiles whose latest failure was hard, excluded from routing until their hard cooldown expires. */
export class HardFailedProfiles {
  /** Hard-cooldown expiry per profile id (bounded by the pool's profiles; a success clears its entry). */
  private readonly untilMs = new Map<string, number>()
  private readonly runtime: HostRuntime

  constructor(runtime: HostRuntime = liveHostRuntime) {
    this.runtime = runtime
  }

  /** Record a failed attempt: a hard failure excludes the profile; a soft one leaves its state untouched. */
  note(profileId: string, hard: boolean): void {
    if (!hard) return
    this.untilMs.set(profileId, this.runtime.monotonicNow() + FAILURE_POLICY.cooldown.hardMs)
  }

  /** A served attempt re-admits the profile. */
  clear(profileId: string): void {
    this.untilMs.delete(profileId)
  }

  /** Whether the profile is still inside its hard cooldown. */
  excludes(profileId: string): boolean {
    const until = this.untilMs.get(profileId)
    if (until === undefined) return false
    if (until > this.runtime.monotonicNow()) return true
    this.untilMs.delete(profileId)
    return false
  }

  /**
   * Candidates minus hard-failed profiles. When every candidate is hard-failed the list is returned unchanged, so a
   * whole-pool auth / quota outage re-surfaces its typed hard failure immediately instead of routing nowhere.
   */
  route<T extends { readonly id: string }>(candidates: readonly T[]): readonly T[] {
    const live = candidates.filter(c => !this.excludes(c.id))
    return live.length > 0 ? live : candidates
  }
}

/**
 * The failure an exhausted multi-profile call surfaces: the latest soft failure when any profile failed soft, else
 * the latest hard one. A mixed pool (one `402`, the rest transient) therefore never reads as a whole-pool quota death.
 */
export class PoolExhaustionFailure<T extends { readonly hard?: boolean }> {
  private lastSoft: T | null = null
  private lastHard: T | null = null

  note(failure: T): void {
    if (failure.hard === true) this.lastHard = failure
    else this.lastSoft = failure
  }

  get surfaced(): T | null {
    return this.lastSoft ?? this.lastHard
  }
}
