/**
 * Critical-lane scope (LAST-DATA-BACKED-FRUITS: a): which `critical` tickets may PREEMPT a healthy mid-flight
 * speculative gate.
 *
 * The critical lane (merge-train-critical-lane.mts) lands its ticket right after the head, BEFORE the speculative
 * candidate stacked on that head: main then moves past the candidate's base and the train discards its gate
 * (`SPECULATIVE_DISCARD reason=base_mismatch`, ~3 min of gate work each). Only an emergency is worth that:
 *   - `open_p0`: the branch owns an OPEN post-merge P0 (`fix-p0-<id>`, a soundness / FP emergency);
 *   - `main_red`: admitted while `main-red.lock` was present (a main-red fix-forward);
 *   - an operator `--critical-reason main-red|p0`.
 * Every other critical admission (`train_tooling`, operator `merge-infra`) is `chained`: the lane never claims it;
 * the speculation claims it as its next batch (`SPECULATIVE_CRITICAL_WAVE`), stacked on the head's tip, or, when a
 * speculative gate is already in flight, on the NEXT speculative tip built on top of that landing.
 * Fail closed toward P0 response: a critical ticket without a typed stored admission (legacy entry) is an emergency.
 */
import type { CriticalAdmission } from './merge-train-priority.mts'
import { entryPriority } from './merge-train-priority.mts'

/** `any`: every ticket enqueued `critical`; `emergency`: only the ones allowed to preempt a speculative gate. */
export type CriticalScope = 'any' | 'emergency'

interface ScopedEntry {
  readonly priority?: unknown
  readonly laneAdmission?: unknown
}

/** The stored critical admission's typed reason, or null (legacy entry / not a critical admission). */
function storedAdmission(entry: ScopedEntry): CriticalAdmission | null {
  const a = entry.laneAdmission as { kind?: unknown; via?: { kind?: unknown } } | undefined
  if (a?.kind !== 'critical' || typeof a.via?.kind !== 'string') return null
  return a.via as CriticalAdmission
}

/** Does this critical admission preempt (emergency) or chain onto the next speculative tip? */
export function admissionUrgency(via: CriticalAdmission | null): 'emergency' | 'chained' {
  if (via === null) return 'emergency'
  switch (via.kind) {
    case 'open_p0':
    case 'main_red':
      return 'emergency'
    case 'operator':
      return via.reason === 'merge-infra' ? 'chained' : 'emergency'
    case 'train_tooling':
      return 'chained'
    default:
      return 'emergency' // an unknown future admission fails closed toward P0 response
  }
}

/** Is `entry` a `critical` ticket inside `scope`? */
export function inCriticalScope(entry: ScopedEntry, scope: CriticalScope): boolean {
  if (entryPriority(entry) !== 'critical') return false
  switch (scope) {
    case 'any':
      return true
    case 'emergency':
      return admissionUrgency(storedAdmission(entry)) === 'emergency'
    default:
      throw new Error(
        `merge-train critical scope: unexpected ${JSON.stringify(scope satisfies never)}`,
      )
  }
}

/** Why a claim of the queue waits (merge-train-queue.mjs `dequeueReadyBatch`, `criticalClaimable`). */
export type ClaimHold =
  | { readonly kind: 'none' }
  /** An `unverified` ticket gates under a live claim (pre-enqueue-deferral.mts): nothing stacks on its tip. */
  | { readonly kind: 'unverified_in_flight'; readonly branch: string; readonly sha: string }

/**
 * The hold on a claim of `scope` (`false` = any ticket) while `gating` (the in-flight unverified ticket of a live
 * claim, merge-train-batch-size.mts `unverifiedInFlight`; null = none) gates. An EMERGENCY critical-lane claim gates on
 * main, not on the unverified tip (merge-train-critical-lane.mts re-gates it solo on main when the head fails), so it
 * is never held; every other claim (normal / batched / speculative, an `any`-scope critical wave) would stack on the
 * unverified tip and is held.
 */
export function unverifiedHold(
  gating: { readonly branch: string; readonly sha: string } | null,
  scope: false | CriticalScope,
): ClaimHold {
  if (gating === null || scope === 'emergency') return { kind: 'none' }
  return { kind: 'unverified_in_flight', branch: gating.branch, sha: gating.sha }
}
