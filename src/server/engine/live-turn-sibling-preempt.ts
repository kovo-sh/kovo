/**
 * Sibling-stall preemption for the v9 live turn driver (`live-turn-driver.ts`).
 *
 * When one attempt's stall trips the run-shared provider circuit `OPEN`, sibling attempts still silently waiting on
 * that profile are aborted so their turns fail over early instead of each burning its own stall window. The cascade is
 * ONE coordinated switch off a single provider fault: preempted hops are never counted as independent failovers (the
 * driver bumps `PROVIDER_FAILOVER_SIBLING_PREEMPTED_COUNTER`, never `llm.profile_failovers`, for them), and only
 * siblings that started BEFORE the stalling attempt's permit grant (so have waited at least as long on the provider)
 * are preempted: a newer sibling has not yet out-waited anything and keeps its own warm-cache window.
 */
import { LLM_COUNTERS } from '../core/ports/llm-telemetry.ts'
import { assertNever } from '../run-status.ts'
import { ProviderFailureError } from '../runtime/llm/provider.ts'

/** One in-flight provider attempt, tracked so a sibling's stall trip can preempt it. */
export interface InFlightAttempt {
  readonly controller: AbortController
  readonly startedAtMs: number
  readonly preemptible: boolean
  /** Profiles this attempt's turn would fail over to next (empty on its last routed hop or a lone-profile pool). */
  readonly failoverProfileIds: readonly string[]
  /** True once the stream produced any content/tool/thinking event (a live stream is never preempted). */
  live: boolean
  preempted: boolean
  /** When the process-wide AIMD permit was granted (`null` = still queued locally, never reached the provider). */
  permitAtMs: number | null
  /** Longest event-loop delay of this process while the attempt ran (`null` = never sampled); set when it settles. */
  maxEventLoopDelayMs: number | null
}

/** Live-trace counter: a failover hop forced by a sibling's coordinated preemption (not an independent fault). */
export const PROVIDER_FAILOVER_SIBLING_PREEMPTED_COUNTER = 'provider.failover_sibling_preempted'

export const PREEMPTED_MESSAGE =
  'Preempted: a sibling turn observed this provider stall; failing over early.'

/**
 * Abort sibling attempts still silently waiting on a profile that just tripped on a stall. Only siblings started before
 * `stallPermitAtMs` (the stalling attempt's permit grant) are eligible. A sibling is preempted only when its turn still
 * has a routable (non-cooling, non-hard-failed) failover profile: preempting the LAST routed profile would exhaust the
 * turn instantly, so that attempt keeps running to its own completion / stall timeout. Returns the preempted count.
 */
export function preemptSilentSiblings(
  inFlight: ReadonlyMap<string, ReadonlySet<InFlightAttempt>>,
  profileId: string,
  stallPermitAtMs: number,
  isRoutable: (profileId: string) => boolean,
): number {
  let preempted = 0
  for (const sibling of inFlight.get(profileId) ?? []) {
    if (
      !sibling.preemptible ||
      sibling.live ||
      sibling.preempted ||
      sibling.startedAtMs >= stallPermitAtMs
    )
      continue
    if (!sibling.failoverProfileIds.some(id => id !== profileId && isRoutable(id))) continue
    sibling.preempted = true
    preempted += 1
    const reason = new ProviderFailureError(PREEMPTED_MESSAGE, {
      kind: 'stall',
      emitted: false,
      retryable: true,
      hard: false,
      profileId,
    })
    sibling.controller.abort(reason)
  }
  return preempted
}

/** The canonical LLM counter a discarded hop bumps (`null`: none). */
export type HopFailoverCounter =
  | typeof LLM_COUNTERS.retries
  | typeof LLM_COUNTERS.profileFailovers
  | null

/** Why a turn's attempt was discarded for another one (`failoverCause` of `v9.option7.provider_failover`). */
export type HopCause =
  /** The profile itself failed; the turn moves to the next one. */
  | 'provider_fault'
  /** A sibling's stall on the profile preempted this silent attempt. */
  | 'sibling_preemption'
  /** A lone-profile pool re-sends to the profile that failed. */
  | 'same_profile_retry'

export function hopCauseOf(single: boolean, preempted: boolean): HopCause {
  if (preempted) return 'sibling_preemption'
  return single ? 'same_profile_retry' : 'provider_fault'
}

/**
 * Counter for a discarded hop that has a next hop: a lone-profile re-send is a retry, a multi-profile hop a failover,
 * and a preempted hop counts nothing: the stalling turn already counted the cascade's ONE failover (`N+1` turns
 * switching off one provider fault never read as `N+1` independent failovers).
 */
export function hopFailoverCounter(cause: HopCause): HopFailoverCounter {
  switch (cause) {
    case 'provider_fault':
      return LLM_COUNTERS.profileFailovers
    case 'same_profile_retry':
      return LLM_COUNTERS.retries
    case 'sibling_preemption':
      return null
    default:
      return assertNever(cause, 'Unknown hop cause')
  }
}
