/**
 * The states of a run's warm standby forks (`layer: runtime`, types only): what `lab-fork-run-state.ts` keeps for each
 * standby launch, for the caller that claimed it, and for the prewarm signal and refill that maintain them.
 */
import type { ForkReadmission } from './lab-fork-pg-route.ts'
import type {
  LabForkOutcome,
  LabForkUnavailableReason,
  LabForkUniverse,
} from './lab-fork-router.ts'

/** A launched fork and its re-admission: whether the isolation it launched under still holds on the live stack. */
export interface LaunchedFork {
  readonly fork: LabForkUniverse
  readonly readmit: (signal: AbortSignal) => Promise<ForkReadmission>
}

export type StandbyClaimant = {
  readonly signal: AbortSignal
  readonly resolve: (outcome: LabForkOutcome) => void
  readonly reject: (err: unknown) => void
}

export type StandbySlot<K> =
  | {
      readonly state: 'warming'
      readonly key: K
      readonly cancel: AbortController
      readonly promise: Promise<StandbySettled>
      claimant: StandbyClaimant | null
    }
  | ({ readonly state: 'ready'; readonly key: K } & LaunchedFork)

export type WarmingSlot<K> = Extract<StandbySlot<K>, { state: 'warming' }>
export type ReadySlot<K> = Extract<StandbySlot<K>, { state: 'ready' }>

/** How one standby launch settled: its fork armed or went to a live claimant, else it was dropped. */
export type StandbySettled = 'delivered' | 'dropped'

/** The prewarm signal the standby is maintained for, armed with its abort listener. */
export type StandbyArm =
  | { readonly kind: 'unarmed' }
  | { readonly kind: 'armed'; readonly signal: AbortSignal; readonly disarm: () => void }

/**
 * Whether refill may launch: `enabled`, `pool_drained` (paused until the next standby arms, checkout is served or
 * prewarm arms, so a drained DB pool is never polled), or `disabled` by a standby launch that answered `unavailable` (`prewarm`
 * resolves its reason) or failed (`prewarm` rethrows the engine error).
 */
export type StandbyRefill =
  | { readonly kind: 'enabled' }
  | { readonly kind: 'pool_drained' }
  | { readonly kind: 'disabled'; readonly cause: StandbyDisabled }

export type StandbyDisabled =
  | { readonly kind: 'unavailable'; readonly reason: LabForkUnavailableReason }
  | { readonly kind: 'failed'; readonly error: unknown }
