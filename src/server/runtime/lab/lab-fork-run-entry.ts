/**
 * What `lab-fork-run-state.ts` holds for each run (`layer: runtime`, types only): the live entry with its standbys,
 * checked-out forks and work in flight, the entry of a run being disposed, and how a claim on a warming standby ended.
 */
import type { LabForkOutcome, LabForkUniverse } from './lab-fork-router.ts'
import type { LabForkCheckoutRefusal, LabForkStarted } from './lab-fork-run-state.ts'
import type { StandbyArm, StandbyRefill, StandbySlot } from './lab-fork-standby-slot.ts'
import type {
  ContainerSpawnMeter,
  RefusedFinding,
  S0Reading,
  UnsettledFinding,
} from './lab-s0-forkability.ts'

export interface LiveRun<S extends LabForkStarted, K> {
  readonly kind: 'live'
  readonly lifetime: AbortController
  readonly started: Promise<S | RefusedFinding>
  /** The run's canonical origin when its start began (`undefined`: it had no target): only that target can be attested. */
  readonly origin: string | undefined
  /** The containers its start and `S_0` survey launched. */
  readonly meter: ContainerSpawnMeter
  /** The `S_0` attestation in flight, shared by every caller. */
  attesting: Promise<S0Reading> | null
  readonly forks: Map<string, LabForkUniverse>
  /** Every `fork` call and attestation still running: `disposeRun` awaits them all. */
  readonly callers: Set<Promise<unknown>>
  /** Every checkout, standby launch and background teardown on the started universe, which outlives them all. */
  readonly inflight: Set<Promise<unknown>>
  /** Background teardown failures (stale / idle standby disposal), rethrown by `disposeRun`. */
  readonly failures: unknown[]
  /** Every standby, oldest first: at most the run's depth, each warming launch included until it settles. */
  readonly standbys: Set<StandbySlot<K>>
  /** `fork` calls not answered yet: with `forks`, the run's live demand. */
  waiting: number
  /** How long the run's latest fork boot took (`null`: none finished yet). */
  observedBootMs: number | null
  arm: StandbyArm
  refill: StandbyRefill
  /** What a caller still holding the run is answered once it is no longer live. */
  ended: LabForkCheckoutRefusal
}

export type RunEntry<S extends LabForkStarted, K> =
  | LiveRun<S, K>
  | {
      readonly kind: 'disposing'
      readonly promise: Promise<void>
      /** What every call is answered meanwhile. */
      readonly refusal: LabForkCheckoutRefusal
    }

/** What the run's current origin names. */
export type CurrentTarget =
  | { readonly kind: 'none' }
  | { readonly kind: 'named'; readonly origin: string }
  | { readonly kind: 'nameless'; readonly finding: UnsettledFinding }

/** How a caller's claim on the warming standby ended: its fork, a thrown launch, or no fork (none claimed / refused). */
export type ClaimedLaunch =
  | { readonly kind: 'forked'; readonly outcome: LabForkOutcome }
  | { readonly kind: 'failed'; readonly error: unknown }
  | { readonly kind: 'none' }
