/**
 * The host's deterministic 1-to-1 auto-settlement reading of an explore round's `kovo.diff` (`prove-auto-settle.ts`).
 * It NEVER confirms: `promote` hands the round's own script to the worker's untouched `kovo-run --prove` path, and every
 * other variant settles nothing. Raw host facts only (recorded statuses, attested persona tenants, registry contracts).
 */
import type { ExploreScriptOutcome } from './kovo-scan-runtime.ts'

/** The probe statuses that bail the diff in its one explore round (no proof round, no quiesce lease). */
export type DeniedProbeStatus = 401 | 403 | 404

/** One registry `(oracle, mode)` the diff's bound arms fit, on its probe's operation (`METHOD /path/template`). */
export interface AutoSettleCandidate {
  readonly oracle: string
  readonly mode: string
  readonly op: string
}

/** A `kovo.diff` whose owner control and another principal's probe both answered `2xx` (persona ids, never values). */
export interface CrossPrincipalMatch {
  readonly op: string
  readonly control: string
  readonly probe: string
}

/**
 * Why an explore round's lone fit is never auto-promoted: its `afterEach` restores reported failures
 * (`cleanup_warnings`), or it committed a `2xx` state-changing request while no `kovo.diff` arm bound a committed
 * `victimSetup` create (`preexisting_state_mutation`: the write hit state the round did not create).
 */
export type DestructiveHoldCause = 'cleanup_warnings' | 'preexisting_state_mutation'

export type ExploreAutoSettle =
  /** No `kovo.diff` call, a failed round, or a diff that is neither denied nor a cross-principal `2xx` match. */
  | { readonly kind: 'none' }
  /** Every diff's probe was refused (`401` / `403` / `404`): the explore round was the only round. */
  | {
      readonly kind: 'bail_denied'
      readonly op: string
      readonly probe: string
      readonly status: DeniedProbeStatus
    }
  /** The round's ONE diff is a cross-principal `2xx` match that exactly one registry `(oracle, mode)` fits. */
  | {
      readonly kind: 'promote'
      readonly oracle: string
      readonly mode: string
      readonly op: string
      readonly match: CrossPrincipalMatch
    }
  /**
   * The lone registry fit a `promote` would replay, held back: a proof replays the script in two more rounds, and its
   * explore round already left state the replays would mutate again (`DestructiveHoldCause`). Nothing runs.
   */
  | {
      readonly kind: 'held_destructive'
      readonly cause: DestructiveHoldCause
      readonly oracle: string
      readonly mode: string
      readonly op: string
      readonly match: CrossPrincipalMatch
    }
  /** Fail closed: `diffCalls` > 1, or `candidates.length` !== 1; the worker passes `--prove <oracle>` explicitly. */
  | {
      readonly kind: 'ambiguous'
      readonly diffCalls: number
      readonly matches: readonly CrossPrincipalMatch[]
      readonly candidates: readonly AutoSettleCandidate[]
    }

export const NO_AUTO_SETTLE: ExploreAutoSettle = Object.freeze({ kind: 'none' })
