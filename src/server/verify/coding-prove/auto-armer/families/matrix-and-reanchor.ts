/**
 * Matrix & re-anchor auto-armer family (`layer: verify`, C105 W0): the host armers that re-judge a claim on an isolated
 * cloned sub-round (`withSubRound`) through the caller's untouched settlement.
 *
 * - `settleMatrixRepresentative`: one auto-matrix leak group's representative cell, seeded with exactly its owner
 *   readback / probe / control hops, after any host isolation hops the plan brokers on the sub-round;
 * - `grantVetoReanchorPort`: the fresh-object clean-anchor re-anchor of an `intervening_share_or_grant` rejection
 *   (`reanchorFreshTenancyObject`), whose own sub-round settles with `SUB_ROUND_POLICY` (it never re-arms again).
 */
import {
  reanchorFreshTenancyObject,
  type FreshReanchorClaim,
  type FreshReanchorOutcome,
  type FreshReanchorPolicy,
} from '../../prove-fresh-object-reanchor.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from '../../prove-round-state.ts'
import { withHostSendFailure, type HostSendOutcome } from '../../support/prove-armer-helpers.ts'
import { withSubRound } from '../sub-round.ts'

/** A host-armed sub-round's settlement never auto-arms again (no re-anchor, no brokered control, no recursion). */
export const SUB_ROUND_POLICY: FreshReanchorPolicy = Object.freeze({ kind: 'sub_round' })

/** The caller's untouched settlement of a (sub-)round under an auto-arm policy. */
export type PolicySettle = (
  state: RoundState,
  policy: FreshReanchorPolicy,
) => Promise<RoundExecutionResult>

/**
 * Settles one representative on a sub-round seeded with `seed`: `hops` brokers its host isolation hops first, then
 * `settle` judges it. A typed host send refusal ends as `failed` (the round keeps its own verdict); every hop the
 * sub-round sent joins the round's transcript.
 */
export function settleMatrixRepresentative(
  state: RoundState,
  seed: readonly RecordedProveExchange[],
  hops: (sub: RoundState) => Promise<void>,
  settle: (sub: RoundState) => Promise<RoundExecutionResult>,
): Promise<HostSendOutcome<RoundExecutionResult>> {
  return withSubRound(state, seed, sub =>
    withHostSendFailure(async () => {
      await hops(sub)
      return settle(sub)
    }),
  )
}

/** The grant-veto re-anchor port: re-anchors on a fresh object and judges that sub-round with `SUB_ROUND_POLICY`. */
export type GrantVetoReanchor = (
  claim: FreshReanchorClaim,
  policy: Extract<FreshReanchorPolicy, { kind: 'enabled' }>,
) => Promise<FreshReanchorOutcome>

export function grantVetoReanchorPort(
  core: ProveHostCore,
  state: RoundState,
  settle: PolicySettle,
): GrantVetoReanchor {
  return (claim, policy) =>
    reanchorFreshTenancyObject(core, state, claim, policy, sub => settle(sub, SUB_ROUND_POLICY))
}
