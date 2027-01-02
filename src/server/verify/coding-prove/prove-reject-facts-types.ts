/**
 * Import surface of the reject witness facts a settlement carries (`layer: verify`): the fact types by family, their closed
 * `RoundRejectFacts` union, the leaf scrub over it, and the tactic-loop end. Re-exports only, so the tests of this path map
 * to the modules behind it that hold code (`scripts/mutate-fp-guards.mts`); `tsc` covers the type-only ones.
 */
export type {
  CanaryEchoFacts,
  CitedExchange,
  FieldScopeClaimGapFacts,
  GrantWindowIntruderFacts,
  RolePremiseGapFacts,
  RolePremisePeerPivot,
  SlotOrigin,
  TenancyTopologyGapFacts,
  Tier1Unreachable,
  TopologyPivot,
  UnbornAddressGapFacts,
  UnlistedHopRejectFacts,
} from './prove-reject-facts-access.ts'
export type {
  MintFreeMissSubreason,
  MintFreeUnarmedReason,
  MintFreeWriteMissFacts,
  MutationCanaryUnstoredFacts,
  OwnerObjectMismatchFacts,
} from './prove-reject-facts-causal.ts'
export type {
  CleanTwinFiredGapFacts,
  ConservationGapFacts,
  FalseArmResponse,
  FalseArmResponseFacts,
  MathChallengeGapFacts,
  PhaseAttributionGapFacts,
  ProbeSilenceFacts,
  SlotVarianceGapFacts,
  SlotVarianceLeaf,
  StoredRenderGapFacts,
  StoredRenderMissingArm,
  StoredTwinParityDrift,
  TwinHydrationUnsettledFacts,
  TwinRequestFingerprint,
} from './prove-reject-facts-differential.ts'
export type {
  ProtocolSubOracle,
  ResolvedProtocolCustodySubGap,
  RestrictedPremiseSubGap,
  SessionCookieCustodyGapFacts,
} from './prove-reject-facts-protocol.ts'
export type { RoundRejectFacts, RoundRejectKind } from './prove-reject-facts-union.ts'
export { rejectFactsWithLeaves, withRejectFacts } from './prove-reject-facts-leaves.ts'
export { withTacticLoopEnd } from './prove-reject-tactic-loop.ts'
export type { RejectedTacticEnd, RejectedTacticLoop } from './prove-reject-tactic-loop.ts'
