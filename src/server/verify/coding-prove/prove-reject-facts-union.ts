/**
 * PROVE-DX W0-adt: the closed `RoundRejectFacts` ADT (`layer: verify`). A rejecting round's settlement carries
 * exactly one typed witness family beside its rendered hint, discriminated on `kind`, so a settlement never drops a
 * computed comparison into `witness: null`. Witness kinds are fact shapes, never reject codes: every `RoundRejectKind`
 * stays disjoint from the closed reject-code registry (`ORACLE_REJECT_CODE_REGISTRIES`), and no arm re-derives a
 * kernel classifier: arms carry the host-observed comparisons the kernel's verdict already rests on.
 */
import type {
  CanaryEchoFacts,
  FieldScopeClaimGapFacts,
  GrantVetoFacts,
  GrantWindowIntruderFacts,
  ObjectBindingGapFacts,
  RolePremiseGapFacts,
  RoleSlotGapFacts,
  TenancyTopologyGapFacts,
  UnbornAddressGapFacts,
  UnlistedHopRejectFacts,
} from './prove-reject-facts-access.ts'
import type {
  BaselineReadbackUnboundFacts,
  CausalReadUnarmedFacts,
  CausalTransitionGapFacts,
  MintFreeWriteMissFacts,
  MutationCanaryUnstoredFacts,
  OwnerObjectMismatchFacts,
  PolicyEffectSealedFacts,
  PrivateReadCustodyGapFacts,
  PublicVetoFacts,
  ReadbackShapeDiffFacts,
  SeedCustodyFacts,
} from './prove-reject-facts-causal.ts'
import type {
  CleanTwinFiredGapFacts,
  ConservationGapFacts,
  FalseArmResponseFacts,
  MathChallengeGapFacts,
  PhaseAttributionGapFacts,
  ProbeSilenceFacts,
  SlotVarianceGapFacts,
  StoredRenderGapFacts,
  StoredTwinParityDrift,
  TwinHydrationUnsettledFacts,
} from './prove-reject-facts-differential.ts'
import type {
  ControlOrBudgetGapFacts,
  ProtocolCustodyGapFacts,
  SessionCookieCustodyGapFacts,
} from './prove-reject-facts-protocol.ts'

/** Closed sentinel: the settlement computed no structured witness (telemetry: `witness_kind.none`). */
interface UnwitnessedFacts {
  readonly kind: 'unwitnessed'
}

/** Structured facts a rejecting round's settlement carries beside its rendered hint (`ProveRejectionDiff` witness). */
export type RoundRejectFacts =
  | RolePremiseGapFacts
  | GrantVetoFacts
  | ObjectBindingGapFacts
  | RoleSlotGapFacts
  | ProtocolCustodyGapFacts
  | BaselineReadbackUnboundFacts
  | ReadbackShapeDiffFacts
  | ControlOrBudgetGapFacts
  | TenancyTopologyGapFacts
  | FieldScopeClaimGapFacts
  | CausalTransitionGapFacts
  | MintFreeWriteMissFacts
  | PolicyEffectSealedFacts
  | OwnerObjectMismatchFacts
  | MutationCanaryUnstoredFacts
  | CausalReadUnarmedFacts
  | PrivateReadCustodyGapFacts
  | PublicVetoFacts
  | SeedCustodyFacts
  | StoredRenderGapFacts
  | StoredTwinParityDrift
  | TwinHydrationUnsettledFacts
  | FalseArmResponseFacts
  | SlotVarianceGapFacts
  | CleanTwinFiredGapFacts
  | MathChallengeGapFacts
  | ProbeSilenceFacts
  | ConservationGapFacts
  | UnbornAddressGapFacts
  | UnlistedHopRejectFacts
  | SessionCookieCustodyGapFacts
  | GrantWindowIntruderFacts
  | CanaryEchoFacts
  | PhaseAttributionGapFacts
  | UnwitnessedFacts

export type RoundRejectKind = RoundRejectFacts['kind']
