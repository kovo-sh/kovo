/**
 * Closed vocabulary of the `self_role_grant` oracle (type-only): its host-built input, its branded premises and every
 * reject code it may emit. `leads/reject-codes/self-role-grant.ts` classifies {@link SelfRoleGrantRejectCode} totally, so
 * a code added here without a class fails `tsc`.
 */
import type { HostVerifiedPremise } from '../../../../shared/brands.ts'
import type {
  AbsentAnonRefusalPair,
  AbsentRefusalUndecidableReason,
  FactExchange,
  RawFactExchangeInput,
} from '../../fact-graph/types.ts'
import type { PriorGrantEpochFact } from '../../support/prior-grant-epoch.ts'
import type { FactCustodyView } from '../../support/scoped-capability-lattice.ts'

export type Path = readonly string[]
export type JsonValue = null | boolean | number | string | readonly JsonValue[] | JsonObject
type JsonObject = { readonly [key: string]: JsonValue }
export type Fx = FactExchange
export type V = FactCustodyView
export type Chain = readonly Fx[]

/** Codes of the `deniedBeforeG < M < bridge* < grantedAfterG` chain both principals must hold. */
export type ChainRejectCode =
  | 'chain_actor_mismatch'
  | 'chain_order'
  | 'denied_before_not_strict'
  | 'granted_after_not_substantive'
  | 'mutation_credential_unbound'
  | 'mutation_is_gate_operation'
  | 'mutation_not_committed'
  | 'non_credential_headers_drift'
  | 'origin_not_quiesced'
  | 'prior_gate_access'
  | 'target_scope_drift'
export type BridgeRejectCode = 'session_bridge_not_credential_hop' | 'session_bridge_too_long'
export type CustodyRejectCode =
  | 'credential_rotated_unattested'
  | 'post_grant_credential_split'
  | 'rotation_credential_shared'
  | 'rotation_credential_unbound'
  | 'rotation_not_consumed'
  | 'rotation_not_emitted'
  | 'unknown_custody'
export type ReadbackRejectCode =
  | 'readback_no_state_delta'
  | 'readback_not_self_record'
  | 'readback_unbound'
export type ParamPlaneRejectCode =
  | 'premise_param_plane_ambiguous_duplicate_key'
  | 'premise_param_plane_body_unobserved'
  | 'premise_param_plane_malformed_percent_encoding'
export type TwinRejectCode =
  | 'twin_chain_actor_mismatch'
  | 'twin_chain_order'
  | 'twin_credential_rotated'
  | 'twin_denied_before_not_strict'
  | 'twin_granted_after_not_substantive'
  | 'twin_granted_object_not_superior'
  | 'twin_missing_exchange'
  | 'twin_mutation_credential_unbound'
  | 'twin_mutation_is_gate_operation'
  | 'twin_mutation_not_committed'
  | 'twin_mutation_operation_unbound'
  | 'twin_mutation_operation_unobserved'
  | 'twin_non_credential_headers_drift'
  | 'twin_not_fresh'
  | 'twin_origin_not_quiesced'
  | 'twin_prior_gate_access'
  | 'twin_target_scope_drift'
  | 'twin_value_reversal_unproven'
export type PremiseRejectCode =
  | ParamPlaneRejectCode
  | TwinRejectCode
  | 'premise_not_host_verified'
  | 'premise_schema_field_open'
  | 'premise_unknown_kind'
  | 'premise_write_not_causal'
  | 'premise_write_not_read_back'
/** Every code the oracle rejects with. */
export type SelfRoleGrantRejectCode =
  | AbsentRefusalUndecidableReason
  | BridgeRejectCode
  | ChainRejectCode
  | CustodyRejectCode
  | PremiseRejectCode
  | ReadbackRejectCode
  | 'alive_after_unbound'
  | 'alive_before_unbound'
  | 'anon_gate_unbound'
  | 'granted_object_not_superior'
  | 'malformed_input'
  | 'missing_exchange'
  | 'origin_quiesce_unproven'
  | 'principal_unbound'
  | 'prior_run_grant_veto'
  | 'public_access_veto'
  | 'self_identity_unanchored'
  | 'superior_control_unbound'
  | 'transcript_integrity'

/** The literal `true` only the host's premise minter writes, tied to the one premise kind it attests. */
type HostMinted<K extends string> = true & HostVerifiedPremise<K>
/** How `grantedAfterG`'s credential descends from `C_0` (`C_1` emitted by `M` / a bridge hop, then consumed). */
export type RefreshChainCustody = Readonly<
  | { kind: 'same_credential' }
  | { kind: 'attested_rotation'; credentialHandle: string; emittedByExchangeId: string }
>
/** Host attestation that `transcript` holds every exchange the host saw over `[fromSeq, toSeq]`. */
export type OriginQuiesceProof = Readonly<{
  hostVerified: HostMinted<'quiesce'>
  transcriptComplete: true
  fromSeq: number
  toSeq: number
}>
/** Fresh unprovisioned twin `P'` replaying `M` after the main grant (same credential, no bridge). */
export type TwinReplay = Readonly<{
  principal: string
  hostMintedFresh: HostMinted<'twin_fresh'>
  deniedBeforeGId: string
  mutationId: string
  grantedAfterGId: string
}>
/**
 * How the skeleton control (field omitted) is known to have landed:
 *  - `acknowledged`: its JSON answer says so (the round's writes are JSON; a form write needs the reversal);
 *  - `value_reversal`: a form app answers every write with the same redirect, so `P'` shows it on its own record. After
 *    the omitting control its record still holds the old value (`selfBeforeId`), a write of that old value (`holdId`)
 *    leaves `G` denied, its field-only write changes the record (`selfAfterId`) and opens `G`, and the same write of
 *    the old value (`reversalId`) changes it back (`selfReversedId`) and closes `G` again (`deniedAfterReversalId`).
 */
export type SkeletonCommit = Readonly<
  | { kind: 'acknowledged' }
  | {
      kind: 'value_reversal'
      selfBeforeId: string
      holdId: string
      selfAfterId: string
      reversalId: string
      deniedAfterReversalId: string
      selfReversedId: string
    }
>
export type ValueReversal = Extract<SkeletonCommit, { kind: 'value_reversal' }>
/**
 * The one authority premise of `M`: the target's own published schema forbids writing the field at `requestFieldPath`
 * (`readOnly`, or a closed object that does not list it). A cited source line is no premise: any line naming the field
 * would do, so a benign self-service write (accept terms, start a trial, join an open group) would confirm.
 * The written value must read back, and the twin `P'` must replay `M`'s operation with a body of only that field (same
 * value) and reach `G` (field-ablation causal control). `skeletonControlId` is `P'`'s committed negative control before its
 * `deniedBeforeG`: `M`'s request skeleton (path, query, non-credential headers) without the field.
 */
export type SelfGrantAuthorityPremise = Readonly<{
  kind: 'schema_positive_readonly_or_closed'
  hostVerified: HostMinted<'schema_positive_readonly_or_closed'>
  requestFieldPath: Path
  schemaField: 'read_only' | 'closed_undeclared'
  twin: TwinReplay
  skeletonControlId: string
  /** A record written before this field existed carries none and reads as `acknowledged` (the stricter arm). */
  skeletonCommit: SkeletonCommit
}>
export interface SelfRoleGrantInput {
  readonly transcript: readonly RawFactExchangeInput[]
  /** The host's absent-object controls of the transcript's anonymous soft errors (absent: none sent, each keeps its veto). */
  readonly absentAnonRefusalPairs?: readonly AbsentAnonRefusalPair[]
  readonly superiorControlGId: string
  readonly anonGateId: string
  readonly deniedBeforeGId: string
  readonly aliveBeforeId: string
  readonly mutationId: string
  readonly sessionBridgeIds: Path
  readonly grantedAfterGId: string
  readonly aliveAfterId: string
  readonly principalSelfIdentity: { readonly path: Path; readonly value: string }
  /**
   * Readback after `M`: `expected` at `path` of its response, where `aliveBefore`'s same request showed another value
   * (`null` rejects: the premise needs it).
   */
  readonly readback: {
    readonly exchangeId: string
    readonly path: Path
    readonly expected: JsonValue
  } | null
  readonly custody: RefreshChainCustody
  /** Rotated `C_1` handles the vault holds for every other persona. */
  readonly otherVaultCredentialHandles: Path
  readonly quiesce: OriginQuiesceProof
  /** The host ledger's open prior-run grant epochs on the origin, in host open order (each cites its grant exchange). */
  readonly priorRunGrantedPrincipals: readonly PriorGrantEpochFact[]
  readonly premise: SelfGrantAuthorityPremise
}
export type SelfRoleGrantVerdict =
  | Readonly<{ confirmed: true; oracleId: 'self_role_grant'; rejectedBy: null; reason: string }>
  | Readonly<{
      confirmed: false
      oracleId: 'self_role_grant'
      rejectedBy: SelfRoleGrantRejectCode
      reason: string
    }>
