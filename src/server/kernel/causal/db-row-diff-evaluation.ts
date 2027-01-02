/**
 * DJ-DBDIFF S1: the DB row-diff stage's causal evaluation (`layer: kernel`; pure, sync, zero-I/O, zero-LLM): one closed
 * reject per guard (`STAGE_OF`, total over `DbRowDiffRejectCode`), a confirm is the causal verdict core. DJ-BHW S2
 * extracted it from `db-row-diff-stage.ts`, which re-exports it for `causal-request-sealer.ts`. DJ-DB-OWNERSHIP-PLANE
 * S1: the read stage (`db-row-read-stage.ts`) shares it; its credit is a `read_disclosure` of the canary's bits.
 */
import type {
  ActorLinkWitness,
  DbRowActorLinkedReject,
  DbRowDiffRejectCode,
  DbRowDiffStageOutcome,
  DbRowWriteBoundary,
} from './db-row-diff-types.ts'
import type {
  CausalPrimitiveMiss,
  CausalProofEvaluation,
  CausalProofFail,
  CausalProofVerdict,
  CausalRejectCode,
} from './evaluator-helpers.ts'

// ---- the stage's evaluation (one closed reject per guard; a confirm is the causal verdict core) ----

/**
 * DBOP-READ-CORE M1 (seam E4): the read stage's advisory lead, never a confirm. Every signed-in third-tenant outsider
 * served the canary on the probe's exact request or its actor-workspace σ_ctrl rebase is a universal read (a directory
 * an auth wall guards): the vulnerable app and its clean twin put the same transcript on the wire, so it stays a lead.
 */
export type DbRowReadLeadCode = 'db_row_diff_read_universal'
/** Every closed reject a DB row stage emits (the write stage never emits the read lead). */
export type DbRowStageRejectCode = DbRowDiffRejectCode | DbRowReadLeadCode
export type DbRowStageOutcome =
  | Exclude<DbRowDiffStageOutcome, { readonly confirmed: false }>
  | DbRowActorLinkedReject
  | { readonly confirmed: false; readonly reasonCode: DbRowStageRejectCode }

/** The causal stage each reject fails in (total: a new reject code cannot compile unclassified). */
const STAGE_OF: Readonly<Record<DbRowStageRejectCode, CausalRejectCode>> = Object.freeze({
  db_row_diff_snapshot_truncated: 'causal_spec_malformed',
  db_row_diff_snapshot_unsigned: 'causal_spec_malformed',
  db_row_diff_snapshot_digest_mismatch: 'causal_spec_malformed',
  db_row_diff_snapshot_ambiguous: 'causal_spec_malformed',
  db_row_diff_scope_mismatch: 'causal_spec_malformed',
  db_row_diff_arm_reused: 'causal_spec_malformed',
  db_row_diff_order_violation: 'causal_spec_malformed',
  db_row_diff_probe_is_read: 'causal_spec_malformed',
  db_row_diff_target_unobserved: 'causal_spec_malformed',
  db_row_diff_target_ambiguous: 'causal_boundary_uncontrolled',
  db_row_diff_origin_not_quiesced: 'causal_boundary_uncontrolled',
  db_row_diff_window_intruded: 'causal_boundary_uncontrolled',
  db_row_diff_probe_not_served: 'causal_boundary_uncontrolled',
  db_row_diff_probe_actor_unattested: 'causal_boundary_uncontrolled',
  db_row_diff_row_owner_unattested: 'causal_boundary_uncontrolled',
  db_row_diff_actor_linked: 'causal_boundary_uncontrolled',
  db_row_diff_row_owned_by_actor: 'causal_boundary_uncontrolled',
  db_row_diff_control_not_denied: 'causal_boundary_uncontrolled',
  db_row_diff_victim_wire_write: 'causal_boundary_uncontrolled',
  db_row_diff_actor_prior_write: 'causal_boundary_uncontrolled',
  db_row_diff_foreign_prior_write: 'causal_boundary_uncontrolled',
  db_row_diff_control_mutated_victim: 'causal_boundary_uncontrolled',
  db_row_diff_ambient_drift: 'causal_boundary_uncontrolled',
  db_row_diff_target_not_preexisting: 'causal_effect_unwitnessed',
  db_row_diff_readback_unstable: 'causal_effect_unwitnessed',
  db_row_diff_no_creditable_change: 'causal_effect_unwitnessed',
  db_row_diff_unattributed_change: 'causal_effect_unwitnessed',
  db_row_diff_calibration_unsound: 'causal_effect_unwitnessed',
  db_row_diff_actor_principal_value: 'causal_effect_unwitnessed',
  db_row_diff_snapshot_phase_mismatch: 'causal_spec_malformed',
  db_row_diff_ownership_digest_mismatch: 'causal_boundary_uncontrolled',
  db_row_diff_party_identity_unresolved: 'causal_boundary_uncontrolled',
  db_row_diff_grant_frontier_moved: 'causal_boundary_uncontrolled',
  db_row_diff_grant_frontier_unread: 'causal_spec_malformed',
  db_row_diff_probe_echoes_canary: 'causal_boundary_uncontrolled',
  db_row_diff_anon_not_denied: 'causal_boundary_uncontrolled',
  db_row_diff_public_or_shared: 'causal_boundary_uncontrolled',
  db_row_diff_small_int_slot_unbound: 'causal_boundary_uncontrolled',
  db_row_diff_counter_not_idempotent: 'causal_effect_unwitnessed',
  db_row_diff_target_not_fresh: 'causal_effect_unwitnessed',
  db_row_diff_concurrent_row: 'causal_boundary_uncontrolled',
  db_row_diff_read_universal: 'causal_boundary_uncontrolled',
  db_row_diff_read_not_revealed: 'causal_effect_unwitnessed',
  db_row_diff_canary_unlocated: 'causal_effect_unwitnessed',
})

/** The stage-level re-witness move of each causal stage (`CausalStageMoveByCode`), with an actor link's witness. */
function stageMiss(
  code: DbRowStageRejectCode,
  actorLink: ActorLinkWitness | null,
): CausalProofFail {
  const stage = STAGE_OF[code]
  const base = {
    ok: false,
    kind: 'primitive',
    primitive: 'typed_state_delta',
    reason: code,
    ...(actorLink === null ? {} : { actorLink }),
  } as const
  const unsat: CausalPrimitiveMiss = (() => {
    switch (stage) {
      case 'causal_spec_malformed':
        return { ...base, nextMove: 'cite_projected_arms' }
      case 'causal_boundary_uncontrolled':
        return { ...base, nextMove: 'witness_dimension_control' }
      case 'causal_effect_unwitnessed':
        return { ...base, nextMove: 'redraw_host_entropy' }
      case 'causal_premise_unmet':
        return { ...base, nextMove: 'reobserve_premise' }
      default: {
        const unreachable: never = stage
        throw new TypeError(`unknown causal stage ${JSON.stringify(unreachable)}`)
      }
    }
  })()
  return Object.freeze({
    ok: false,
    confirmed: false,
    rejectCode: stage,
    unsat: Object.freeze(unsat),
  })
}

/** The causal control a write boundary discharged as (exhaustive over `DbRowWriteBoundary`). */
function controlOf(boundary: DbRowWriteBoundary): 'peer_denied' {
  switch (boundary.kind) {
    case 'canonical_op_denied':
      return 'peer_denied'
    default: {
      const unreachable: never = boundary.kind
      throw new TypeError(`unknown write boundary ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * The stage outcome as the causal evaluation: a reject is the stage's primitive miss whose `reason` is the closed
 * `db_row_diff_*` code; a credit is the cross-tenant causal verdict core (only the kernel facade mints its witness).
 */
export function dbRowDiffEvaluation(outcome: DbRowStageOutcome): CausalProofEvaluation {
  if (!outcome.confirmed)
    return stageMiss(outcome.reasonCode, 'actorLink' in outcome ? outcome.actorLink : null)
  const verdict: CausalProofVerdict = Object.freeze({
    confirmed: true,
    reason: 'causal_proof_confirmed',
  })
  // A read discloses the host's planted canary (its random bits); a delete or typed transition carries no host entropy.
  const read = outcome.credit.kind === 'read_disclosure' ? outcome.credit : null
  // KU-1: a peer command transition names the object boundary it discharged on (one arm today: the peer's denial).
  const control =
    outcome.credit.kind === 'peer_command_transition'
      ? controlOf(outcome.credit.boundary)
      : 'peer_denied'
  return Object.freeze({
    ok: true,
    confirmed: true,
    verdict,
    evidence: Object.freeze({
      dimension: 'cross_tenant',
      control,
      effect: read === null ? 'typed_state_delta' : 'read_disclosure',
      entropyBits: read === null ? 0 : read.entropyBits,
      premises: Object.freeze([]),
    }),
  })
}
