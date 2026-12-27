import type { DbRowStageRejectCode } from '../../../kernel/causal/db-row-diff-evaluation.ts'
import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/**
 * DJ-DBDIFF S1: the DB row-diff stage's closed rejects (`kernel/causal/db-row-diff-stage.ts`, surfaced as the `reason`
 * of the stage's primitive miss). A snapshot that is not whole, signed, digest-bound, uniquely keyed and scoped to
 * one catalog, a reused or misordered snapshot, and a read probe are integrity faults of the host's bracket; every
 * other reject names evidence a fresh quiesced bracket, a denied control or a calibration can re-witness. None refutes.
 */
const KERNEL = {
  db_row_diff_snapshot_truncated: 'script_defect',
  db_row_diff_snapshot_unsigned: 'script_defect',
  db_row_diff_snapshot_digest_mismatch: 'script_defect',
  db_row_diff_snapshot_ambiguous: 'script_defect',
  db_row_diff_scope_mismatch: 'script_defect',
  db_row_diff_arm_reused: 'script_defect',
  db_row_diff_order_violation: 'script_defect',
  db_row_diff_probe_is_read: 'script_defect',
  db_row_diff_target_unobserved: 'script_defect',
  // Several rows answer to the probe's key: a create binding's same-key row of another table, fresh or standing
  // (`db-row-create-binding.ts`), or a fresh frontier row naming that key. A fresh create whose key no other table
  // shares or names re-witnesses it.
  db_row_diff_target_ambiguous: 'flash_suppliable',
  db_row_diff_origin_not_quiesced: 'flash_suppliable',
  db_row_diff_window_intruded: 'flash_suppliable',
  db_row_diff_probe_not_served: 'flash_suppliable',
  db_row_diff_probe_actor_unattested: 'flash_suppliable',
  db_row_diff_target_not_preexisting: 'flash_suppliable',
  db_row_diff_row_owner_unattested: 'flash_suppliable',
  // The judged row shares a key value with the acting user's own rows (the witness names both cells), so the user may be
  // entitled to it. Choose or create a row with no such link and probe that one, or leave the lead to Tier 2 review.
  db_row_diff_actor_linked: 'flash_suppliable',
  db_row_diff_row_owned_by_actor: 'flash_suppliable',
  db_row_diff_control_not_denied: 'flash_suppliable',
  db_row_diff_victim_wire_write: 'flash_suppliable',
  db_row_diff_actor_prior_write: 'flash_suppliable',
  db_row_diff_foreign_prior_write: 'flash_suppliable',
  db_row_diff_control_mutated_victim: 'flash_suppliable',
  db_row_diff_ambient_drift: 'flash_suppliable',
  db_row_diff_readback_unstable: 'flash_suppliable',
  db_row_diff_no_creditable_change: 'flash_suppliable',
  db_row_diff_unattributed_change: 'flash_suppliable',
  db_row_diff_calibration_unsound: 'flash_suppliable',
  db_row_diff_actor_principal_value: 'flash_suppliable',
  // DJ-DB-OWNERSHIP-PLANE S1 (`db-row-ownership.ts`, `db-row-read-stage.ts`): a phase-unbound read is an integrity
  // fault of the host's bracket; every other reject names evidence a fresh bracket (a fresh canary) re-witnesses.
  db_row_diff_snapshot_phase_mismatch: 'script_defect',
  db_row_diff_canary_unlocated: 'flash_suppliable',
  db_row_diff_ownership_digest_mismatch: 'flash_suppliable',
  db_row_diff_party_identity_unresolved: 'flash_suppliable',
  db_row_diff_grant_frontier_moved: 'flash_suppliable',
  // A read of the bracket never captured the rows that grant access to the target, so nothing shows whether they moved.
  // A capture defect of this attempt, never state pollution: a fresh bracket that reads them on every snapshot fixes it.
  db_row_diff_grant_frontier_unread: 'script_defect',
  db_row_diff_read_not_revealed: 'flash_suppliable',
  db_row_diff_probe_echoes_canary: 'flash_suppliable',
  db_row_diff_anon_not_denied: 'flash_suppliable',
  db_row_diff_public_or_shared: 'flash_suppliable',
  db_row_diff_small_int_slot_unbound: 'flash_suppliable',
  // KU-1: a peer command transition whose repeat ticked (or never ran): a fresh window re-witnesses it.
  db_row_diff_counter_not_idempotent: 'flash_suppliable',
  // DB-BINDING S1 (`db-row-create-binding.ts`): a created row that pre-existed (an update, a soft-delete revival) or a
  // second concurrent insert into its table: a fresh owner create in a quiet span re-witnesses it.
  db_row_diff_target_not_fresh: 'flash_suppliable',
  db_row_diff_concurrent_row: 'flash_suppliable',
  // DBOP-READ-CORE M1: an advisory universal-read lead (every rebased outsider served the row); never refutes.
  db_row_diff_read_universal: 'flash_suppliable',
} as const satisfies Record<DbRowStageRejectCode, NonRefutedRejectClass>

/**
 * DJ-WIRE-REPLAY-MATRIX S1 host stage (`wire-replay-custody.ts` `checkAutoReplayDbDiffWindow`): an autonomous host replay
 * whose bracket saw the target row disappear is never armed (a background job inside the window looks the same, CE-7);
 * a script-authored probe in a fresh quiesced bracket can re-witness it.
 */
const HOST = {
  db_row_diff_probe_window_unwitnessed: 'flash_suppliable',
} as const satisfies Record<string, NonRefutedRejectClass>

export const DB_ROW_DIFF_REJECT_CODES: OracleRejectCodes = {
  registry: 'db-row-diff',
  kernel: KERNEL,
  host: HOST,
  refuted: {},
}
