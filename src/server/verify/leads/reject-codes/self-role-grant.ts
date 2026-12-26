import type { SelfRoleGrantRejectCode } from '../../../kernel/oracles/self-role-grant.ts'
import type { SharedRejectCode } from './shared.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  // G served a self-owned scope, not the superior's object (no grant over the gate).
  granted_object_not_superior: 'attempt_defect',
  // The granted read is publicly reachable (no privilege boundary was crossed).
  public_access_veto: 'target_safe',
} as const satisfies Partial<Record<SelfRoleGrantRejectCode, RefutedReading>>

const KERNEL = {
  prior_run_grant_veto: 'flash_suppliable',
  superior_control_unbound: 'flash_suppliable',
  anon_gate_unbound: 'flash_suppliable',
  self_identity_unanchored: 'flash_suppliable',
  alive_before_unbound: 'flash_suppliable',
  alive_after_unbound: 'flash_suppliable',
  origin_quiesce_unproven: 'flash_suppliable',
  readback_unbound: 'flash_suppliable',
  // R3-05 review 4: the readback cited another principal's record; a self-anchored readback is host-resuppliable.
  readback_not_self_record: 'flash_suppliable',
  transcript_integrity: 'script_defect',
  missing_exchange: 'script_defect',
  principal_unbound: 'script_defect',
} as const satisfies Record<
  Exclude<SelfRoleGrantRejectCode, SharedRejectCode | keyof typeof REFUTED>,
  NonRefutedRejectClass
>

/** C59-W0-K2A `self_role_grant` oracle reject codes (`kernel/oracles/self-role-grant.ts`). */
export const SELF_ROLE_GRANT_REJECT_CODES: OracleRejectCodes = {
  registry: 'self-role-grant',
  // A principal granted in a prior run is a contaminated setup (fresh principal), and a missing / mis-ordered superior
  // control, anon gate, alive witness, quiesce proof or readback is host-resuppliable; a broken transcript, absent named
  // exchange or actorless denial is integrity. Object / public vetoes are refuted.
  kernel: KERNEL,
  host: {},
  refuted: REFUTED,
}
