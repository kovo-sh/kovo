import type { EgressExfilRejectCode } from '../../../kernel/oracles/egress-exfil.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  // An ambient / by-design leak off a non-probe token: the egress is not caused by the probe.
  egress_exfil_control_echo: 'attempt_defect',
  // The probe's attested callbacks were observed and none carried a principal_b secret.
  egress_exfil_no_victim_echo: 'target_safe',
  // principal_a supplied or could read the secret, so its egress crosses no boundary.
  egress_exfil_secret_public: 'attempt_defect',
  // Only principal_a's own secret egressed (self-egress, the by-design webhook shape).
  egress_exfil_self_secret: 'target_safe',
} as const satisfies Partial<Record<EgressExfilRejectCode, RefutedReading>>

const KERNEL = {
  egress_exfil_malformed_input: 'script_defect',
  egress_exfil_out_of_order: 'script_defect',
  // The prover can supply the missing same-operation twin, its watch window, its callback, or the principal_b seed.
  egress_exfil_control_unbound: 'flash_suppliable',
  egress_exfil_control_window: 'flash_suppliable',
  egress_exfil_control_unfired: 'flash_suppliable',
  egress_exfil_victim_secret_unseeded: 'flash_suppliable',
  // The host sends the sender's read by itself; the prover can show it where the secret lives (a GET by principal_b).
  egress_exfil_sender_read_missing: 'flash_suppliable',
  egress_exfil_sender_read_unusable: 'flash_suppliable',
} as const satisfies Record<
  Exclude<EgressExfilRejectCode, keyof typeof REFUTED>,
  NonRefutedRejectClass
>

/** `egress_exfil` oracle reject codes (`kernel/oracles/egress-exfil.ts`). */
export const EGRESS_EXFIL_REJECT_CODES: OracleRejectCodes = {
  registry: 'outbound-canary',
  kernel: KERNEL,
  host: {},
  refuted: REFUTED,
}
