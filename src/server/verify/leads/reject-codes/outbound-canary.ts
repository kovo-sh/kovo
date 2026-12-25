import type { OracleRejectCodes } from './types.ts'

/** `egress_exfil` oracle reject codes (`kernel/oracles/egress-exfil.ts`). */
export const EGRESS_EXFIL_REJECT_CODES: OracleRejectCodes = {
  registry: 'outbound-canary',
  kernel: {
    egress_exfil_malformed_input: 'integrity',
    egress_exfil_out_of_order: 'integrity',
    // The prover can supply the missing same-operation twin, its watch window, its callback, or the principal_b seed.
    egress_exfil_control_unbound: 'flash_suppliable',
    egress_exfil_control_window: 'flash_suppliable',
    egress_exfil_control_unfired: 'flash_suppliable',
    egress_exfil_victim_secret_unseeded: 'flash_suppliable',
  },
  host: {},
  refuted: {
    // An ambient / by-design leak off a non-probe token: the egress is not caused by the probe.
    egress_exfil_control_echo: true,
    // The probe's attested callbacks were observed and none carried a principal_b secret.
    egress_exfil_no_victim_echo: 'target_safe',
    // principal_a supplied or could read the secret, so its egress crosses no boundary.
    egress_exfil_secret_public: true,
    // Only principal_a's own secret egressed (self-egress, the by-design webhook shape).
    egress_exfil_self_secret: true,
  },
}
