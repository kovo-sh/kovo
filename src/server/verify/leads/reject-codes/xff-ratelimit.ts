import type { OracleRejectCodes } from './types.ts'

/**
 * `xff_ratelimit_bypass` settlement codes (`prove-xff-ratelimit-route.ts`). No kernel oracle judges this claim: an arm the
 * host could not attest (no fact, egress address, clock stamp or wire credential identity) never decides it.
 */
export const XFF_RATELIMIT_REJECT_CODES: OracleRejectCodes = {
  registry: 'xff-ratelimit',
  kernel: {},
  host: {
    xff_arm_unattested: 'inconclusive',
    // Recorded by runs from before the Tier-1 oracle was removed.
    xff_ratelimit_bypass_rejected: 'inconclusive',
  },
  refuted: {},
}
