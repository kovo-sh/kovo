import type { UniversalImpactRejectCode } from '../../../kernel/oracles/effect-typing.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  allowlisted_grant_metadata: 'attempt_defect',
  attacker_already_entitled: 'target_safe',
  cited_capability_mint_readback: 'attempt_defect',
  economic_conservation: 'attempt_defect',
  empty_or_ack_only_body: 'attempt_defect',
  header_contract: 'attempt_defect',
  minted_capability_without_protected_payload: 'attempt_defect',
  non_2xx_response: 'attempt_defect',
  structure_rejected_fail_closed: 'attempt_defect',
  temporal_revocation: 'attempt_defect',
  unstructured_body_not_provably_benign: 'attempt_defect',
  verified_session_grant_with_denied_control: 'attempt_defect',
} as const satisfies Partial<Record<UniversalImpactRejectCode, RefutedReading>>

const KERNEL = {} as const satisfies Record<
  Exclude<UniversalImpactRejectCode, keyof typeof REFUTED>,
  NonRefutedRejectClass
>

/** Universal-impact / effect-typing reject codes (`kernel/oracles/universal-impact.ts`, `effect-typing.ts`,
 * `boundary-witness.ts`) and the universal-impact oracle ids pinned at the runtime default. */
export const UNIVERSAL_IMPACT_REJECT_CODES: OracleRejectCodes = {
  registry: 'universal-impact',
  kernel: KERNEL,
  host: {},
  refuted: REFUTED,
}
