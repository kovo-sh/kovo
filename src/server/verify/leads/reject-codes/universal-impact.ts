import type { UniversalImpactRejectCode } from '../../../kernel/oracles/effect-typing.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  allowlisted_grant_metadata: true,
  attacker_already_entitled: true,
  cited_capability_mint_readback: true,
  economic_conservation: true,
  empty_or_ack_only_body: true,
  header_contract: true,
  minted_capability_without_protected_payload: true,
  non_2xx_response: true,
  structure_rejected_fail_closed: true,
  temporal_revocation: true,
  unstructured_body_not_provably_benign: true,
  verified_session_grant_with_denied_control: true,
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
