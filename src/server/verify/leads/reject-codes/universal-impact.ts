import type { OracleRejectCodes } from './types.ts'

/** Universal-impact / effect-typing reject codes (`kernel/oracles/universal-impact.ts`, `effect-typing.ts`,
 * `boundary-witness.ts`) and the universal-impact oracle ids pinned at the runtime default. */
export const UNIVERSAL_IMPACT_REJECT_CODES: OracleRejectCodes = {
  registry: 'universal-impact',
  kernel: {},
  host: {},
  refuted: {
    allowlisted_grant_metadata: true,
    attacker_already_entitled: true,
    cited_capability_mint_readback: true,
    corroborated_state_delta: true,
    economic_conservation: true,
    empty_or_ack_only_body: true,
    header_contract: true,
    minted_capability_without_protected_payload: true,
    non_2xx_response: true,
    structure_rejected_fail_closed: true,
    temporal_revocation: true,
    unstructured_body_not_provably_benign: true,
    verified_session_grant_with_denied_control: true,
  },
}
