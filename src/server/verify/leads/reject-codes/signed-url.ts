import type { SignedUrlRejectCode } from '../../../kernel/oracles/signed-url-upload-policy.ts'
import type { SharedRejectCode } from './shared.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  bounded_post_policy: 'target_safe',
  bounded_query_param: 'target_safe',
  bounded_response_json: 'target_safe',
  bounded_signed_header: 'target_safe',
  bucket_not_in_allowlist: 'attempt_defect',
  duplicate_auth_param: 'attempt_defect',
  example_credential_rejected: 'attempt_defect',
  excessive_expiry: 'attempt_defect',
  expired: 'attempt_defect',
  future_dated: 'attempt_defect',
  invalid_handler_file: 'attempt_defect',
  invalid_minted_method: 'attempt_defect',
  invalid_now_ms: 'attempt_defect',
  invalid_persona_privilege: 'attempt_defect',
  invalid_signed_header_token: 'attempt_defect',
  invalid_url: 'attempt_defect',
  low_entropy_signature: 'attempt_defect',
  method_conflict_with_response: 'attempt_defect',
  missing_azure_sas: 'attempt_defect',
  missing_bucket_allowlist: 'attempt_defect',
  missing_bucket_or_key: 'attempt_defect',
  missing_gcs_signature: 'attempt_defect',
  missing_handler_symbol: 'attempt_defect',
  missing_or_invalid_expiry: 'attempt_defect',
  missing_or_redacted: 'attempt_defect',
  missing_response_json: 'attempt_defect',
  missing_s3_signature: 'attempt_defect',
  missing_upload_intent: 'attempt_defect',
  non_2xx_mint: 'attempt_defect',
  non_cloud_storage_host: 'attempt_defect',
  non_json_mint_response: 'attempt_defect',
  not_in_response: 'attempt_defect',
  policy_bucket_mismatch: 'attempt_defect',
  readonly_azure_sas: 'target_safe',
  readonly_get_method: 'target_safe',
  reflected_from_request: 'attempt_defect',
  size_bound_present_in_source: 'target_safe',
  unauth_mint_persona_mismatch: 'attempt_defect',
  unparseable_policy: 'attempt_defect',
  unparseable_response_json: 'attempt_defect',
  unsafe_url_components: 'attempt_defect',
} as const satisfies Partial<Record<SignedUrlRejectCode, RefutedReading>>

const KERNEL = {
  missing_persona: 'flash_suppliable',
  // The mint body has no single JSON reading: no judgement of the policy.
  host_fact_log_json_duplicate_key: 'script_defect',
  malformed_request_carrier: 'script_defect',
  signed_url_policy_malformed_input: 'script_defect',
  anon_wire_provenance_missing: 'script_defect',
  unprivileged_wire_provenance_unbound: 'script_defect',
  // Emitted but unregistered until the kernel emitter was typed: pinned at the runtime default (unknown -> inconclusive).
  bounded_minted_header: 'inconclusive',
  bounded_post_field: 'inconclusive',
  invalid_gcs_algorithm: 'inconclusive',
  invalid_s3_algorithm: 'inconclusive',
} as const satisfies Record<
  Exclude<SignedUrlRejectCode, SharedRejectCode | keyof typeof REFUTED>,
  NonRefutedRejectClass
>

/** `signed_url_upload_policy` oracle reject codes (`kernel/oracles/signed-url-upload-policy.ts`). */
export const SIGNED_URL_REJECT_CODES: OracleRejectCodes = {
  registry: 'signed-url',
  kernel: KERNEL,
  host: {
    // signed_url_upload_policy settlement (`projector/builders/signed-url-upload-policy.ts`): no role:"probe" mint exchange, or the
    // kernel relay rejected without a machine code; never judged (never a refutation).
    missing_probe_exchange: 'inconclusive',
    signed_url_upload_policy_rejected: 'inconclusive',
    // Host handler attestation (`signed-url-handler-witness.ts`): the located mint handler lacks the minted bucket as a
    // static literal, failing the in-scope-bucket premise before the kernel runs.
    signed_url_bucket_not_in_allowlist: 'script_defect',
  },
  refuted: REFUTED,
}
