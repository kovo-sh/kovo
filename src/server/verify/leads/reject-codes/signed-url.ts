import type { SignedUrlRejectCode } from '../../../kernel/oracles/signed-url-upload-policy.ts'
import type { SharedRejectCode } from './shared.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  bounded_post_policy: true,
  bounded_query_param: true,
  bounded_response_json: true,
  bounded_signed_header: true,
  bucket_not_in_allowlist: true,
  duplicate_auth_param: true,
  example_credential_rejected: true,
  excessive_expiry: true,
  expired: true,
  future_dated: true,
  invalid_handler_file: true,
  invalid_minted_method: true,
  invalid_now_ms: true,
  invalid_persona_privilege: true,
  invalid_signed_header_token: true,
  invalid_url: true,
  low_entropy_signature: true,
  method_conflict_with_response: true,
  missing_azure_sas: true,
  missing_bucket_allowlist: true,
  missing_bucket_or_key: true,
  missing_gcs_signature: true,
  missing_handler_symbol: true,
  missing_or_invalid_expiry: true,
  missing_or_redacted: true,
  missing_response_json: true,
  missing_s3_signature: true,
  missing_upload_intent: true,
  non_2xx_mint: true,
  non_cloud_storage_host: true,
  non_json_mint_response: true,
  not_in_response: true,
  policy_bucket_mismatch: true,
  readonly_azure_sas: true,
  readonly_get_method: true,
  reflected_from_request: true,
  size_bound_present_in_source: true,
  unauth_mint_persona_mismatch: true,
  unparseable_policy: true,
  unparseable_response_json: true,
  unsafe_url_components: true,
} as const satisfies Partial<Record<SignedUrlRejectCode, RefutedReading>>

const KERNEL = {
  missing_persona: 'flash_suppliable',
  // The mint body has no single JSON reading: no judgement of the policy.
  host_fact_log_json_duplicate_key: 'integrity',
  malformed_request_carrier: 'integrity',
  signed_url_policy_malformed_input: 'integrity',
  anon_wire_provenance_missing: 'integrity',
  unprivileged_wire_provenance_unbound: 'integrity',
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
    signed_url_bucket_not_in_allowlist: 'integrity',
  },
  refuted: REFUTED,
}
