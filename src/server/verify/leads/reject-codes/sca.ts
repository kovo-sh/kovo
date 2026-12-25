import type { ScaRejectCode } from '../../../kernel/oracles/sca-corroborated-cve.ts'
import type { SharedRejectCode } from './shared.ts'
import type { NonRefutedRejectClass, OracleRejectCodes, RefutedReading } from './types.ts'

const REFUTED = {
  config_not_confirmed: true,
  config_outside_lockfile_workspace: true,
  dev_only_or_unclassified: true,
  empty_bound_object: true,
  empty_clause: true,
  empty_range: true,
  endpoint_not_reachable: true,
  fixed_version_branch_mismatch: true,
  invalid_advisory_id: true,
  invalid_base_path: true,
  invalid_config_file: true,
  invalid_expected_method: true,
  invalid_expected_route: true,
  invalid_fixed_semver: true,
  invalid_installed_semver: true,
  invalid_live_path: true,
  invalid_lockfile_path: true,
  invalid_negative_control_path: true,
  invalid_negative_control_status: true,
  invalid_package_name: true,
  invalid_reachability_evidence: true,
  invalid_required_subpath: true,
  invalid_vulnerable_range: true,
  live_path_mismatch: true,
  method_mismatch: true,
  missing_body_hash: true,
  missing_config_symbol: true,
  missing_content_type_and_body: true,
  missing_in_scope_origins: true,
  missing_version_bound: true,
  negative_control_mismatch: true,
  origin_out_of_scope: true,
  route_missing_base_path: true,
  soft_404_match: true,
  spa_html_catchall: true,
  subpath_not_reachable: true,
  symbol_not_reachable: true,
  unsupported_range_type: true,
  unverified_negative_control: true,
  version_already_patched: true,
  version_outside_vulnerable_range: true,
} as const satisfies Partial<Record<ScaRejectCode, RefutedReading>>

const KERNEL = {
  sca_malformed_input: 'integrity',
  // Emitted but unregistered until the kernel emitter was typed: pinned at the runtime default (unknown -> inconclusive).
  invalid_cvss_score: 'inconclusive',
  invalid_severity: 'inconclusive',
} as const satisfies Record<
  Exclude<ScaRejectCode, SharedRejectCode | keyof typeof REFUTED>,
  NonRefutedRejectClass
>

/** `sca_corroborated_cve` oracle reject codes (`kernel/oracles/sca-corroborated-cve.ts`). */
export const SCA_REJECT_CODES: OracleRejectCodes = {
  registry: 'sca',
  kernel: KERNEL,
  host: {},
  refuted: REFUTED,
}
