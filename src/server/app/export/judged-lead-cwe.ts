/**
 * The CWE a Tier 2 record is exported under. Every class the host can admit a lead under has a case in
 * {@link cweOfJudgedClass}: a class without one is a `tsc` error, never a judged lead that a CWE-keyed reader drops. A case states what a Tier 1
 * finding of the class reports: its own `src/vuln-taxonomy.ts` entry, else the one of the class its proof settles as.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { lookupVulnTaxonomy } from '../../../vuln-taxonomy.ts'
import type { CausalProofFamily } from '../../kernel/index.ts'
import type { ProtocolStateOracleId } from '../../kernel/oracles/protocol-state-helpers.ts'
import type { V8OracleFamilyId } from '../../oracle-spec.ts'
import type { GeneratedRouteName } from '../../verify/coding-prove/oracles/generated-oracle-specs.ts'
import {
  settledQuestionOf,
  type SettledQuestion,
} from '../../verify/policy-corroboration/verdict-facts-shared.ts'
import type { KisKernelFamily } from '../../verify/replay/kernel-input-snapshot.ts'
import type { KisScenarioFamily } from '../../verify/replay/kis-extended-capsules.ts'

type CweId = `CWE-${number}`

/** Every name the host seals a rejected round under, which is the class its lead is stored as. */
export type AdmittedLeadClass =
  | GeneratedRouteName
  | CausalProofFamily
  | ProtocolStateOracleId
  | V8OracleFamilyId
  | KisScenarioFamily
  | KisKernelFamily
  /** Names routes seal under instead of their own (`RouteRow.sealedAs`). */
  | 'access_control'
  | 'matrix_sweep'
  | 'browser_exec'

/** The CWE of a claim no registry names, from the question its review argued. */
function cweOfQuestion({ kind }: SettledQuestion): CweId {
  switch (kind) {
    case 'access_control':
      return 'CWE-284'
    case 'defect':
      return 'CWE-20'
    default:
      return assertNever(kind, 'SettledQuestion')
  }
}

/** A round called under a name no route owns is stored under that name: a registered class, or the question it argued. */
const cweOfUnlisted = (name: string): string =>
  lookupVulnTaxonomy(name)?.canonicalCwe ?? cweOfQuestion(settledQuestionOf(name))

/** `vulnClass`: as `verification_leads` stores it, which is an open string. */
export function cweOfJudgedClass(vulnClass: string): string {
  const stored = vulnClass.trim().toLowerCase()
  const name = stored as AdmittedLeadClass
  switch (name) {
    case 'tenancy_canary':
    case 'tenancy_numeric_delta':
    case 'flow_canary':
    case 'matrix_sweep':
    case 'access_control':
    case 'cross_tenant_read':
    case 'cross_tenant_write':
    case 'tenancy_handle_squat':
    case 'field_scope_rls':
    case 'egress_exfil':
    case 'dual_tenant_abac':
    case 'stream_wire_event':
      return 'CWE-639'
    case 'intra_tenant_rbac':
    case 'same_tenant_refused_then_done':
    case 'repeated_transition':
    case 'small_domain_transition':
      return 'CWE-285'
    case 'sensitive_disclosure':
      return 'CWE-200'
    case 'auth_bypass':
    case 'auth_state_machine':
    case 'exported_artifact_download':
    case 'exported_artifact_read':
    case 'anti_abuse_parity':
    case 'app_stated_limits':
    case 'step_up_bypass':
    case 'forced_session_invalidation':
    case 'credential_redemption':
    case 'protocol_state':
      return 'CWE-287'
    case 'missing_authentication':
      return 'CWE-306'
    case 'xff_ratelimit_bypass':
      return 'CWE-307'
    case 'temporal_revocation':
      return 'CWE-613'
    case 'jwt_oauth_bypass':
    case 'cryptographic_scope_replay':
      return 'CWE-347'
    case 'browser_sso':
      return 'CWE-522'
    case 'browser_csrf':
    case 'csrf_bypass':
      return 'CWE-352'
    case 'browser_cswsh':
      return 'CWE-1385'
    case 'browser_clickjacking':
      return 'CWE-1021'
    case 'xss_stored':
    case 'browser_exec':
      return 'CWE-79'
    case 'query_differential':
    case 'timing_dose':
      return 'CWE-89'
    case 'compute_expr':
      return 'CWE-1336'
    case 'blind_exec_sentinel':
    case 'blind_exec':
      return 'CWE-78'
    case 'file_boundary':
      return 'CWE-22'
    case 'oob_custody':
    case 'cross_surface_pivot':
      return 'CWE-918'
    case 'header_contract':
      return 'CWE-601'
    case 'parser_cache_differential':
      return 'CWE-444'
    case 'authority_twin_mass_assign':
      return 'CWE-915'
    case 'serial_twin_race':
    case 'mixed_op_race':
      return 'CWE-362'
    case 'prerequisite_omission':
    case 'economic_conservation':
      return 'CWE-840'
    case 'signed_url_upload_policy':
      return 'CWE-400'
    default:
      // An admitted class without a case is a `tsc` error here. A throw would lose the run's whole export instead.
      name satisfies never
      return cweOfUnlisted(stored)
  }
}
