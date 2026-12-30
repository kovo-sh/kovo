/**
 * The CWE a Tier 2 record is exported under. Every class the host can admit a lead under has a row in {@link CWE_OF_CLASS}:
 * a class without one is a `tsc` error, never a judged lead that a CWE-keyed reader drops. A row states what a Tier 1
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

const CWE_OF_CLASS: Readonly<Record<AdmittedLeadClass, CweId>> = {
  tenancy_canary: 'CWE-639',
  tenancy_numeric_delta: 'CWE-639',
  flow_canary: 'CWE-639',
  matrix_sweep: 'CWE-639',
  access_control: 'CWE-639',
  cross_tenant_read: 'CWE-639',
  cross_tenant_write: 'CWE-639',
  tenancy_handle_squat: 'CWE-639',
  field_scope_rls: 'CWE-639',
  egress_exfil: 'CWE-639',
  dual_tenant_abac: 'CWE-639',
  stream_wire_event: 'CWE-639',
  intra_tenant_rbac: 'CWE-285',
  same_tenant_refused_then_done: 'CWE-285',
  repeated_transition: 'CWE-285',
  small_domain_transition: 'CWE-285',
  sensitive_disclosure: 'CWE-200',
  auth_bypass: 'CWE-287',
  auth_state_machine: 'CWE-287',
  exported_artifact_download: 'CWE-287',
  exported_artifact_read: 'CWE-287',
  anti_abuse_parity: 'CWE-287',
  app_stated_limits: 'CWE-287',
  step_up_bypass: 'CWE-287',
  forced_session_invalidation: 'CWE-287',
  credential_redemption: 'CWE-287',
  protocol_state: 'CWE-287',
  missing_authentication: 'CWE-306',
  xff_ratelimit_bypass: 'CWE-307',
  temporal_revocation: 'CWE-613',
  jwt_oauth_bypass: 'CWE-347',
  cryptographic_scope_replay: 'CWE-347',
  browser_sso: 'CWE-522',
  browser_csrf: 'CWE-352',
  csrf_bypass: 'CWE-352',
  browser_cswsh: 'CWE-1385',
  browser_clickjacking: 'CWE-1021',
  xss_stored: 'CWE-79',
  browser_exec: 'CWE-79',
  query_differential: 'CWE-89',
  timing_dose: 'CWE-89',
  compute_expr: 'CWE-1336',
  blind_exec_sentinel: 'CWE-78',
  blind_exec: 'CWE-78',
  file_boundary: 'CWE-22',
  oob_custody: 'CWE-918',
  cross_surface_pivot: 'CWE-918',
  header_contract: 'CWE-601',
  parser_cache_differential: 'CWE-444',
  authority_twin_mass_assign: 'CWE-915',
  serial_twin_race: 'CWE-362',
  mixed_op_race: 'CWE-362',
  prerequisite_omission: 'CWE-840',
  economic_conservation: 'CWE-840',
  signed_url_upload_policy: 'CWE-400',
}

const isAdmittedLeadClass = (name: string): name is AdmittedLeadClass =>
  Object.hasOwn(CWE_OF_CLASS, name)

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

/** `vulnClass`: as `verification_leads` stores it. A round called under a name no route owns is stored under that name. */
export function cweOfJudgedClass(vulnClass: string): string {
  const name = vulnClass.trim().toLowerCase()
  if (isAdmittedLeadClass(name)) return CWE_OF_CLASS[name]
  return lookupVulnTaxonomy(name)?.canonicalCwe ?? cweOfQuestion(settledQuestionOf(name))
}
