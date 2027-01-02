import type { MissingAuthenticationRejectCode } from '../../../kernel/causal/anon-create-entitlement.ts'
import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/**
 * `missing_authentication` (CWE-306) reject codes (`kernel/support/missing-authentication.ts`), relayed bare by the
 * settlement (`prove-missing-auth-settlement.ts`). A total record over the kernel union, so a new or renamed kernel
 * code fails to compile here. No code refutes: a denied anonymous probe (`probe_denied`) means this route enforces
 * authentication, not that the lead is disproven, so it stays a non-refuted hard drop and the lead is never retired.
 * Script / binding shape defects (arms, credentials, method, operation) are `integrity`; every other code is an
 * evidence gap the kernel never judged (`inconclusive`).
 */
const MISSING_AUTHENTICATION_KERNEL = {
  missing_arms: 'script_defect',
  probe_denied: 'inconclusive',
  probe_not_anonymous: 'script_defect',
  control_not_authenticated: 'inconclusive',
  non_mutating_method: 'script_defect',
  operation_mismatch: 'script_defect',
  credential_lifecycle: 'inconclusive',
  no_persisted_resource: 'inconclusive',
  mutation_not_persisted: 'inconclusive',
  missing_non_public_premise: 'inconclusive',
  publicness: 'inconclusive',
  visitor_read_unanswered: 'inconclusive',
  // Nobody is seen to read what the create made: a form open on purpose looks the same, so only the source tells (Tier 2).
  create_read_access_unproven: 'structural_block',
  // C101 M3: an anonymous update / delete confirms only through the causal `missing_authentication` family.
  existing_entity_mutation: 'inconclusive',
} as const satisfies Record<MissingAuthenticationRejectCode, NonRefutedRejectClass>

/** The code of an anonymous write that left no resource: its hint adds the non-AuthZ pivot (`prove-host-gap.ts`). */
export const MISSING_AUTHENTICATION_PIVOT_CODE =
  'no_persisted_resource' satisfies MissingAuthenticationRejectCode

export const MISSING_AUTHENTICATION_REJECT_CODES: OracleRejectCodes = {
  registry: 'missing-authentication',
  kernel: MISSING_AUTHENTICATION_KERNEL,
  host: {},
  refuted: {},
}
