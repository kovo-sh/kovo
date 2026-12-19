import type { MissingAuthenticationRejectCode } from '../../../kernel/support/missing-authentication.ts'
import type { NonRefutedRejectClass, OracleRejectCodes } from './types.ts'

/**
 * `missing_authentication` (CWE-306) reject codes (`kernel/support/missing-authentication.ts`), relayed bare by the
 * settlement (`prove-nonauthz-extra-settlement.ts`). A total record over the kernel union, so a new or renamed kernel
 * code fails to compile here. No code refutes: a denied anonymous probe (`probe_denied`) means this route enforces
 * authentication, not that the lead is disproven, so it stays a non-refuted hard drop and the lead is never retired.
 * Script / binding shape defects (arms, credentials, method, operation) are `integrity`; every other code is an
 * evidence gap the kernel never judged (`inconclusive`).
 */
const MISSING_AUTHENTICATION_KERNEL = {
  missing_arms: 'integrity',
  probe_denied: 'inconclusive',
  probe_not_anonymous: 'integrity',
  control_not_authenticated: 'inconclusive',
  non_mutating_method: 'integrity',
  operation_mismatch: 'integrity',
  credential_lifecycle: 'inconclusive',
  no_persisted_resource: 'inconclusive',
  mutation_not_persisted: 'inconclusive',
  missing_non_public_premise: 'inconclusive',
  publicness: 'inconclusive',
  // C101 M3: an anonymous update / delete confirms only through the causal `missing_authentication` family.
  existing_entity_mutation: 'inconclusive',
} as const satisfies Record<MissingAuthenticationRejectCode, NonRefutedRejectClass>

export const MISSING_AUTHENTICATION_REJECT_CODES: OracleRejectCodes = {
  registry: 'missing-authentication',
  kernel: MISSING_AUTHENTICATION_KERNEL,
  host: {},
  refuted: {},
}
