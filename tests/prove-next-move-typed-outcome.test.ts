/**
 * Rung-1 (<5s, `$0`, pure) pins for the `missing_authentication` reject-code registry: every
 * `MissingAuthenticationRejectCode` is classified exactly once, none refutes, and `probe_denied` stays a non-refuted
 * class (a denied anonymous probe never retires the lead).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { MissingAuthenticationRejectCode } from '../src/server/kernel/causal/anon-create-entitlement.ts'
import { MISSING_AUTHENTICATION_REJECT_CODES } from '../src/server/verify/leads/reject-codes/missing-authentication.ts'
import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

const CODES = {
  missing_arms: true,
  probe_denied: true,
  probe_not_anonymous: true,
  control_not_authenticated: true,
  non_mutating_method: true,
  operation_mismatch: true,
  credential_lifecycle: true,
  no_persisted_resource: true,
  mutation_not_persisted: true,
  missing_non_public_premise: true,
  publicness: true,
  visitor_read_unanswered: true,
  create_read_access_unproven: true,
  existing_entity_mutation: true,
} satisfies Record<MissingAuthenticationRejectCode, true>

describe('missing_authentication reject-code registry', () => {
  it('registers all 14 kernel codes once, none refuted, probe_denied non-refuted', () => {
    const owners = ORACLE_REJECT_CODE_REGISTRIES.filter(r =>
      Object.keys(CODES).some(c => Object.hasOwn(r.kernel, c) || Object.hasOwn(r.refuted, c)),
    ).map(r => r.registry)
    assert.deepEqual(owners, ['missing-authentication'])
    assert.deepEqual(
      Object.keys(MISSING_AUTHENTICATION_REJECT_CODES.kernel).sort(),
      Object.keys(CODES).sort(),
    )
    assert.deepEqual(MISSING_AUTHENTICATION_REJECT_CODES.refuted, {})
    for (const code of Object.keys(CODES)) {
      assert.equal(isClassifiedRejectCode(code), true, code)
      assert.equal(isKernelRefutation(code), false, code)
      assert.notEqual(classifyKernelRejectCode(code), 'refuted', code)
    }
    assert.equal(classifyKernelRejectCode('probe_denied'), 'inconclusive')
  })
})
