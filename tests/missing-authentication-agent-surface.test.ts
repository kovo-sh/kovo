/**
 * CWE-306 `missing_authentication` agent surface contract (<1s, hermetic).
 *
 * The host + kernel auth-state differential already settles CWE-306 end to end through `ctx.prove.isolation`; the
 * prove handler rewrites explicit CWE-306 aliases to `missing_authentication`, which is not a `verify_finding` oracle:
 * cited exchanges reject `unknown_oracle` without dialing.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { canonicalMissingAuthLabel } from '../src/server/verify/compiler/missing-auth-hints.ts'

describe('missing_authentication agent surface', () => {
  it('explicit CWE-306 aliases rewrite to missing_authentication; unauthenticated_* stays untouched', () => {
    for (const alias of [
      'missing_auth',
      'missing_authn',
      'missing_authentication_for_critical_function',
      'cwe-306',
      'CWE_306',
    ])
      assert.equal(canonicalMissingAuthLabel(alias), 'missing_authentication', alias)
    for (const other of ['unauthenticated_access', 'auth_bypass', 'bfla'])
      assert.equal(canonicalMissingAuthLabel(other), other)
  })
})
