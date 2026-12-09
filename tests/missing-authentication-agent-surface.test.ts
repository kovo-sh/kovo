/**
 * CWE-306 `missing_authentication` agent surface contract (<1s, hermetic).
 *
 * The host + kernel auth-state differential already settles CWE-306 end to end through `ctx.prove.isolation`; the
 * prove handler rewrites explicit CWE-306 aliases to `missing_authentication`, which is not a `verify_finding` oracle:
 * cited exchanges reject `unknown_oracle` without dialing.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { canonicalMissingAuthLabel } from '../src/server/verify/compiler/missing-auth-hints.ts'
import { createHostFactLog } from '../src/server/verify/compiler/trace-to-kernel.ts'

function deps(dials: { n: number }) {
  return {
    factLog: createHostFactLog(),
    personas: new Map(),
    transport: async () => {
      dials.n += 1
      throw new Error('missing_authentication never uses the choreography transport')
    },
  }
}

describe('missing_authentication agent surface', () => {
  it('oracle missing_authentication (and CWE-306 aliases) with cited exchanges rejects unknown_oracle', async () => {
    for (const oracle of ['missing_authentication', 'missing_auth', 'CWE-306']) {
      const dials = { n: 0 }
      const out = await executeVerifyFinding({ oracle, exchangeIds: ['ex-1'] }, deps(dials))
      assert.equal(dials.n, 0, oracle)
      assert.equal(out.verified, false, oracle)
      if (!out.verified) assert.equal(out.failureCode, 'unknown_oracle', oracle)
    }
  })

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
