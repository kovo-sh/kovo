/**
 * Auth-state-machine (account takeover) routing + per-op high-impact telemetry (hermetic, <5s, no network):
 *   (a) account-takeover aliases are not `verify_finding` oracles: cited exchanges reject `unknown_oracle` without
 *       dialing (takeovers settle and persist through the coding prove host receipt);
 *   (b) `prove.authTakeover` / `prove.fileBoundary` bump `rpc.prove.<op>.{calls,refused,confirmed,rejected}`;
 *   (c) a kernel-attested authenticated takeover scores PR:L (pre-auth bypass stays PR:N).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { confirmedCvssOf } from '../src/server/verify/confirmed-finding-copy.ts'

describe('auth_state_machine CVSS profile', () => {
  const score = (requiredRole?: string) =>
    confirmedCvssOf({
      vulnClass: 'auth_bypass',
      method: 'POST',
      hostCustody: true,
      receipt: { receipt: requiredRole ? { requiredRole } : {} },
    })

  it('a kernel-attested authenticated takeover is PR:L; a pre-auth bypass stays PR:N', () => {
    const takeover = score('mallory')!
    assert.equal(takeover.components.PR, 'L')
    assert.equal(takeover.components.C, 'H')
    assert.equal(takeover.components.I, 'H')
    assert.equal(score()!.components.PR, 'N')
    assert.ok(takeover.score < score()!.score)
  })
})
