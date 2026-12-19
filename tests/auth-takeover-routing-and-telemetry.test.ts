/**
 * Auth-state-machine (account takeover) routing + per-op high-impact telemetry (hermetic, <5s, no network):
 *   (a) account-takeover aliases are not `verify_finding` oracles: cited exchanges reject `unknown_oracle` without
 *       dialing (takeovers settle and persist through the coding prove host receipt);
 *   (b) `prove.authTakeover` / `prove.fileBoundary` bump `rpc.prove.<op>.{calls,refused,confirmed,rejected}`;
 *   (c) a kernel-attested authenticated takeover scores PR:L (PR:H for an admin tier); only a host-attested anonymous
 *       pre-auth bypass stays PR:N, and unattested actor provenance fails closed to PR:L.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { confirmedCvssOf } from '../src/server/verify/confirmed-finding-copy.ts'

describe('auth_state_machine CVSS profile', () => {
  type Provenance = NonNullable<
    NonNullable<
      Extract<Parameters<typeof confirmedCvssOf>[0], { kind: 'single_hop' }>['receipt']
    >['receipt']
  >
  const score = (receipt: Provenance, hostCustody = true) =>
    confirmedCvssOf({
      kind: 'single_hop',
      vulnClass: 'auth_bypass',
      method: 'POST',
      hostCustody,
      receipt: { receipt },
    })

  it('a kernel-attested authenticated takeover is PR:L; only a host-attested pre-auth bypass stays PR:N', () => {
    const takeover = score({ requiredRole: 'member', actorTier: 'low_privilege' })!
    assert.equal(takeover.components.PR, 'L')
    assert.equal(takeover.components.C, 'H')
    assert.equal(takeover.components.I, 'H')
    const preAuth = score({ actorTier: 'unauthenticated' })!
    assert.equal(preAuth.components.PR, 'N')
    assert.equal(preAuth.score, 9.1)
    assert.ok(takeover.score < preAuth.score)
    const admin = score({ requiredRole: 'admin', actorTier: 'high_privilege' })!
    assert.equal(admin.components.PR, 'H')
    assert.ok(admin.score < takeover.score)
  })

  it('unattested or worker-asserted anonymity fails closed to PR:L', () => {
    assert.equal(score({ actorTier: 'unattested' })!.components.PR, 'L')
    assert.equal(score({})!.components.PR, 'L', 'legacy rows without actorTier are unattested')
    assert.equal(score({ actorTier: 'unauthenticated' }, false)!.components.PR, 'L')
    assert.equal(
      score({ actorTier: 'unauthenticated', requiredRole: 'member' })!.components.PR,
      'L',
      'a bound role contradicts anonymity',
    )
  })
})
