/**
 * A host-gap capsule is sealed under its route's `sealedAs` (`prove-host-gap.ts`), so a `mixed_op_race` /
 * `jwt_oauth_bypass` round the host rejected reaches the anonymous-2xx veto as `protocol_state`. That route declares
 * `nonAuthz: true`: a public object can still race, so the access-control veto must not refute it. The clean twin, an
 * access-control gap (`cross_tenant_read` sealed as `tenancy_canary`), stays vetoed on the same wire facts.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  anonVetoScopeOf,
  probedObjectServedAnonymously,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'

const base = {
  origin: 'http://127.0.0.1:4000',
  method: 'GET',
  path: '/fixture-a/vouchers/7',
  status: 200,
  responseBody: '{"id":7,"balance":10}',
}
const probe: KisFact = {
  ...base,
  seq: 1,
  exchangeId: 'probe',
  actorPersona: 'member-a',
  actorTenant: 'tenant-a',
}
const anon: KisFact = {
  ...base,
  seq: 2,
  exchangeId: 'anon',
  actorPersona: 'anonymous',
  actorTenant: null,
}

/** The oracle name `prove-host-gap.ts` seals a gap under for a call to `called`. */
const sealedNameOf = (called: string): string => resolveOracleRoute(called)?.spec.sealedAs ?? called

const gapOf = (oracle: string) =>
  captureHostGapSnapshot(
    {
      oracle,
      reasonCode: 'causal_write_unarmed',
      reason: 'host rejected the round',
      missingFact: null,
      facts: [probe, anon],
      claims: {
        probe: 'probe',
        anonControls: ['anon'],
        controls: [],
        transcript: ['probe', 'anon'],
      },
      canaries: [],
    },
    { personas: [{ handle: 'member-a', tenantRef: 'tenant-a', role: 'member' }] },
  )

describe('host-gap anonymous veto follows the sealed route', () => {
  for (const called of ['mixed_op_race', 'jwt_oauth_bypass', 'protocol_state']) {
    it(`a ${called} gap (sealed as ${sealedNameOf(called)}) is a non-authz claim`, () => {
      const gap = gapOf(sealedNameOf(called))
      assert.equal(gap.oracle, 'protocol_state')
      assert.equal(anonVetoScopeOf(gap), 'non_authz')
      assert.equal(probedObjectServedAnonymously(gap, probe), false)
    })
  }

  it('clean twin: an access-control gap on the same wire facts stays vetoed', () => {
    const gap = gapOf(sealedNameOf('cross_tenant_read'))
    assert.equal(gap.oracle, 'tenancy_canary')
    assert.equal(anonVetoScopeOf(gap), 'access_control_or_tenancy')
    assert.equal(probedObjectServedAnonymously(gap, probe), true)
  })

  it('an unknown oracle name stays vetoable (fail closed)', () => {
    assert.equal(anonVetoScopeOf(gapOf('no_such_route')), 'access_control_or_tenancy')
  })
})
