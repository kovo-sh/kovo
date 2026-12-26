/**
 * A host-gap capsule is sealed under its claim (`prove-host-gap.ts`): a `protocol_state` round under its sub-oracle, or
 * under the family name when it named none (every row persisted before sub-oracles were sealed). That route declares
 * `nonAuthz: true`: a public object can still race, so the access-control veto must not refute it. The clean twin, an
 * access-control gap (`cross_tenant_read` sealed as `tenancy_canary`), stays vetoed on the same wire facts.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { PREFIXED_ORACLE_IDS } from '../src/server/verify/leads/reject-lattice.ts'
import {
  publicServeRefutes,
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

/** The name a route's own kernel capsules carry, which its host gaps are sealed under. */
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
  for (const sealed of PREFIXED_ORACLE_IDS) {
    it(`a gap sealed as ${sealed} is a non-authz claim`, () => {
      const gap = gapOf(sealed)
      assert.equal(publicServeRefutes(gap), false)
      assert.equal(probedObjectServedAnonymously(gap, probe), false)
    })
  }

  it('clean twin: an access-control gap on the same wire facts stays vetoed', () => {
    const gap = gapOf(sealedNameOf('cross_tenant_read'))
    assert.equal(gap.oracle, 'tenancy_canary')
    assert.equal(publicServeRefutes(gap), true)
    assert.equal(probedObjectServedAnonymously(gap, probe), true)
  })

  it('an unknown oracle name stays vetoable (fail closed)', () => {
    assert.equal(publicServeRefutes(gapOf('no_such_route')), true)
  })
})
