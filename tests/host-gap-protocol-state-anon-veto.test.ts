/**
 * A host-gap capsule is sealed under its claim (`prove-host-gap.ts`): a `protocol_state` round under its own route. A
 * route declaring `nonAuthz: true` keeps its claim: a public object can still race, so the access-control veto must not
 * refute it. A forged token or a skipped factor is an AuthZ claim, which an object served to anyone does refute. The clean
 * twin, an access-control gap (`cross_tenant_read` sealed as `tenancy_canary`), stays vetoed on the same wire facts.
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
  const AUTHZ = ['jwt_oauth_bypass', 'step_up_bypass']
  /** The family name states no route: only a row of an older run carries it, and it stays vetoable (fail closed). */
  const VETOED = [...AUTHZ, 'protocol_state']
  for (const sealed of PREFIXED_ORACLE_IDS.filter(id => !VETOED.includes(id))) {
    it(`a gap sealed as ${sealed} is a non-authz claim`, () => {
      const gap = gapOf(sealed)
      assert.equal(publicServeRefutes(gap), false)
      assert.equal(probedObjectServedAnonymously(gap, probe), false)
    })
  }

  for (const sealed of VETOED)
    it(`a gap sealed as ${sealed} is refuted by an anonymous serve`, () => {
      const gap = gapOf(sealed)
      assert.equal(publicServeRefutes(gap), true)
      assert.equal(probedObjectServedAnonymously(gap, probe), true)
    })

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
