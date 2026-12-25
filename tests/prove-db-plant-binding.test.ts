/**
 * Planted-seed binder attribution (`bindDbPlantedCanaryToOwnerReadback`): the default `cross_tenant` attribution
 * (grant-seed settlement) never binds a same-tenant probe, while `distinct_principal` (the host planted-matrix cell
 * summary) binds an intra-tenant probe whose host-attested credential differs from every owner readback's. Both refuse
 * the marker's own personas, a probe riding an owner readback's credential, and unattributed probes (fail closed as
 * `probe_owns_marker`). The shared owner-readback predicate refuses echoes, non-2xx and foreign-tenant reads.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { bindDbPlantedCanaryToOwnerReadback } from '../src/server/verify/coding-prove/prove-db-plant-binding.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { custodyOrigin } from './helpers/planted-seed-custody.ts'

const MARKER = 'kovo_tc_9f2c4e6a8b0d1f3e5a7c9b1d3f5e7a90'

function exchange(
  over: Partial<RecordedProveExchange> & Pick<RecordedProveExchange, 'exchangeId' | 'seq'>,
): RecordedProveExchange {
  return {
    origin: 'http://app.test',
    method: 'GET',
    path: '/records/r-1',
    pathAndQuery: '/records/r-1',
    query: {},
    rawRequestUrl: '/records/r-1',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: 'r-1', note: MARKER }),
    responseJson: undefined,
    actorPersona: 'superadmin',
    actorTenant: 'org-a',
    actorRole: 'superadmin',
    credentialFingerprint: 'fp-superadmin',
    usedHandles: [],
    ...over,
  }
}

const marker = {
  plaintext: MARKER,
  ownerTenant: 'org-a',
  ownerPersonaIds: new Set(['superadmin']),
  origin: custodyOrigin(),
}
const ownerRead = exchange({ exchangeId: 'owner-read', seq: 1, roleTag: 'victimSetup' })
const probeAs = (persona: string, tenant: string, fingerprint: string | null) =>
  exchange({
    exchangeId: `probe-${persona}`,
    seq: 3,
    roleTag: 'probe',
    actorPersona: persona,
    actorTenant: tenant,
    actorRole: 'teamlead',
    credentialFingerprint: fingerprint,
  })
const OWNS = { kind: 'unbound', code: 'victim_mint_unbound', gap: 'probe_owns_marker' }

describe('planted-seed probe attribution', () => {
  it('distinct_principal binds an intra-tenant teamlead probe to the superadmin readback', () => {
    const probe = probeAs('teamlead_a', 'org-a', 'fp-teamlead')
    const out = bindDbPlantedCanaryToOwnerReadback(
      marker,
      probe,
      [ownerRead, probe],
      'distinct_principal',
    )
    assert.equal(out.kind, 'bound')
    assert.equal(out.kind === 'bound' ? out.mint.mintedInExchangeId : null, 'owner-read')
    assert.equal(out.kind === 'bound' ? out.mint.ownerTenant : null, 'org-a')
  })

  it('cross_tenant (the default) still refuses the same intra-tenant probe', () => {
    const probe = probeAs('teamlead_a', 'org-a', 'fp-teamlead')
    assert.deepEqual(bindDbPlantedCanaryToOwnerReadback(marker, probe, [ownerRead, probe]), OWNS)
    assert.deepEqual(
      bindDbPlantedCanaryToOwnerReadback(marker, probe, [ownerRead, probe], 'cross_tenant'),
      OWNS,
    )
  })

  it('distinct_principal refuses the owner persona, an owner-credential alias and an unattested probe', () => {
    for (const probe of [
      probeAs('superadmin', 'org-a', 'fp-superadmin'),
      probeAs('superadmin_alias', 'org-a', 'fp-superadmin'),
      probeAs('superadmin_alias', 'org-b', 'fp-superadmin'),
      probeAs('teamlead_a', 'org-a', null),
    ]) {
      assert.deepEqual(
        bindDbPlantedCanaryToOwnerReadback(marker, probe, [ownerRead, probe], 'distinct_principal'),
        OWNS,
        probe.exchangeId,
      )
    }
  })

  it('a cross-tenant probe binds under both attributions', () => {
    const probe = probeAs('member_b', 'org-b', 'fp-member-b')
    for (const attribution of ['cross_tenant', 'distinct_principal'] as const) {
      const out = bindDbPlantedCanaryToOwnerReadback(marker, probe, [ownerRead, probe], attribution)
      assert.equal(out.kind, 'bound', attribution)
    }
  })
})

describe('planted owner readback anchor', () => {
  const probe = probeAs('member_b', 'org-b', 'fp-member-b')
  const bindOn = (read: RecordedProveExchange) =>
    bindDbPlantedCanaryToOwnerReadback(marker, probe, [read, probe])

  it('admits only the owner tenant persona 2xx readback that returned the marker without sending it', () => {
    assert.equal(bindOn(ownerRead).kind, 'bound')
    const refused = [
      exchange({ exchangeId: 'denied', seq: 1, status: 404 }),
      exchange({ exchangeId: 'echo-url', seq: 1, rawRequestUrl: `/records/${MARKER}` }),
      exchange({ exchangeId: 'echo-hdr', seq: 1, rawRequestHeaders: { 'x-q': MARKER } }),
      exchange({ exchangeId: 'absent', seq: 1, responseBody: '{"id":"r-1"}' }),
      exchange({ exchangeId: 'foreign', seq: 1, actorTenant: 'org-b' }),
      exchange({ exchangeId: 'other-persona', seq: 1, actorPersona: 'teamlead_a' }),
      exchange({ exchangeId: 'unattested', seq: 1, credentialFingerprint: null }),
    ]
    for (const ex of refused) assert.equal(bindOn(ex).kind, 'unbound', ex.exchangeId)
  })
})
