/**
 * An all-digit 64-bit id names one object on every mount, like a UUID, so a sealed refusal of it reaches review beside an
 * anonymous serve (rung 1, pure, `<5s`). Counters, padded or periodic digits and clock readings still name nothing outside
 * their own collection.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { objectExposureOf } from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'

const JSON_TYPE = { 'content-type': 'application/json' }
const MINT = `kovo_tc_${'7c2e41da'.repeat(4)}`
const RECORD = JSON.stringify({ note: MINT })
const CODE = 'unauth_capability_provenance_unproven'
const NODE = '793582069322223618'
const OTHER = '793582069322224731'
const NOT_ISSUED = [
  ...['7', '42', '1024', '10482233'],
  ...['0000000000000001', '1212121212121212'],
  ...['20261230142240', '1767104560', '1767104560000', '1767104560123'],
]

const served = (id: string, who: string, path: string, over: Partial<KisFact> = {}): KisFact => ({
  ...{ exchangeId: id, seq: null, origin: 'http://app-a.test', method: 'GET', path },
  ...{ requestHeaders: JSON_TYPE, status: 200, responseHeaders: JSON_TYPE, responseBody: RECORD },
  ...{ actorPersona: who, actorTenant: who === 'anonymous' ? null : 'tenant-a' },
  ...over,
})
const refused = (path: string): KisFact =>
  served('refusal', 'member_a', path, { status: 403, responseBody: '{"error":"no"}' })

/** The exposure of the first fact's object, and what the lead selector does with the kernel-rejected round. */
function verdictOf(...facts: readonly KisFact[]) {
  const { custody: _hostGap, ...gap } = captureHostGapSnapshot(
    {
      ...{ oracle: 'tenancy_canary', reasonCode: 'host_gap', reason: 'host rejected the round' },
      missingFact: null,
      facts: [...facts],
      claims: {
        probe: 'probe',
        anonControls: facts.filter(f => f.actorPersona === 'anonymous').map(f => f.exchangeId),
        controls: [],
        transcript: facts.map(f => f.exchangeId),
      },
      canaries: [
        {
          ...{ value: MINT, purpose: 'read_disclosure' },
          ...{ ownerPersona: 'owner_a', ownerTenant: 'tenant-a' },
          ...{ mintedInExchangeId: null, mintedSeq: null },
        },
      ],
    },
    {
      personas: ['member_a', 'owner_a'].map(handle => ({
        ...{ handle, tenantRef: 'tenant-a', role: 'member' },
      })),
    },
  )
  const snapshot: KernelInputSnapshotV1 = {
    ...gap,
    outcome: 'rejected',
    reasonCode: CODE,
    verdict: {
      ...{ confirmed: false, reasonCode: CODE, rejectedBy: CODE, reason: CODE },
      missingFact: null,
    },
  }
  const { leads, drops } = selectWireLeads({ rows: [{ id: 'k', snapshot }], confirmed: [] })
  return {
    exposure: objectExposureOf(snapshot, facts[0]!),
    leads: leads.length,
    anonDrops: drops.get('probe_anonymous_on_access_control') ?? 0,
  }
}
const REVIEWED = {
  exposure: { kind: 'withheld_elsewhere', refusalId: 'refusal' },
  leads: 1,
  anonDrops: 0,
}
const PUBLIC = { exposure: { kind: 'public' }, leads: 0, anonDrops: 1 }

/** The owner creates record 7 under container `id`; anonymous reads it, and a peer is refused the container. */
const underParent = (id: string): readonly KisFact[] => [
  served('probe', 'anonymous', `/spaces/${id}/notes/7`),
  served('create', 'owner_a', `/spaces/${id}/notes`, {
    ...{ method: 'POST', status: 201, requestBody: RECORD, responseBody: '{"id":7}' },
  }),
  refused(`/api/spaces-meta/${id}`),
]

describe('TP: a snowflake id links the refusal to the anonymous serve', () => {
  test('an alternate mount', () => {
    const probe = served('probe', 'anonymous', `/files/${NODE}`)
    assert.deepEqual(verdictOf(probe, refused(`/api/nodes/${NODE}`)), REVIEWED)
  })

  test('a composite filename the owner read under its own route', () => {
    assert.deepEqual(
      verdictOf(
        served('probe', 'anonymous', `/files/owner/${NODE}.txt`),
        refused(`/api/nodes/${NODE}/meta`),
        served('owner', 'owner_a', `/api/nodes/${NODE}`),
      ),
      REVIEWED,
    )
  })

  test('the same request, refused to a signed-in peer', () => {
    const path = `/files/${NODE}`
    assert.deepEqual(verdictOf(served('probe', 'anonymous', path), refused(path)), REVIEWED)
  })

  test('a private parent the owner sent when creating the record', () => {
    assert.deepEqual(verdictOf(...underParent(NODE)), REVIEWED)
  })
})

describe('clean twins: the object stays public', () => {
  for (const id of NOT_ISSUED)
    test(`${id} is no issued id under any linkage`, () => {
      const probe = served('probe', 'anonymous', `/files/${id}`)
      assert.deepEqual(verdictOf(probe, refused(`/api/nodes/${id}`)), PUBLIC, 'another mount')
      assert.deepEqual(verdictOf(probe, refused(`/files/${id}`)), PUBLIC, 'the same request')
      assert.deepEqual(
        verdictOf(
          served('probe', 'anonymous', `/files/owner/${id}.txt`),
          refused(`/api/nodes/${id}/meta`),
          served('owner', 'owner_a', `/api/nodes/${id}`),
        ),
        PUBLIC,
        'a composite filename',
      )
      assert.deepEqual(verdictOf(...underParent(id)), PUBLIC, 'a parent')
    })

  test('a serial still names its object inside one collection', () => {
    const probe = served('probe', 'anonymous', '/public/nodes/7')
    assert.deepEqual(verdictOf(probe, refused('/api/nodes/7')), REVIEWED)
  })

  test('no refusal, a refusal of another id, or a URL that serves any holder', () => {
    const path = `/files/${NODE}`
    const probe = served('probe', 'anonymous', path)
    assert.deepEqual(verdictOf(probe), PUBLIC, 'nothing refused')
    assert.deepEqual(verdictOf(probe, refused(`/api/nodes/${OTHER}`)), PUBLIC, 'another id')
    const peer = served('peer', 'member_a', path)
    assert.deepEqual(verdictOf(probe, refused(path), peer), PUBLIC, 'a capability URL')
    assert.deepEqual(
      verdictOf(
        served('probe', 'anonymous', `/files/owner/${NODE}.txt`),
        refused(`/api/nodes/${NODE}/meta`),
      ),
      PUBLIC,
      'a composite no owner read ties to the record',
    )
  })
})
