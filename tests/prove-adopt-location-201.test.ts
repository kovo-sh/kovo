/**
 * Gate 3 (Seam Edge E4): an adopted id of an empty-body `201 Created` re-anchors on the owner's `GET` of its broker-attested
 * created `Location`; a clipped `Location`, another path or credential, or a post-probe read never re-anchors.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { adoptedOwnerBinding } from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'

const ORIGIN = 'http://app.test'
const TENANTS: Readonly<Record<string, string>> = { org_a: 'tenant-a', org_b: 'tenant-b' }

type Fixture = RecordedProveExchange

const ex = (over: Partial<Fixture> & { exchangeId: string }): Fixture => {
  const path = over.path ?? '/api/resources'
  const persona = over.actorPersona ?? 'org_a'
  return {
    seq: 1,
    origin: ORIGIN,
    method: 'POST',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 201,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: TENANTS[persona] ?? null,
    actorRole: 'admin',
    credentialFingerprint: `fp-${persona}`,
    usedHandles: [],
    ...over,
  }
}

const created = (over: Partial<Fixture> = {}): Fixture =>
  ex({
    exchangeId: 'create',
    responseHeaders: { Location: '/api/resources/9f8e7d6c5b4a' },
    headerCustody: { locationCount: 1, headerTruncated: false },
    ...over,
  })

describe('empty-body 201 + Location re-anchors on the owner GET readback', () => {
  const create = created()
  const probe = ex({
    exchangeId: 'probe',
    actorPersona: 'org_b',
    seq: 4,
    method: 'GET',
    path: '/api/resources/9f8e7d6c5b4a',
    roleTag: 'probe',
  })
  const read = (over: Partial<Fixture> & { exchangeId: string }): Fixture =>
    ex({
      seq: 2,
      method: 'GET',
      status: 200,
      path: '/api/resources/9f8e7d6c5b4a',
      responseBody: '{"id":"9f8e7d6c5b4a","name":"x"}',
      ...over,
    })
  const adopted = [{ value: '9f8e7d6c5b4a', exchangeId: 'create' }]

  test("the owner's untagged GET of the Location path echoing the id becomes the baseline anchor", () => {
    const bound = adoptedOwnerBinding([create, read({ exchangeId: 'readback' }), probe], adopted)
    assert.equal(bound?.canary, '9f8e7d6c5b4a')
    assert.equal(bound?.anchor.exchangeId, 'readback')
    assert.equal(bound?.ownerTenant, 'tenant-a')
  })

  test('other paths, other credentials, non-echoing or post-probe reads never re-anchor', () => {
    const decoys = [
      read({ exchangeId: 'list', path: '/api/resources' }),
      read({ exchangeId: 'foreign', actorPersona: 'org_b' }),
      read({ exchangeId: 'silent', responseBody: '{}' }),
      read({ exchangeId: 'late', seq: 5 }),
      read({ exchangeId: 'failed', status: 404 }),
    ]
    for (const decoy of decoys) {
      const bound = adoptedOwnerBinding([create, decoy, probe], adopted)
      assert.equal(bound?.anchor.exchangeId, 'create', decoy.exchangeId)
    }
    // A clipped Location names nothing to read back: the write source stays the anchor.
    const clipped = created({ headerCustody: { locationCount: 1, headerTruncated: true } })
    const bound = adoptedOwnerBinding([clipped, read({ exchangeId: 'readback' }), probe], adopted)
    assert.equal(bound?.anchor.exchangeId, 'create')
  })
})
