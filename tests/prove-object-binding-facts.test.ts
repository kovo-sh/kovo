/**
 * Rung-1 guard (<5s): the selectors behind the typed `object_binding_gap` witness of a `victim_object_binding_missing`
 * rejection. `anchorRootIdsOf`: the anchor response's id-keyed root scalars (masked shape + key kind, never values) and
 * their canary-free values; `ownerLineageAfter`: the owner's credential lineage after the create (`[0]` is the slot the
 * kernel skips), stopping at an unattested credential change; and the `object_binding_gap` witness they feed through
 * `tenancyRejectFactsOf` (a PRG create whose single post-create owner read is the skipped slot). Facts only (no binding).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  anchorRootIdsOf,
  ownerLineageAfter,
} from '../src/server/verify/coding-prove/prove-object-binding-facts.ts'
import { tenancyRejectFactsOf } from '../src/server/verify/coding-prove/prove-tenancy-reject-facts.ts'

const CANARY = 'kovo_tc_AAAAAAAAAAAAAAAAAAAAAAAAAAAA'
const UUID = '3f0c9a52-6d1e-4f7b-9a1c-0e2d4b6c8a10'

function exchange(over: Partial<RecordedProveExchange> & { seq: number }): RecordedProveExchange {
  const path = over.path ?? '/'
  const json = over.responseJson ?? null
  return {
    exchangeId: `x${over.seq}`,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: JSON.stringify(json),
    responseJson: json,
    actorPersona: 'org_a',
    actorTenant: 'tenant-a',
    actorRole: 'admin',
    credentialFingerprint: 'fp-a',
    usedHandles: [],
    ...over,
  }
}

const anchorOf = (responseJson: unknown) =>
  exchange({
    seq: 1,
    method: 'POST',
    path: '/api/items',
    status: 201,
    roleTag: 'victimSetup',
    responseJson,
  })
const probeOf = (path: string) =>
  exchange({ seq: 2, path, roleTag: 'probe', actorPersona: 'org_b', actorTenant: 'tenant-b' })

describe('anchorRootIdsOf: id-keyed anchor root scalars, masked', () => {
  it('lists id-keyed keys as key:shape:kind and keeps their values out of the keys', () => {
    const ids = anchorRootIdsOf(anchorOf({ id: UUID, key: 'k1a2b3c4', note: CANARY, n: 7 }), CANARY)
    assert.deepEqual(ids.keys, ['id:string(36):self'])
    assert.deepEqual(ids.values, [UUID])
    assert.doesNotMatch(ids.keys.join(), new RegExp(UUID))
  })

  it('reads number ids and the first record of an array root', () => {
    assert.deepEqual(anchorRootIdsOf(anchorOf({ orgId: 2, groupId: 2 }), CANARY).keys, [
      'orgId:number(1):ref',
      'groupId:number(1):ref',
    ])
    assert.deepEqual(anchorRootIdsOf(anchorOf([{ uid: UUID, title: 'x' }]), CANARY), {
      keys: ['uid:string(36):self'],
      values: [UUID],
    })
  })

  it('withholds a canary-carrying id value from both keys and values', () => {
    const ids = anchorRootIdsOf(anchorOf({ id: CANARY }), CANARY)
    assert.deepEqual(ids.keys, ['id:string(withheld: carries the canary):self'])
    assert.deepEqual(ids.values, [])
  })
})

describe('ownerLineageAfter: the owner reads the kernel counts after the create', () => {
  const anchor = anchorOf({ id: UUID })
  const read = (seq: number, over: Partial<RecordedProveExchange> = {}) =>
    exchange({ seq, path: `/api/items/${UUID}`, ...over })

  it('walks the same persona + tenant in seq order, skipping other principals', () => {
    const r1 = read(3)
    const r2 = read(5)
    const lineage = ownerLineageAfter([r2, probeOf('/x'), anchor, r1], anchor)
    assert.deepEqual(lineage, [r1, r2])
  })

  it('stops at an unattested credential change and follows one right after a Set-Cookie', () => {
    const rotated = read(3, { responseHeaders: { 'Set-Cookie': 'sid=2' } })
    const after = read(4, { credentialFingerprint: 'fp-a2' })
    assert.deepEqual(ownerLineageAfter([anchor, rotated, after], anchor), [rotated, after])
    const broken = read(3, { credentialFingerprint: 'fp-x' })
    assert.deepEqual(ownerLineageAfter([anchor, broken, read(4)], anchor), [])
    assert.deepEqual(
      ownerLineageAfter([anchor, read(3)], { ...anchor, credentialFingerprint: null }),
      [],
    )
  })
})

describe('object_binding_gap witness of a PRG create', () => {
  it('names the skipped owner step and the Location id the probe did not address', () => {
    const setup = exchange({
      seq: 1,
      method: 'POST',
      path: '/notes',
      status: 302,
      roleTag: 'victimSetup',
      requestBody: `title=${CANARY}`,
      responseHeaders: { location: '/notes/q7a9k2' },
      headerCustody: { locationCount: 1, headerTruncated: false },
    })
    const follow = exchange({ seq: 2, path: '/notes/q7a9k2', responseBody: `<h1>${CANARY}</h1>` })
    const probe = probeOf('/notes/z1z2z3')
    const facts = tenancyRejectFactsOf(
      [setup, follow, { ...probe, seq: 3 }],
      {
        rejectedBy: 'victim_object_binding_missing',
        citations: undefined,
        victimSetup: setup,
        probe: { ...probe, seq: 3 },
        victimTenant: 'tenant-a',
      },
      CANARY,
      () => null,
    )
    assert.deepEqual(facts, {
      kind: 'object_binding_gap',
      skippedOwnerResponseStep: 2,
      anchorRootIds: [],
      locationStaticTail: null,
      candidateIds: ['q7a9k2'],
      observedIds: ['z1z2z3'],
    })
  })
})
