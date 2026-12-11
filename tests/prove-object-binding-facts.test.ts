/**
 * Rung-1 guard (<5s): the `victim_object_binding_missing` facts surface the anchor response's id-keyed root scalars
 * (masked shape + key kind, never values) and `probeSegMatch` — which anchor root value the probe path addressed, its
 * segment index, the preceding collection segment, and whether its key is id-keyed. Facts only (no binding).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  anchorRootIdFacts,
  victimObjectBindingNote,
} from '../src/server/verify/coding-prove/prove-object-binding-facts.ts'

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

describe('victim_object_binding_missing facts: anchor root id scalars + probeSegMatch', () => {
  it('names a non-id-keyed root value the probe addressed and masks id values to their shape', () => {
    const anchor = anchorOf({ id: UUID, key: 'k1a2b3c4', note: CANARY, n: 7 })
    const facts = anchorRootIdFacts(anchor, probeOf('/api/items/k1a2b3c4'), CANARY)
    assert.equal(
      facts,
      ' anchorRootIds=[id:string(36):self] probeSegMatch=[key@seg3 after "items" idKeyed=false]',
    )
    assert.doesNotMatch(facts, new RegExp(UUID))
  })

  it('reports every segment an id-keyed value matches (numeric coincidence with the parent segment)', () => {
    const anchor = anchorOf({ orgId: 2, groupId: 2 })
    const facts = anchorRootIdFacts(anchor, probeOf('/api/orgs/2/groups/2'), CANARY)
    assert.match(facts, /anchorRootIds=\[orgId:number\(1\):ref, groupId:number\(1\):ref\]/)
    assert.match(
      facts,
      /orgId@seg3 after "orgs", seg5 after "groups" idKeyed=true; groupId@seg3 after "orgs", seg5 after "groups" idKeyed=true/,
    )
  })

  it('says none with the probe template when no anchor root scalar is a probe segment', () => {
    const anchor = anchorOf([{ uid: UUID, title: 'x' }])
    const facts = anchorRootIdFacts(anchor, probeOf('/api/items/99'), CANARY)
    assert.equal(
      facts,
      ' anchorRootIds=[uid:string(36):self] probeSegMatch=none (probe /api/items/:id addresses no anchor root scalar)',
    )
  })

  it('withholds a canary-carrying id value and never matches it as a segment', () => {
    const anchor = anchorOf({ id: CANARY })
    const facts = anchorRootIdFacts(anchor, probeOf(`/api/items/${CANARY}`), CANARY)
    assert.match(
      facts,
      /anchorRootIds=\[id:string\(withheld: carries the canary\):self\] probeSegMatch=none \(probe \/api\/items\/<victimCanary> /,
    )
    assert.doesNotMatch(facts, new RegExp(CANARY))
  })

  it('threads the facts into the victim_object_binding_facts note', () => {
    const anchor = anchorOf({ id: UUID, key: 'k1a2b3c4' })
    const probe = probeOf('/api/items/k1a2b3c4')
    const note = victimObjectBindingNote([anchor, probe], anchor, probe, CANARY, 0)
    assert.equal(
      note,
      '\nvictim_object_binding_facts: anchor #1 [victimSetup] HTTP 201 seen:[id, key] echoedCanary=false ' +
        'anchorRootIds=[id:string(36):self] probeSegMatch=[key@seg3 after "items" idKeyed=false] ' +
        'adoptShadowedByMint=false',
    )
    assert.equal(
      victimObjectBindingNote([probe], undefined, probe, CANARY, 0),
      '\nvictim_object_binding_facts: anchor: none recorded adoptShadowedByMint=false',
    )
  })
})
