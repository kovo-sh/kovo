/**
 * Rung-1 guard (<5s) for `probe_target_object_mismatch` facts (advisory text only; the kernel verdict stands):
 *   - the bound anchor object id is never guessed from a read path (the anchor read's or the owner readback's id
 *     segment): the kernel's created-object freshness / uniqueness checks never ran on it;
 *   - `unissuedProbeIds` / the external-id pivot count an id as issued only when an authenticated 2xx response of the
 *     anchor's own tenant returned it; a catalog id linked on a prober-tenant or anonymous page stays external.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { tenancyAnchorFactsNote } from '../src/server/verify/coding-prove/prove-request-targets.ts'

const CANARY = 'kovo_tc_EEEEEEEEEEEEEEEEEEEEEEEEEEEE'
const CODE = 'probe_target_object_mismatch'
const OWNER = { actorPersona: 'org_a', actorTenant: 'tenant-a', credentialFingerprint: 'fp-a' }
const PROBER = { actorPersona: 'org_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }
const ANON = { actorPersona: 'anonymous', actorTenant: null, credentialFingerprint: null }

function exchange(over: Partial<RecordedProveExchange> & { seq: number }): RecordedProveExchange {
  const path = over.path ?? '/'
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
    responseBody: '',
    responseJson: undefined,
    actorRole: 'admin',
    usedHandles: [],
    ...OWNER,
    ...over,
  }
}

const html = (body: string) => ({
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: body,
  responseJson: null,
})

const PIVOT = /probe_target_external_id_pivot:/

describe('boundObjectRef: no expectedId guess from a read path', () => {
  const probe = exchange({
    seq: 4,
    path: '/lists/9001/items',
    roleTag: 'probe',
    ...PROBER,
    ...html('<li>x</li>'),
  })

  it('an owner-read anchor path id is not bound', () => {
    const anchor = exchange({
      seq: 1,
      path: '/lists/5521/items',
      roleTag: 'victimSetup',
      ...html(`<li>${CANARY}</li>`),
    })
    const note = tenancyAnchorFactsNote([anchor, probe], anchor, probe, CANARY, null, CODE)
    assert.match(note, /expectedId=unrecorded/)
    assert.doesNotMatch(note, /owner read path/)
    assert.doesNotMatch(note, /"5521"/)
  })

  it("the owner's later readback path id is not bound either", () => {
    const create = exchange({
      seq: 1,
      method: 'POST',
      path: '/lists',
      roleTag: 'victimSetup',
      requestBody: `name=${CANARY}`,
      ...html('<p>saved</p>'),
    })
    const readback = exchange({ seq: 2, path: '/lists/5521/items', ...html(`<li>${CANARY}</li>`) })
    const note = tenancyAnchorFactsNote(
      [create, readback, probe],
      create,
      probe,
      CANARY,
      null,
      CODE,
    )
    assert.match(note, /expectedId=unrecorded/)
    assert.match(note, /no JSON record \/ Location id recorded/)
    assert.doesNotMatch(note, /"5521"/)
  })
})

describe('issuedAnywhere: scoped to the anchor tenant authenticated 2xx responses', () => {
  const create = exchange({
    seq: 1,
    method: 'POST',
    path: '/entries',
    status: 302,
    roleTag: 'victimSetup',
    requestBody: `note=${CANARY}`,
    responseHeaders: { location: '/entries/48213' },
    headerCustody: { locationCount: 1, headerTruncated: false },
  })
  const probe = exchange({
    seq: 3,
    path: '/details/catalog/603',
    roleTag: 'probe',
    ...PROBER,
    ...html('<h1>other</h1>'),
  })
  const catalogLink = html('<a href="/details/catalog/603">x</a>')
  const note = (page: RecordedProveExchange) =>
    tenancyAnchorFactsNote([create, page, probe], create, probe, CANARY, null, CODE)

  it('a catalog id linked only on a prober-tenant page stays external and pivots', () => {
    const out = note(exchange({ seq: 2, path: '/catalog', ...PROBER, ...catalogLink }))
    assert.match(out, /unissuedProbeIds=\["603"\]/)
    assert.match(out, PIVOT)
    assert.match(out, /address the server-minted instance id "48213"/)
  })

  it('a catalog id linked only on an anonymous page stays external and pivots', () => {
    const out = note(exchange({ seq: 2, path: '/catalog', ...ANON, ...catalogLink }))
    assert.match(out, /unissuedProbeIds=\["603"\]/)
    assert.match(out, PIVOT)
  })

  it('a non-2xx anchor-tenant response does not issue the id', () => {
    const out = note(exchange({ seq: 2, path: '/catalog', status: 404, ...catalogLink }))
    assert.match(out, /unissuedProbeIds=\["603"\]/)
  })

  it("clean twin: the anchor tenant's authenticated 2xx page issues the id, no pivot", () => {
    const out = note(exchange({ seq: 2, path: '/catalog', ...catalogLink }))
    assert.doesNotMatch(out, /unissuedProbeIds/)
    assert.doesNotMatch(out, PIVOT)
  })

  it('without a recorded anchor no id is flagged external', () => {
    const page = exchange({ seq: 2, path: '/catalog', ...PROBER, ...catalogLink })
    const out = tenancyAnchorFactsNote([page, probe], undefined, probe, CANARY, null, CODE)
    assert.doesNotMatch(out, /unissuedProbeIds/)
    assert.doesNotMatch(out, PIVOT)
  })
})
