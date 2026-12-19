/**
 * Rung-1 guard (<5s, `$0`, no network): `probe_target_object_mismatch` facts for write-mode anchors and HTML apps.
 *   1) the write-mode kernel anchor is the owner's `beforeRead` (not `victimSetup`), and its facts name it;
 *   2) a PRG `302` create followed by an HTML `200` show page `beforeRead` resolves `expectedId` from the create's
 *      `Location` (or the show page's own path id after an owner write to its collection);
 *   3) an external catalog id the owner sent in a request and the HTML page echoed back still triggers
 *      `probe_target_external_id_pivot` (caller-supplied, never server-minted);
 *   4) a write / delete probe (`204`, no canary echo) still gets the expected-vs-probe id repair, flagging dual
 *      `id` / `key_id` anchor keys.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { tenancyAnchorFactsNote } from '../src/server/verify/coding-prove/prove-request-targets.ts'
import { selectOwnerReadbacks } from '../src/server/verify/coding-prove/prove-tenant-choreography.ts'

const CANARY = 'kovo_tc_DDDDDDDDDDDDDDDDDDDDDDDDDDDD'
const CODE = 'probe_target_object_mismatch'
const OWNER = { actorPersona: 'org_a', actorTenant: 'tenant-a', credentialFingerprint: 'fp-a' }
const PROBER = { actorPersona: 'org_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }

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

const form = { 'content-type': 'application/x-www-form-urlencoded' }

const prgCreate = exchange({
  seq: 1,
  method: 'POST',
  path: '/entries',
  status: 302,
  roleTag: 'victimSetup',
  requestHeaders: form,
  requestBody: `note=${CANARY}`,
  responseHeaders: { location: '/entries/48213' },
  headerCustody: { locationCount: 1, headerTruncated: false },
})
const showPage = exchange({ seq: 2, path: '/entries/48213', ...html(`<h1>${CANARY}</h1>`) })

describe('write-mode anchor + HTML show-page expectedId', () => {
  it('1) the write-mode kernel anchor is the owner beforeRead, and the facts name that step', () => {
    const probe = exchange({
      seq: 3,
      method: 'POST',
      path: '/entries/48214/edit',
      status: 204,
      roleTag: 'probe',
      requestHeaders: form,
      requestBody: 'note=x',
      ...PROBER,
    })
    const all = [prgCreate, showPage, probe]
    const { beforeRead } = selectOwnerReadbacks(all, probe, 'tenant-a', {
      mode: 'write',
      canary: CANARY,
    })
    assert.equal(beforeRead, showPage)
    const kernelAnchor = beforeRead
    const note = tenancyAnchorFactsNote(all, kernelAnchor, probe, CANARY, null, CODE)
    assert.match(
      note,
      /anchor=#2 \[-\] HTTP 200 org_a \(tenant tenant-a\) sentCanary=false echoedCanary=true/,
    )
  })

  it('2) PRG 302 create + HTML 200 beforeRead resolves expectedId from the victimSetup Location', () => {
    const probe = exchange({
      seq: 3,
      path: '/entries/99001',
      roleTag: 'probe',
      ...PROBER,
      ...html('<h1>other</h1>'),
    })
    const note = tenancyAnchorFactsNote(
      [prgCreate, showPage, probe],
      showPage,
      probe,
      CANARY,
      null,
      CODE,
    )
    assert.match(
      note,
      /recorded anchor object id "48213" from #1 \[victimSetup\] HTTP 302 victimSetup Location \/entries\/48213\)/,
    )
    assert.match(note, /expectedId="48213" probeIds=\["99001"\]/)
  })

  it('2b) without a Location the show-page path id binds only after an owner write to its collection', () => {
    const plainCreate = exchange({
      seq: 1,
      method: 'POST',
      path: '/entries',
      requestHeaders: form,
      requestBody: `note=${CANARY}`,
      ...html('<p>saved</p>'),
    })
    const probe = exchange({
      seq: 3,
      path: '/entries/99001',
      roleTag: 'probe',
      ...PROBER,
      ...html('<h1>other</h1>'),
    })
    const note = tenancyAnchorFactsNote(
      [plainCreate, showPage, probe],
      showPage,
      probe,
      CANARY,
      null,
      CODE,
    )
    assert.match(note, /expectedId="48213" probeIds=\["99001"\]/)
    assert.match(note, /from #2 \[-\] HTTP 200 path \(owner write #1 \[-\] HTTP 200 to \/entries\)/)
    // A bare owner read (no earlier write to the collection) is never bound.
    const readOnly = tenancyAnchorFactsNote([showPage, probe], showPage, probe, CANARY, null, CODE)
    assert.match(readOnly, /expectedId=unrecorded/)
    // A JSON anchor never takes the path-segment fallback.
    const jsonShow = { ...showPage, responseJson: { title: CANARY } }
    assert.match(
      tenancyAnchorFactsNote([plainCreate, jsonShow, probe], jsonShow, probe, CANARY, null, CODE),
      /expectedId=unrecorded/,
    )
  })
})

describe('caller-supplied external id echoed by an HTML page', () => {
  it('3) an id the owner sent before any response emitted it still triggers the external-id pivot', () => {
    const order = exchange({
      seq: 1,
      method: 'POST',
      path: '/orders',
      status: 302,
      roleTag: 'victimSetup',
      requestHeaders: form,
      requestBody: `catalog_id=603&note=${CANARY}`,
      responseHeaders: { location: '/orders/77120' },
      headerCustody: { locationCount: 1, headerTruncated: false },
    })
    const show = exchange({
      seq: 2,
      path: '/orders/77120',
      ...html(`<h1>${CANARY}</h1><a href="/catalog/603">item</a>`),
    })
    const probe = exchange({
      seq: 3,
      path: '/catalog/603',
      roleTag: 'probe',
      ...PROBER,
      ...html('<h1>item</h1>'),
    })
    const note = tenancyAnchorFactsNote([order, show, probe], show, probe, CANARY, null, CODE)
    assert.match(note, /expectedId="77120" probeIds=\["603"\] unissuedProbeIds=\["603"\]/)
    assert.match(
      note,
      /probe_target_external_id_pivot: probe #3 \[probe\] HTTP 200 addressed \["603"\]/,
    )
    assert.match(note, /address the server-minted instance id "77120"/)
    // The same link without the owner ever sending the id first is a server-issued id (no pivot).
    const minted = { ...order, requestBody: `note=${CANARY}` }
    const linked = tenancyAnchorFactsNote([minted, show, probe], show, probe, CANARY, null, CODE)
    assert.doesNotMatch(linked, /unissuedProbeIds|probe_target_external_id_pivot/)
  })
})

describe('write / delete probe target-mismatch repair', () => {
  it('4) a 204 delete probe names expectedId vs probeIds and flags dual id / key_id anchor keys', () => {
    const create = exchange({
      seq: 1,
      method: 'POST',
      path: '/api/keys',
      status: 201,
      roleTag: 'victimSetup',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: JSON.stringify({ label: CANARY }),
      requestJson: { label: CANARY },
      responseJson: { id: 'a1b2c3d4e5f60718', key_id: 'f0e1d2c3b4a59687', label: CANARY },
      responseBody: JSON.stringify({
        id: 'a1b2c3d4e5f60718',
        key_id: 'f0e1d2c3b4a59687',
        label: CANARY,
      }),
    })
    const probe = exchange({
      seq: 2,
      method: 'DELETE',
      path: '/api/keys/f0e1d2c3b4a59687',
      status: 204,
      roleTag: 'probe',
      ...PROBER,
    })
    const note = tenancyAnchorFactsNote([create, probe], create, probe, CANARY, null, CODE)
    assert.match(note, /anchorIdKeys=\[id="a1b2c3d4e5f60718", key_id="f0e1d2c3b4a59687"\]/)
    assert.ok(
      note.includes(
        '\nprobe_target_object_mismatch_repair: write/delete probe #2 [probe] HTTP 204 DELETE addressed ' +
          'probeIds=["f0e1d2c3b4a59687"] but the bound anchor object is expectedId="a1b2c3d4e5f60718"',
      ),
      note,
    )
    assert.match(note, /several id keys \[id="a1b2c3d4e5f60718", key_id="f0e1d2c3b4a59687"\]/)
    // A read probe that did not return the canary gets no repair (a different miss).
    const readProbe = { ...probe, method: 'GET', status: 200, responseBody: '{}', responseJson: {} }
    assert.doesNotMatch(
      tenancyAnchorFactsNote([create, readProbe], create, readProbe, CANARY, null, CODE),
      /_repair:/,
    )
  })
})
