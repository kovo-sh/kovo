/**
 * Rung-1 guard (<5s): `probe_target_object_mismatch` facts on server-rendered (HTML, `responseJson` absent / null)
 * apps. The bound anchor object id comes from the created `Location` or the owner's read path (not only a JSON record),
 * the facts print the expected id vs every id the probe addressed, flag probe ids no earlier app response issued (an
 * external reference id, not the victim's record id), and the repair names the HTML step whose path link the probe used.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { tenancyAnchorFactsNote } from '../src/server/verify/coding-prove/prove-request-targets.ts'

const CANARY = 'kovo_tc_CCCCCCCCCCCCCCCCCCCCCCCCCCCC'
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

describe('probe_target_object_mismatch on HTML apps: expected vs actual target ids', () => {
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
  const readback = exchange({ seq: 2, path: '/entries/48213', ...html(`<h1>${CANARY}</h1>`) })

  it('binds the created Location id and flags an external reference id the probe used', () => {
    const probe = exchange({
      seq: 3,
      path: '/details/catalog/603',
      roleTag: 'probe',
      ...PROBER,
      ...html('<h1>other</h1>'),
    })
    const note = tenancyAnchorFactsNote(
      [create, readback, probe],
      create,
      probe,
      CANARY,
      null,
      CODE,
    )
    assert.match(
      note,
      /boundObjectId=seed canary \(kernel-derived object; recorded anchor object id "48213" from #1 \[victimSetup\] HTTP 302 Location \/entries\/48213\)/,
    )
    assert.match(note, /targetedIds=\[\] expectedId="48213" probeIds=\["603"\]/)
    assert.match(
      note,
      /unissuedProbeIds=\["603"\] \(no recorded app response before the probe issued them/,
    )
    assert.match(note, /not the victim's record id/)
  })

  it('a probe id an earlier HTML page links is targeted, never flagged external', () => {
    const list = exchange({
      seq: 2,
      path: '/catalog',
      ...html('<a href="/details/catalog/603">x</a>'),
    })
    const probe = exchange({
      seq: 3,
      path: '/details/catalog/603',
      roleTag: 'probe',
      ...PROBER,
      ...html('<h1>other</h1>'),
    })
    const note = tenancyAnchorFactsNote([create, list, probe], create, probe, CANARY, null, CODE)
    assert.match(note, /targetedIds=\["603"\] expectedId="48213" probeIds=\["603"\]/)
    assert.doesNotMatch(note, /unissuedProbeIds/)
    // A longer token sharing the prefix is not a path-segment link.
    const prefixOnly = { ...list, ...html('<a href="/details/catalog/6031">x</a>') }
    assert.match(
      tenancyAnchorFactsNote([create, prefixOnly, probe], create, probe, CANARY, null, CODE),
      /unissuedProbeIds=\["603"\]/,
    )
  })

  it('aligns a non-id-shaped probe segment with the bound Location id position', () => {
    const slugCreate = {
      ...create,
      responseHeaders: { location: '/entries/k7a9q2' },
    }
    const probe = exchange({
      seq: 3,
      path: '/entries/other1',
      roleTag: 'probe',
      ...PROBER,
      ...html('<h1>x</h1>'),
    })
    const note = tenancyAnchorFactsNote([slugCreate, probe], slugCreate, probe, CANARY, null, CODE)
    assert.match(note, /expectedId="k7a9q2" probeIds=\["other1"\] unissuedProbeIds=\["other1"\]/)
  })

  it('an HTML owner-read anchor path id is never bound; the repair names the linked id step', () => {
    const anchor = exchange({
      seq: 1,
      path: '/lists/5521/items',
      roleTag: 'victimSetup',
      ...html(`<li>${CANARY}</li>`),
    })
    const page = exchange({ seq: 2, path: '/lists', ...html('<a href="/lists/9001/items">l</a>') })
    const probe = exchange({
      seq: 3,
      path: '/lists/9001/items',
      roleTag: 'probe',
      ...PROBER,
      ...html(`<li>${CANARY}</li>`),
    })
    const note = tenancyAnchorFactsNote([anchor, page, probe], anchor, probe, CANARY, null, CODE)
    assert.match(
      note,
      /boundObjectId=seed canary \(kernel-derived object; no JSON record \/ Location id recorded\)/,
    )
    assert.doesNotMatch(note, /"5521"/)
    assert.match(note, /targetedIds=\["9001"\] expectedId=unrecorded probeIds=\["9001"\]/)
    assert.match(
      note,
      /address the anchor object's own id \(its JSON record id, created Location id\)/,
    )
    assert.match(note, /bind the id the probe uses \("9001", returned by #2 \[-\] HTTP 200 org_a\)/)
  })

  it('names no id when the recorded anchor names none (never a guess)', () => {
    const page = exchange({
      seq: 1,
      method: 'POST',
      path: '/entries',
      roleTag: 'victimSetup',
      requestBody: `note=${CANARY}`,
      ...html('<p>saved</p>'),
    })
    const probe = exchange({
      seq: 2,
      path: '/entries/77',
      roleTag: 'probe',
      ...PROBER,
      ...html(`<p>${CANARY}</p>`),
    })
    const note = tenancyAnchorFactsNote([page, probe], page, probe, CANARY, null, CODE)
    assert.match(note, /boundObjectId=seed canary \(kernel-derived object; no JSON record/)
    assert.match(note, /expectedId=unrecorded probeIds=\["77"\] unissuedProbeIds=\["77"\]/)
    assert.match(
      note,
      /address the anchor object's own id \(its JSON record id, created Location id/,
    )
  })
})
