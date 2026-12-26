// @kernel @fixes C60-1FILE-REFLECTION
/**
 * C60-1FILE-REFLECTION: `proof-kernel/reflection.ts` reads every request / response body only through a sealed
 * single-arm `EvidenceView` plane (`outcome_oracle_exchanges`: raw wire text before the losslessly re-encoded record).
 *
 * Pins:
 *   - request carrier (`normalizeRequestCarrier`): raw wire text wins over a folded record, a string record and an
 *     object record of the same value are one plane, an empty wire text beside a record still reads the record, a
 *     repeated key keeps both copies in the carrier text, and a record with no wire text fails closed (malformed);
 *   - `bodyProbeAdditions`: a repeated JSON key the record folded never credits, identical wire text adds nothing, raw
 *     wire JSON and a record of the same value decode to one reading, a numeral a double decode folds (`2^53 + 1`, `1.0`)
 *     never credits; preserved TPs keep their verdicts;
 *   - signed-URL needles: the JSON reading of the wire text (escaped slashes), the record rendering beside an empty
 *     wire text, and a disagreeing declared length never hide a needle; end to end the echo veto still fires.
 * The views only decode: no order or window question is asked (constant seq), so there is no host-order path to pin.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import test from 'node:test'
import type { SignedUrlMintExchange } from '../src/server/kernel/support/signed-url-parse.ts'
import {
  bodyProbeAdditions,
  carrierEchoesSignedUrlNeedles,
  extractSignedUrlNeedlesFromResponse,
  normalizeRequestCarrier,
} from '../src/server/proof-kernel/reflection.ts'
import { verifySignedUrlMintPair } from '../src/server/proof-receipt.ts'
import '../src/server/terminal-oracle-registry.ts'

const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const JSON_CT = { 'content-type': 'application/json' }
const SIG = randomBytes(32).toString('base64url')
const URL_ = `https://acct.blob.core.windows.net/uploads/report.json?sv=2022-11-02&se=2026-11-27T00:00:00Z&sp=cw&sig=${SIG}`
const cyclic = (): Record<string, unknown> => {
  const o: Record<string, unknown> = { note: 'x' }
  o.self = o
  return o
}

test('request carrier: raw wire text wins over a folded record', () => {
  const c = normalizeRequestCarrier({
    requestHeaders: FORM,
    requestBody: 'note=a&dir=uploads%2Fx',
    requestJson: { note: 'a' },
  })
  assert.equal(c.malformedEscape, false)
  assert.deepEqual(c.params['body:dir'], ['uploads/x'])
  assert.deepEqual(c.params['body:note'], ['a'])
})

test('request carrier: a string record and an object record of one value are one plane', () => {
  const str = normalizeRequestCarrier({ requestHeaders: JSON_CT, requestJson: '{"a":"v","b":[1]}' })
  const obj = normalizeRequestCarrier({ requestHeaders: JSON_CT, requestJson: { a: 'v', b: [1] } })
  assert.deepEqual(str.params, obj.params)
  assert.deepEqual(str.inputComponents, obj.inputComponents)
  assert.equal(str.raw, obj.raw)
})

test('request carrier: an empty wire text beside a record still reads the record', () => {
  const c = normalizeRequestCarrier({ requestBody: '', requestJson: { target: 'folder-7' } })
  assert.equal(c.malformedEscape, false)
  assert.deepEqual(c.params['body:target'], ['folder-7'])
  assert.ok(c.inputComponents.includes('folder-7'))
})

test('request carrier: a repeated JSON key keeps both copies in the carrier text', () => {
  const c = normalizeRequestCarrier({
    requestHeaders: JSON_CT,
    requestBody: `{"u":"${URL_}","u":"benign"}`,
  })
  assert.ok(c.raw.includes(URL_), 'shadowed copy stays in the carrier text')
  assert.equal(carrierEchoesSignedUrlNeedles(c, [SIG]), true)
})

test('request carrier: a record with no wire text fails closed (malformed carrier)', () => {
  const c = normalizeRequestCarrier({ requestHeaders: JSON_CT, requestJson: cyclic() })
  assert.equal(c.malformedEscape, true)
  assert.equal(c.malformedReason, 'request_body_unseen')
  assert.equal(carrierEchoesSignedUrlNeedles(c, [SIG]), true, 'an unseen carrier vetoes')
})

test('bodyProbeAdditions: a repeated JSON key the record folded never credits', () => {
  const control = { requestBody: '{"role":"member"}', requestJson: { role: 'member' } }
  const probe = { requestBody: '{"role":"admin","role":"member"}', requestJson: { role: 'member' } }
  assert.equal(bodyProbeAdditions(control, probe), null)
  assert.equal(bodyProbeAdditions(probe, control), null)
  const added = {
    requestBody: '{"role":"member","x":"1","x":"2"}',
    requestJson: { role: 'member', x: '2' },
  }
  assert.equal(bodyProbeAdditions(control, added), null)
})

test('bodyProbeAdditions: identical wire text adds nothing; an unseen record never credits', () => {
  const dup = { requestBody: '{"a":"1","a":"2"}' }
  assert.equal(bodyProbeAdditions(dup, { ...dup }), false)
  assert.equal(bodyProbeAdditions({ requestJson: cyclic() }, { requestJson: { note: 'x' } }), null)
  assert.equal(bodyProbeAdditions({}, { requestJson: cyclic() }), null)
})

test('bodyProbeAdditions: raw wire JSON and a record of the same value decode to one reading', () => {
  assert.equal(bodyProbeAdditions({ requestBody: '{"a": 1}' }, { requestJson: { a: 1 } }), false)
  assert.equal(
    bodyProbeAdditions({ requestJson: { a: 1 } }, { requestBody: '{"a":1,"x":"y"}' }),
    true,
  )
  assert.equal(
    bodyProbeAdditions({ requestJson: '{"a":1}' }, { requestJson: { a: 1, x: '' } }),
    false,
  )
})

test('bodyProbeAdditions: a numeral a double decode folds never hides a changed id behind a carrier', () => {
  const ctl = '{"report":"weekly","accountId":9007199254740993}'
  const prb = '{"report":"weekly","accountId":9007199254740992,"access":{"ticket":"t"}}'
  assert.equal(bodyProbeAdditions({ requestBody: ctl }, { requestBody: prb }), null)
  assert.equal(bodyProbeAdditions({ requestJson: ctl }, { requestJson: prb }), null)
  assert.equal(
    bodyProbeAdditions({ requestBody: '{"a":1.0}' }, { requestBody: '{"a":1,"x":"y"}' }),
    null,
  )
  assert.equal(bodyProbeAdditions({ requestBody: ctl }, { requestBody: ctl }), false)
  const lossless = '{"report":"weekly","accountId":9007199254740991,"access":{"ticket":"t"}}'
  assert.equal(
    bodyProbeAdditions(
      { requestBody: '{"report":"weekly","accountId":9007199254740991}' },
      { requestBody: lossless },
    ),
    true,
  )
})

test('bodyProbeAdditions: preserved verdicts on single-reading bodies', () => {
  const rec = (v: Record<string, unknown>) => ({ requestBody: JSON.stringify(v), requestJson: v })
  assert.equal(bodyProbeAdditions(rec({ a: 1, b: 2 }), rec({ b: 2, a: 1 })), false)
  assert.equal(bodyProbeAdditions(rec({ a: 1 }), rec({ a: 1, admin: 'yes' })), true)
  assert.equal(bodyProbeAdditions(rec({ a: 1 }), rec({ a: 1, w: { k: 'v' } })), true)
  assert.equal(bodyProbeAdditions(rec({ a: 1 }), rec({ a: 2, x: 'y' })), null)
  assert.equal(bodyProbeAdditions(rec({ a: 1 }), rec({ a: 1, w: { k: { z: 1 } } })), null)
  assert.equal(bodyProbeAdditions({}, rec({ x: 'y' })), true)
  assert.equal(bodyProbeAdditions({}, {}), false)
  assert.equal(bodyProbeAdditions({ requestBody: 'a=1' }, { requestBody: 'a=1' }), false)
  assert.equal(bodyProbeAdditions({ requestBody: 'a=1' }, { requestBody: 'a=1&b=2' }), null)
  assert.equal(bodyProbeAdditions({ requestBody: 'a=1' }, rec({ a: '1' })), null)
})

test('signed-URL needles: the JSON reading of the wire text unescapes the URL', () => {
  const escaped = JSON.stringify({ url: URL_ }).replaceAll('/', '\\/')
  const needles = extractSignedUrlNeedlesFromResponse({ responseBody: escaped })
  assert.ok(needles.includes(URL_), 'escaped-slash URL is a needle')
  assert.ok(needles.includes(SIG), 'its signature is a needle')
})

test('signed-URL needles: a record beside an empty wire text and a disagreeing declared length', () => {
  const rec = extractSignedUrlNeedlesFromResponse({ responseBody: '', responseJson: { url: URL_ } })
  assert.ok(rec.includes(SIG))
  const cut = extractSignedUrlNeedlesFromResponse({
    responseBody: JSON.stringify({ url: URL_ }),
    responseHeaders: { 'content-length': '5' },
  })
  assert.ok(cut.includes(SIG), 'a declared length never hides captured text from a veto')
  assert.deepEqual(extractSignedUrlNeedlesFromResponse({ responseJson: cyclic() }), [])
})

function mintPair(probeOver: Partial<SignedUrlMintExchange>) {
  const base = {
    origin: 'https://upload-app.example.test',
    method: 'POST',
    pathAndQuery: '/upload-url',
    requestBody: '{"filename":"report.json"}',
  }
  return verifySignedUrlMintPair({
    control: { ...base, status: 401, responseBody: '{"error":"unauthorized"}' },
    probe: {
      ...base,
      status: 200,
      responseBody: JSON.stringify({ uploadUrl: URL_ }),
      ...probeOver,
    },
  })
}

test('signed-URL mint end to end: an echoed URL the response JSON-escapes still vetoes (preserved)', () => {
  const twin = mintPair({})
  assert.equal(twin.confirmed, true, twin.reason)
  const echoed = mintPair({
    requestBody: JSON.stringify({ filename: 'report.json', target: URL_ }),
    responseBody: JSON.stringify({ uploadUrl: URL_ }).replaceAll('/', '\\/'),
  })
  assert.equal(echoed.confirmed, false)
  assert.equal(echoed.rejectedBy, 'signed_url_echoed')
})

test('R3-05 review: a sent body at the envelope ceiling stays malformed and keeps its text for every echo veto', async () => {
  const { hasForeignTenantOrOwnerDisclosure } = await import('../src/server/oracle-invariants.ts')
  const pad = randomBytes(3 * 1024 * 1024 + 8).toString('base64url')
  const body = JSON.stringify({ team: 'globex-tenant', pad })
  const c = normalizeRequestCarrier({ requestHeaders: JSON_CT, requestBody: body })
  assert.equal(c.malformedReason, 'request_body_unwalked')
  assert.ok(c.combinedDecoded.includes('globex-tenant'), 'the sent text stays in the carrier')
  assert.equal(bodyProbeAdditions({ requestBody: body }, { requestBody: body }), false)
  assert.equal(bodyProbeAdditions({ requestBody: '{}' }, { requestBody: body }), null)
  const actor = (handle: string, tenant: string) => ({ handle, tenant, auth: 'bearer' })
  const probe = {
    id: 'p',
    method: 'POST',
    pathAndQuery: '/api/items/search',
    status: 200,
    actor: actor('alice', 'acme'),
    requestBody: body,
    json: { items: [{ team: 'globex-tenant' }] },
  }
  const other = {
    id: 'o',
    method: 'GET',
    pathAndQuery: '/api/items',
    status: 200,
    actor: actor('bob', 'globex-tenant'),
    json: {},
  }
  const steps = [other, probe] as unknown as Parameters<typeof hasForeignTenantOrOwnerDisclosure>[0]
  assert.equal(
    hasForeignTenantOrOwnerDisclosure(steps, steps[1]!),
    false,
    'an echoed request value is no disclosure',
  )
})
