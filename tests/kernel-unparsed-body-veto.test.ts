/**
 * QA c60-d504e1fe8f / c60-2e65175823: kernel counter-evidence vetoes read an undecoded response body (HTML, non-JSON,
 * JSON past the parse ceiling) through its raw sealed text and keep the veto up on a cut / lossy body, never reading it
 * as "names nothing". Each veto pairs its rejecting clean twin with a vulnerable twin that still confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { bodyNamesId, responseBodyPlane } from '../src/server/kernel/support/response-body-names.ts'
import { ownerViewNamesProber } from '../src/server/kernel/support/tenancy-visibility-defaults.ts'

const ORIGIN = 'http://127.0.0.1:4561'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const JSON_HDR = { 'content-type': 'application/json' }
const ID = 'prj_a9Kd4Tz'
/** JSON past the fact graph's 262,144-char parse ceiling (the graph leaves `responseJson` undefined). */
const oversized = (inner: unknown): string =>
  JSON.stringify({ pad: 'x'.repeat(270_000), items: [inner] })

function raw(id: string, seq: number, body: string | null, headers = HTML): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: `/app/${id}`,
    actorPersona: 'principal_a',
    tenant: 'org-a',
    status: 200,
    requestHeaders: { cookie: 'sid=a' },
    attestedAuthHeaders: ['cookie'],
    responseHeaders: headers,
    ...(body === null ? {} : { responseBody: body }),
  }
}
function sealed(raws: readonly RawFactExchangeInput[]) {
  const g = buildEvidenceFactGraph({ exchanges: [...raws] })
  assert.equal(g.integrity.ok, true)
  const v = sealFactCustodyView(g.exchanges)
  assert.ok(v, 'sealed')
  return { v, fx: (id: string) => g.exchangesById.get(id)! as FactExchange }
}

describe('bodyNamesId: one response-body reading for counter-evidence', () => {
  test('decoded JSON, undecoded raw text, empty body and cut / lossy bodies', () => {
    const cut = raw('cut', 6, `<a href="/projects/x`)
    const { v, fx } = sealed([
      raw('json', 1, JSON.stringify({ items: [{ id: ID }] }), JSON_HDR),
      raw('jsonOther', 2, JSON.stringify({ items: [{ id: 'prj_other' }] }), JSON_HDR),
      raw('html', 3, `<nav><a href="/projects/${ID}">Notes</a></nav>`),
      raw('htmlEnt', 4, `<a href="/projects/prj&#x5f;a9Kd4Tz">Notes</a>`),
      raw('big', 5, oversized({ id: ID })),
      {
        ...cut,
        responseBinary: {
          bodyBase64: Buffer.from(cut.responseBody!).toString('base64'),
          truncated: true,
        },
      },
      { ...raw('lossy', 7, null, JSON_HDR), responseJson: { id: 'prj_other' } },
      { ...raw('lossyNoJson', 8, null, JSON_HDR) },
      raw('htmlClean', 9, '<nav><a href="/projects/prj_other">Other</a></nav>'),
      { ...raw('empty', 10, ''), status: 204 },
    ])
    const at = (id: string) => bodyNamesId(v, fx(id), ID)
    assert.equal(at('json'), 'names')
    assert.equal(at('jsonOther'), 'absent')
    assert.equal(at('html'), 'names', 'an HTML breadcrumb names the id')
    assert.equal(at('htmlEnt'), 'names', 'an entity-encoded spelling still names the id')
    assert.equal(fx('big').responseJson, undefined, 'oversized JSON is undecoded')
    assert.equal(at('big'), 'names', 'oversized JSON is read raw')
    assert.equal(at('cut'), 'unknown', 'a cut body cannot prove absence')
    assert.equal(at('lossy'), 'absent', 'a pre-parsed record is read as decoded JSON')
    assert.equal(responseBodyPlane(v, fx('lossyNoJson')).kind, 'none')
    assert.equal(at('htmlClean'), 'absent', 'a complete HTML body that never names the id lifts')
    assert.equal(at('empty'), 'absent')
  })
})

describe('ownerViewNamesProber: an undecoded prober read is read raw', () => {
  const owner = (body: string): RawFactExchangeInput => ({
    ...raw('owner', 1, body, JSON_HDR),
    actorPersona: 'principal_b',
    tenant: 'org-b',
  })
  const OWN = JSON.stringify({ id: 'doc_1', sharedWith: 'usr_prober_8f3a2c19d4e7' })
  const verdict = (prober: RawFactExchangeInput): boolean => {
    const { v, fx } = sealed([owner(OWN), prober])
    return ownerViewNamesProber([fx('owner')], [fx(prober.exchangeId)], ['doc_1'], v)
  }
  test('clean twin: an HTML profile page naming the prober token vetoes (was lifted)', () => {
    assert.equal(
      verdict(raw('me', 2, '<h1>Profile</h1><span>usr_prober_8f3a2c19d4e7</span>')),
      true,
    )
  })
  test('clean twin: an oversized JSON profile naming the prober token vetoes', () => {
    assert.equal(verdict(raw('me', 2, oversized({ id: 'usr_prober_8f3a2c19d4e7' }))), true)
  })
  test('vulnerable twin: an HTML profile page naming no owner token lifts', () => {
    assert.equal(
      verdict(raw('me', 2, '<h1>Profile</h1><span>usr_unrelated_77aa01bc33</span>')),
      false,
    )
  })
  test('JSON twin keeps the decoded-leaf reading', () => {
    assert.equal(
      verdict(raw('me', 2, JSON.stringify({ id: 'usr_prober_8f3a2c19d4e7' }), JSON_HDR)),
      true,
    )
    assert.equal(
      verdict(raw('me', 2, JSON.stringify({ id: 'usr_unrelated_77aa01bc33' }), JSON_HDR)),
      false,
    )
  })
})
