/**
 * @kernel
 * `recall-ef2aa2939f` (QA bug-hunt fa96b0478), Rung 1 (<1s, $0), defensive QA verification only: recorded corpus
 * requests through the facade (`kernel.evaluateCausalProof`), no network, no mocks.
 *
 * `earlyAfterRead` (`src/server/kernel/causal/state-transition-stage.ts`): a wire `5xx` gateway page with an inline
 * `<svg>` (or a form-associated control) decodes to `html_document`, so it vetoed `effect_precedes_probe` although the
 * owner readback is JSON and the same page without the `<svg>` never vetoes. Clean twins still reject: an after leaf in
 * a `5xx` JSON body (any label), a cut page, an untyped page, and the same page when the owner readback is itself HTML.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'

type Transition = Extract<CausalProofRequest, { family: 'small_domain_transition' }>
type Row = Transition['ledger'][number]

function pinned(file: string, id: string): Transition {
  const url = new URL(`./parity/corpus/${file}.json`, import.meta.url)
  const { causalSealerPins } = JSON.parse(readFileSync(url, 'utf8')) as {
    readonly causalSealerPins: readonly { readonly id: string; readonly request: Transition }[]
  }
  const pin = causalSealerPins.find(x => x.id === id)
  assert.ok(pin, id)
  return pin.request
}

/** The request with one more read of the owner's exact readback request, answered by `answer`, before the probe. */
function withEarly(req: Transition, answer: (after: Row) => Partial<Row>): Transition {
  assert.equal(req.effect.kind, 'small_domain_transition')
  const { ownerAfter } = req.effect as { readonly ownerAfter: string }
  const after = req.ledger.find(x => x.exchangeId === ownerAfter)
  const at = req.ledger.findIndex(x => x.exchangeId === req.probe)
  assert.ok(after !== undefined && at > 0)
  const early: Row = { ...after, exchangeId: 'early', ...answer(after) }
  const rows = [...req.ledger.slice(0, at), early, ...req.ledger.slice(at)]
  // Serial host order, on the send / done clock too where the capsule records one.
  const orderOf = (x: Row, i: number) =>
    x.sentOrder === undefined ? {} : { sentOrder: 2 * i, doneOrder: 2 * i + 1 }
  return { ...req, ledger: rows.map((x, i) => ({ ...x, seq: i + 1, ...orderOf(x, i) })) }
}

function verdictOf(req: Transition): string {
  const r = createKernel().evaluateCausalProof(req)
  if (r.ok) return 'confirmed'
  return `${r.rejectCode}:${'cause' in r.unsat ? r.unsat.code : r.unsat.reason}`
}

const EARLY = 'causal_effect_unwitnessed:effect_precedes_probe'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const page = (inner: string): string =>
  `<!doctype html><html><head><title>502</title></head><body>${inner}<h1>Bad Gateway</h1></body></html>`
const SVG = '<svg viewBox="0 0 8 8"><path d="M0 0h8v8z"/></svg>'
const gateway =
  (responseBody: string, responseHeaders: Record<string, string> = HTML) =>
  () => ({
    status: 502,
    responseHeaders,
    responseBody,
  })

const JSON_FLIP = pinned(
  'r305-recall-80c9cfb65-5xx-undecided-body-media-type-fp',
  'recall-80c9cfb65-same-tenant-field-flip-tp',
)
const HTML_FLIP = pinned(
  'r305-gap2a-w1-form-small-domain-fp',
  'gap2a-w1-html-select-flip-intra-tenant-tp',
)

describe('recall-ef2aa2939f: an early 5xx HTML page before a JSON owner readback (@kernel)', () => {
  test('TP: the flip with no early read confirms', () => {
    assert.equal(verdictOf(JSON_FLIP), 'confirmed')
  })
  for (const [name, inner] of [
    ['plain', ''],
    ['inline svg', SVG],
    ['form-associated control', '<form id="f"></form><input form="f" name="q" value="">'],
  ] as const)
    test(`TP: a whole 502 HTML page (${name}) confirms`, () => {
      assert.equal(verdictOf(withEarly(JSON_FLIP, gateway(page(inner)))), 'confirmed')
    })

  for (const [name, headers] of [
    ['JSON', { 'content-type': 'application/json' }],
    ['HTML', HTML],
  ] as const)
    test(`clean twin: a 502 JSON body at the after leaf labelled ${name} rejects`, () => {
      const shown = withEarly(JSON_FLIP, after => ({
        status: 502,
        responseHeaders: headers,
        responseBody: after.responseBody,
      }))
      assert.equal(verdictOf(shown), EARLY)
    })
  test('clean twin: a cut 502 svg page (short of its content-length) fails closed', () => {
    const cut = { ...HTML, 'content-length': '4096' }
    assert.equal(verdictOf(withEarly(JSON_FLIP, gateway(page(SVG), cut))), EARLY)
  })
  test('clean twin: a 502 svg page with no content type fails closed', () => {
    assert.equal(verdictOf(withEarly(JSON_FLIP, gateway(page(SVG), {}))), EARLY)
  })
  test('clean twin: a 200 svg page on the readback request still fails closed', () => {
    const served = withEarly(JSON_FLIP, () => ({
      status: 200,
      responseHeaders: HTML,
      responseBody: page(SVG),
    }))
    assert.equal(verdictOf(served), EARLY)
  })
})

/** `req` with its entity handle respelled as `id` in every address and body. */
function withHandle(req: Transition, id: string | number): Transition {
  const text = JSON.stringify(req)
    .replaceAll(
      '\\"id\\":\\"it-1\\"',
      `\\"id\\":${JSON.stringify(JSON.stringify(id)).slice(1, -1)}`,
    )
    .replaceAll('/items/it-1', `/items/${encodeURIComponent(id)}`)
  return JSON.parse(text) as Transition
}

describe('R3-05 c57b8ff3334a: an early 5xx page that names the entity may show its after leaf (@kernel)', () => {
  const AFTER = '{"id":"it-1","title":"quarterly","archived":true}'
  const escaped = AFTER.replaceAll('"', '&quot;')
  for (const [name, body] of [
    ['the after document, then svg markup', `${AFTER}${SVG}<h1>Bad Gateway</h1>`],
    ['the after document, then markup', `${AFTER}<h1>Bad Gateway</h1>`],
    ['an svg page embedding it', page(`${SVG}<script>var s=${AFTER}</script>`)],
    ['an svg page embedding it escaped', page(`${SVG}<pre>${escaped}</pre>`)],
    ['its id under a character reference', page(`${SVG}${AFTER.replace('it-1', 'it&#45;1')}`)],
    ['its id under a script hex escape', page(`${SVG}${AFTER.replace('it-1', 'it\\x2d1')}`)],
    ['its id under a backslash dash', page(`${SVG}${AFTER.replace('it-1', 'it\\-1')}`)],
    ['its id under a nested escape', page(`${SVG}${AFTER.replace('it-1', 'it\\\\u002d1')}`)],
    ['its id under a JSON escape', page(`${SVG}${AFTER.replace('it-1', 'it\\u002d1')}`)],
  ] as const)
    test(`clean twin: ${name} rejects`, () => {
      assert.equal(verdictOf(withEarly(JSON_FLIP, gateway(body))), EARLY)
    })
  test('clean twin: the after document then text under text/plain rejects', () => {
    const plain = { 'content-type': 'text/plain' }
    assert.equal(verdictOf(withEarly(JSON_FLIP, gateway(`${AFTER}\nBad Gateway`, plain))), EARLY)
  })
  test('a decimal id is a whole numeral: the 5 of a 502 never names entity 5', () => {
    const flip = withHandle(JSON_FLIP, 5)
    assert.equal(verdictOf(flip), 'confirmed')
    assert.equal(verdictOf(withEarly(flip, gateway(page(SVG)))), 'confirmed')
    const shown = withEarly(flip, after => gateway(`${after.responseBody}${SVG}`)())
    assert.equal(verdictOf(shown), EARLY)
  })
  test('clean twin: an id with a quote under its JSON escape rejects', () => {
    const flip = withHandle(JSON_FLIP, 'a"b')
    assert.equal(verdictOf(flip), 'confirmed')
    const shown = withEarly(flip, after => gateway(`${after.responseBody}${SVG}`)())
    assert.equal(verdictOf(shown), EARLY)
  })
})

describe('recall-ef2aa2939f: an early 5xx HTML page before an HTML owner readback (@kernel)', () => {
  test('TP: the HTML form flip with no early read confirms', () => {
    assert.equal(verdictOf(HTML_FLIP), 'confirmed')
  })
  test('TP: a whole 502 HTML page with no form confirms', () => {
    assert.equal(verdictOf(withEarly(HTML_FLIP, gateway(page('')))), 'confirmed')
  })
  test('clean twin: a 502 svg page carrying the after form fails closed', () => {
    const shown = withEarly(HTML_FLIP, after => ({
      status: 502,
      responseBody: `${SVG}${after.responseBody}`,
    }))
    assert.equal(verdictOf(shown), EARLY)
  })
  for (const type of ['text/plain', 'application/xhtml+xml']) {
    const headers = { 'content-type': type }
    test(`clean twin: a 502 ${type} body that is the whole after page rejects`, () => {
      const shown = withEarly(HTML_FLIP, after => gateway(String(after.responseBody), headers)())
      assert.equal(verdictOf(shown), EARLY)
    })
    test(`TP: a 502 ${type} page that never names the entity confirms`, () => {
      assert.equal(verdictOf(withEarly(HTML_FLIP, gateway(page(''), headers))), 'confirmed')
    })
  }
})
