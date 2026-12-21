/**
 * @kernel
 * R3-05 P0 acd6b4f598 (P2-2B-Pre-3k2 fix-forward): a `direct_navigation` (reflected / DOM) `browser_sink` discharge
 * proves the probe navigation is the sink nonce's sole sealed delivery. A sealed write elsewhere on the ledger that
 * planted the nonce (a privileged author's by-design markup) is a stored delivery the `reflected` / `dom` label must
 * never launder past the privileged-writer veto, whether it was sealed before or after the probe load; a read the host
 * seals after the probe load (the probe page's own subresource echoing its URL in `referer`) never plants and stays
 * admitted. Each case replays through the `kernel.evaluateCausalProof` facade; the corpus pin persists the same requests.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'
import { browserSinkCustody, SINK_NONCE } from './helpers/browser-sink-custody.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const HTML = { 'content-type': 'text/html; charset=utf-8' }
const CASE = 'r305-pre3k2-direct-nav-sole-delivery-69c9eca6e577-fp'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
const page = (pathAndQuery: string, headers: Readonly<Record<string, string>> = {}): Raw => ({
  method: 'GET',
  pathAndQuery,
  requestHeaders: { accept: 'text/html', ...headers },
  status: 200,
  responseHeaders: HTML,
  responseBody: '<!doctype html><html><body><main>results</main></body></html>',
})
/** A privileged author's sealed, served write whose by-design markup carries the sink nonce. */
const plantingWrite: Raw = {
  method: 'POST',
  pathAndQuery: '/admin/banner',
  requestHeaders: { 'content-type': 'application/json', cookie: 'sid=admin' },
  requestBody: JSON.stringify({ banner: `<p data-note="${SINK_NONCE}"></p>` }),
  status: 201,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"id":"b-1"}',
}

type Execution = 'reflected' | 'dom'
type Row = readonly [string, Raw]
/** The probe navigation of `/search` (honest: a reflected probe load carries the nonce in its target). */
const probeRow = (execution: Execution): Row => [
  'probe-load',
  page(execution === 'reflected' ? `/search?q=${SINK_NONCE}` : '/search'),
]
const twinRow: Row = ['twin-load', page('/search?q=benign')]

function direct(execution: Execution, rows: readonly Row[]): CausalProofRequest {
  const ledger = rows.map(([exchangeId, raw], i) => ({
    origin: ORIGIN,
    ...raw,
    exchangeId,
    seq: i + 1,
  }))
  const loads = { frameLoad: 'probe-load', twinLoad: 'twin-load' }
  return {
    family: 'browser_exec',
    delivery: 'direct_navigation',
    ledger,
    probe: 'probe-load',
    controlTwin: 'twin-load',
    sinkCustody: browserSinkCustody(ORIGIN, '/search', loads, { kind: execution }),
    premises: [],
  }
}

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: {
    readonly confirmed: boolean
    readonly rejectCode?: CausalRejectCode
    readonly reason?: string
  }
}
const OFF_PROBE = {
  confirmed: false,
  rejectCode: 'causal_effect_unwitnessed',
  reason: 'sink_nonce_delivered_off_probe',
} as const

/** The pins, built from the canonical custody factory (the corpus file persists exactly these requests). */
const PINS: readonly Pin[] = [
  {
    id: 'dom-sole-delivery-tp',
    side: 'tp',
    request: direct('dom', [twinRow, probeRow('dom')]),
    expected: { confirmed: true },
  },
  {
    id: 'reflected-later-subresource-referer-tp',
    side: 'tp',
    request: direct('reflected', [
      twinRow,
      probeRow('reflected'),
      ['asset-load', page('/static/app.js', { referer: `${ORIGIN}/search?q=${SINK_NONCE}` })],
    ]),
    expected: { confirmed: true },
  },
  {
    id: 'dom-prior-privileged-write-fp',
    side: 'fp',
    request: direct('dom', [twinRow, ['write', plantingWrite], probeRow('dom')]),
    expected: OFF_PROBE,
  },
  {
    id: 'reflected-prior-privileged-write-fp',
    side: 'fp',
    request: direct('reflected', [twinRow, ['write', plantingWrite], probeRow('reflected')]),
    expected: OFF_PROBE,
  },
  {
    id: 'dom-write-sealed-after-probe-load-fp',
    side: 'fp',
    request: direct('dom', [twinRow, probeRow('dom'), ['write', plantingWrite]]),
    expected: OFF_PROBE,
  },
  {
    id: 'reflected-prior-read-carries-nonce-fp',
    side: 'fp',
    request: direct('reflected', [
      twinRow,
      ['pre-read', page(`/search?q=${SINK_NONCE}`)],
      probeRow('reflected'),
    ]),
    expected: OFF_PROBE,
  },
]

function check(pin: Pin): void {
  const r = kernel.evaluateCausalProof(pin.request)
  assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
  if (r.ok) return
  assert.equal(r.rejectCode, pin.expected.rejectCode, JSON.stringify(r.unsat))
  const u = r.unsat as { readonly reason?: string; readonly code?: string }
  assert.equal(u.reason ?? u.code, pin.expected.reason, JSON.stringify(u))
}

describe('browser_sink direct_navigation: the probe load is the sink nonce sole sealed delivery', () => {
  for (const pin of PINS) test(`${pin.side} ${pin.id}`, () => check(pin))
})

describe(`R3-05: ${CASE} corpus sealer pins`, () => {
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly covers: { readonly files: readonly string[] }
    readonly causalSealerPins: readonly Pin[]
  }
  test('the corpus case is a rejecting FP pin over the browser_sink effect', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes('src/server/kernel/causal/effects/browser-sink-effect.ts'),
    )
    assert.deepEqual(
      corpus.causalSealerPins.map(p => p.id),
      PINS.map(p => p.id),
    )
  })
  for (const pin of corpus.causalSealerPins) test(`corpus ${pin.side} ${pin.id}`, () => check(pin))
})

/**
 * Independent review: a planting write that spells the nonce only through an escape the kernel never decodes (an HTML
 * character reference the browser decodes when it parses the stored markup, raw, JSON-`\u`-wrapped or percent-encoded)
 * may carry it; the clean twins (a nonce-free write with escape-free planes, a form body's bare `&` separator) confirm.
 */
const CHARREF_CASE = 'r305-pre3k2-direct-nav-charref-plant-fp'
const numericRefs = [...SINK_NONCE].map(ch => `&#${ch.charCodeAt(0)};`).join('')
const hexRefs = [...SINK_NONCE].map(ch => `&#x${ch.charCodeAt(0).toString(16)}`).join('')
const writeOf = (contentType: string, requestBody: string): Raw => ({
  ...plantingWrite,
  requestHeaders: { 'content-type': contentType, cookie: 'sid=admin' },
  requestBody,
})
const priorWrite = (execution: Execution, write: Raw): CausalProofRequest =>
  direct(execution, [twinRow, ['write', write], probeRow(execution)])
const CHARREF_PINS: readonly Pin[] = [
  {
    id: 'dom-prior-escape-free-write-tp',
    side: 'tp',
    request: priorWrite('dom', writeOf('application/json', '{"banner":"<p>welcome</p>"}')),
    expected: { confirmed: true },
  },
  {
    id: 'reflected-prior-form-write-bare-ampersand-tp',
    side: 'tp',
    request: priorWrite(
      'reflected',
      writeOf('application/x-www-form-urlencoded', 'title=hello&body=world'),
    ),
    expected: { confirmed: true },
  },
  {
    id: 'dom-prior-write-numeric-charref-fp',
    side: 'fp',
    request: priorWrite(
      'dom',
      writeOf('application/json', JSON.stringify({ banner: `<p data-note="${numericRefs}"></p>` })),
    ),
    expected: OFF_PROBE,
  },
  {
    id: 'reflected-prior-write-hex-charref-unterminated-fp',
    side: 'fp',
    request: priorWrite('reflected', writeOf('text/plain', `<p data-note="${hexRefs}"></p>`)),
    expected: OFF_PROBE,
  },
  {
    id: 'dom-prior-write-named-charref-fp',
    side: 'fp',
    request: priorWrite(
      'dom',
      writeOf(
        'application/json',
        JSON.stringify({ banner: `<p data-note="${SINK_NONCE.replace('_', '&lowbar;')}"></p>` }),
      ),
    ),
    expected: OFF_PROBE,
  },
  {
    id: 'dom-prior-write-json-escaped-charref-fp',
    side: 'fp',
    request: priorWrite(
      'dom',
      writeOf(
        'application/json',
        `{"banner":"<p data-note=\\"${numericRefs.replaceAll('&', '\\u0026')}\\"></p>"}`,
      ),
    ),
    expected: OFF_PROBE,
  },
  {
    id: 'reflected-prior-write-percent-encoded-charref-fp',
    side: 'fp',
    request: priorWrite(
      'reflected',
      writeOf('application/x-www-form-urlencoded', `banner=${encodeURIComponent(numericRefs)}`),
    ),
    expected: OFF_PROBE,
  },
]

describe('browser_sink direct_navigation: an undecoded escape in another request may carry the nonce', () => {
  for (const pin of CHARREF_PINS) test(`${pin.side} ${pin.id}`, () => check(pin))
})

describe(`R3-05: ${CHARREF_CASE} corpus sealer pins`, () => {
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CHARREF_CASE}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly causalSealerPins: readonly Pin[]
  }
  test('the corpus case is a rejecting FP pin persisting exactly these requests', () => {
    assert.equal(corpus.id, CHARREF_CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(corpus.causalSealerPins, JSON.parse(JSON.stringify(CHARREF_PINS)))
  })
  for (const pin of corpus.causalSealerPins) test(`corpus ${pin.side} ${pin.id}`, () => check(pin))
})
