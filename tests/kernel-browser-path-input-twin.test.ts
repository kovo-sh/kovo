/**
 * @kernel
 * The clean twin of a `browser_sink` input that stands in one URL path segment (`browser-path-input-twin.ts`): a page
 * routed on the client serves one document for every value of the segment, so the plain value is the same page. Each FP
 * is a one-fact twin of a confirming TP and rejects with its typed reason (strict 0.0% FP). The persisted corpus pins
 * are exactly the in-code pins.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'
import { isPathInputTwin } from '../src/server/kernel/support/browser-path-input-twin.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import { browserSinkCustody, SINK_NONCE } from './helpers/browser-sink-custody.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const CASE = 'r305-browser-path-input-twin-fp'
const SHELL =
  '<!doctype html><html><body><main></main><script src="/app.js"></script></body></html>'
const INPUT = `%3Cimg%20onerror%3D${SINK_NONCE}%3E`
const UNCONTROLLED = 'causal_boundary_uncontrolled'
const OFF_PAGE = 'clean_twin_not_same_page'

type Load = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin' | 'pathAndQuery'> & {
  readonly pathAndQuery: string
}
const load = (pathAndQuery: string, o: Partial<Load> = {}): Load => ({
  method: 'GET',
  pathAndQuery,
  requestHeaders: { accept: 'text/html' },
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: SHELL,
  ...o,
})

function request(probe: Load, twin: Load, twinFired = false): CausalProofRequest {
  const row = (raw: Load, exchangeId: string, seq: number) => ({
    ...{ origin: ORIGIN, ...raw },
    ...{ exchangeId, seq },
  })
  const loads = { frameLoad: 'probe-load', twinLoad: 'twin-load' }
  const path = probe.pathAndQuery.split('?', 1)[0] ?? ''
  const custody = browserSinkCustody(ORIGIN, path, loads, { kind: 'dom' })
  return {
    family: 'browser_exec',
    delivery: 'direct_navigation',
    ledger: [row(twin, 'twin-load', 1), row(probe, 'probe-load', 2)],
    probe: 'probe-load',
    controlTwin: 'twin-load',
    sinkCustody: twinFired
      ? { ...custody, twin: { ...custody.twin, bindingInvoked: true } }
      : custody,
    premises: [],
  }
}

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected:
    | { readonly confirmed: true }
    | { readonly confirmed: false; readonly rejectCode: CausalRejectCode; readonly reason: string }
}
const tp = (id: string, probe: Load, twin: Load): Pin => ({
  ...{ id, side: 'tp', request: request(probe, twin) },
  expected: { confirmed: true },
})
const fp = (id: string, probe: Load, twin: Load, reason = OFF_PAGE, fired = false): Pin => ({
  ...{ id, side: 'fp', request: request(probe, twin, fired) },
  expected: { confirmed: false, rejectCode: UNCONTROLLED, reason },
})

const VIEW = load(`/app/view/${INPUT}`)
const PLAIN = load('/app/view/plain')
const csp = (policy: string) => ({
  responseHeaders: {
    'content-type': 'text/html; charset=utf-8',
    'content-security-policy': policy,
  },
})

const PINS: readonly Pin[] = [
  tp('one input segment, one document', VIEW, PLAIN),
  tp(
    'noisy: an input segment inside a longer route with a query and unrelated header drift',
    load(`/app/view/${INPUT}/edit?tab=all`, {
      responseHeaders: { 'content-type': 'text/html; charset=utf-8', 'x-request-id': 'b2' },
    }),
    load('/app/view/plain/edit?tab=all', {
      responseHeaders: { 'content-type': 'text/html; charset=utf-8', 'x-request-id': 'a1' },
    }),
  ),
  fp('another route prefix', load(`/app/admin/${INPUT}`), load('/app/public/plain')),
  fp('another segment count', load(`/app/view/${INPUT}/extra`), PLAIN),
  fp('a second segment changed', load(`/app/view/${INPUT}/edit`), load('/app/view/plain/show')),
  fp('the query changed', load(`/app/view/${INPUT}?tab=all`), load('/app/view/plain?tab=one')),
  fp('the differing segment never held the nonce', load('/app/view/other'), PLAIN),
  fp('the twin segment is no plain word', VIEW, load('/app/view/%3Cb%3E')),
  fp('the twin segment is empty', VIEW, load('/app/view/')),
  fp('the twin segment is a dot segment', VIEW, load('/app/view/..')),
  fp('another static document', VIEW, load('/app/view/plain', { responseBody: '<p>about</p>' })),
  fp(
    'the server wrote the input into the page',
    load(`/app/view/${INPUT}`, { responseBody: `<main>${SINK_NONCE}</main>` }),
    load('/app/view/plain', { responseBody: '<main>plain</main>' }),
  ),
  fp(
    'the same bytes served as plain text',
    VIEW,
    load('/app/view/plain', { responseHeaders: { 'content-type': 'text/plain' } }),
  ),
  fp(
    'the same bytes under a stricter script policy',
    load(`/app/view/${INPUT}`, csp("script-src 'self' 'unsafe-inline'")),
    load('/app/view/plain', csp("script-src 'none'")),
  ),
  fp('the same bytes under another status', { ...VIEW, status: 404 }, PLAIN),
  fp(
    'a cut document',
    load(`/app/view/${INPUT}`, {
      responseHeaders: { 'content-type': 'text/html; charset=utf-8', 'x-kovo-truncated': '1' },
    }),
    PLAIN,
  ),
  fp('another method', VIEW, load('/app/view/plain', { method: 'POST' })),
  fp(
    'the twin segment still holds the nonce',
    VIEW,
    load(`/app/view/${SINK_NONCE}`),
    'clean_twin_load_carries_payload',
  ),
  fp('the plain value called the binding too', VIEW, PLAIN, 'clean_twin_fired', true),
]

/** The page rule alone, on the pin's own sealed ledger. */
function samePage(pin: Pin): boolean {
  assert.ok('ledger' in pin.request)
  const { exchanges } = buildEvidenceFactGraph({ exchanges: pin.request.ledger })
  const p = projectFactEvidence(exchanges, sealLiveEvidenceView)
  assert.ok(p)
  const [twin, probe] = p.facts.map(p.arm)
  assert.ok(twin && probe)
  return isPathInputTwin(p.view, probe, twin, SINK_NONCE)
}

describe('browser_sink: the clean twin of an input in one path segment', () => {
  for (const pin of PINS.filter(p => p.side === 'tp'))
    test(`TP twin: ${pin.id}`, () => {
      const r = kernel.evaluateCausalProof(pin.request)
      assert.equal(r.ok, true, JSON.stringify(r))
      assert.equal(samePage(pin), true)
    })

  for (const pin of PINS.filter(p => p.side === 'fp'))
    test(`FP ${pin.id}`, () => {
      const r = kernel.evaluateCausalProof(pin.request)
      assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
      if (r.ok || pin.expected.confirmed) return
      const { reason } = r.unsat as { readonly reason?: string }
      assert.deepEqual([r.rejectCode, reason], [pin.expected.rejectCode, pin.expected.reason])
      // The method is the caller's to bind, and a twin that called the binding may still be the same page.
      if (reason === OFF_PAGE && pin.id !== 'another method') assert.equal(samePage(pin), false)
    })

  test('the persisted corpus pins are exactly the in-code pins', () => {
    const corpus = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
    ) as { readonly causalSealerPins: readonly unknown[] }
    assert.deepEqual(corpus.causalSealerPins, JSON.parse(JSON.stringify(PINS)))
  })
})
