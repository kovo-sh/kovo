/**
 * @kernel KERNEL-AUDIT-WIDE W0-A2: the stored-sink effect and the message-delivery gate read a request or frame plane
 * through the one decoder in `core/http/sink-nonce-plane.ts`, each naming its own decoding.
 *
 *  - The stored sink refuses a `%XX` byte that is not UTF-8 (the plane may carry anything), and still reads every codec
 *    alone beside the combined pass: a JS introducer before the nonce hides it from the combined pass only.
 *  - The message gate reads one strict `decodeURIComponent`: any malformed escape, a bare `%` included, refuses. It never
 *    decodes twice, so an ordinary `100%25` stays readable.
 *
 * The persisted cases `r305-w4a-sink-nonce-plane-unify-fp` / `-tp` carry exactly these requests (`causalSealerPins`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { sinkNoncePlaneMayCarry, sinkNonceTexts } from '../src/server/core/http/sink-nonce-plane.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'
import {
  MESSAGE_TARGET,
  messageRequest,
  probeReceiptWith,
} from './helpers/browser-message-custody.ts'
import { browserSinkCustody, SINK_NONCE, withSidPersona } from './helpers/browser-sink-custody.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const PAGE = '/notes/n-1'
/** A host sink nonce whose first character is a JS single-escape letter (`\t` reads TAB). */
const ESCAPE_NONCE = 't3kSinkN0nce_7fQ2xLmZ9aB'
const percentAt = (t: string, i: number): string =>
  `${t.slice(0, i)}%${t.charCodeAt(i).toString(16)}${t.slice(i + 1)}`
const htmlRefAt = (t: string, i: number): string =>
  `${t.slice(0, i)}&#${t.charCodeAt(i)};${t.slice(i + 1)}`

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
const VIEW = withSidPersona({
  method: 'GET',
  pathAndQuery: PAGE,
  requestHeaders: { cookie: 'sid=viewer' },
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><html><body><main>note</main></body></html>',
})
const view = (headers: Readonly<Record<string, string>> = {}): Raw => ({
  ...VIEW,
  requestHeaders: { ...VIEW.requestHeaders, ...headers },
})
const write = (sid: string, pathAndQuery: string, requestBody: string): Raw => ({
  ...withSidPersona({ requestHeaders: { cookie: `sid=${sid}` } }),
  method: 'POST',
  pathAndQuery,
  requestHeaders: { cookie: `sid=${sid}`, 'content-type': 'application/json' },
  requestBody,
  status: 201,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"id":"c-1"}',
})

/**
 * A low writer's stored comment executes in the viewer's page, beside one admin banner write whose raw JSON spells
 * `banner`. The admin only ever adds unrelated markup or plants the nonce (the veto); the boundary crossed is writer to
 * viewer.
 */
function stored(
  banner: string,
  twinHeaders: Readonly<Record<string, string>> = {},
): CausalProofRequest {
  const rows: readonly (readonly [string, Raw])[] = [
    ['twin-load', view(twinHeaders)],
    ['admin-write', write('admin', `${PAGE}/banner`, `{"body":"${banner}"}`)],
    ['write-load', write('writer', `${PAGE}/comments`, JSON.stringify({ body: ESCAPE_NONCE }))],
    ['view-load', view()],
  ]
  const base = browserSinkCustody(ORIGIN, PAGE, { frameLoad: 'view-load', twinLoad: 'twin-load' })
  return {
    family: 'browser_exec',
    delivery: 'authorized_stored_write',
    ledger: rows.map(([exchangeId, raw], i) => ({
      origin: ORIGIN,
      ...raw,
      exchangeId,
      seq: i + 1,
    })),
    write: 'write-load',
    probe: 'view-load',
    controlTwin: 'twin-load',
    sinkCustody: {
      ...base,
      mint: { nonce: ESCAPE_NONCE, mintedByHost: true },
      probe: {
        ...base.probe,
        witnesses: base.probe.witnesses.map(w => ({ ...w, nonce: ESCAPE_NONCE })),
      },
    },
    premises: [],
  }
}
/** A cross-site message delivery whose receiving frame sat at `/widget` + `suffix` under `windowName`. */
const message = (suffix: string, windowName = ''): CausalProofRequest =>
  messageRequest({
    message: probeReceiptWith({ receiverUrl: `${MESSAGE_TARGET}/widget${suffix}`, windowName }),
  })

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected:
    | { readonly confirmed: true }
    | { readonly confirmed: false; readonly rejectCode: CausalRejectCode; readonly reason: string }
}
const tp = (id: string, request: CausalProofRequest): Pin => ({
  id,
  side: 'tp',
  request,
  expected: { confirmed: true },
})
const fp = (
  id: string,
  request: CausalProofRequest,
  rejectCode: CausalRejectCode = 'causal_effect_unwitnessed',
  reason = 'sink_nonce_delivered_off_probe',
): Pin => ({ id, side: 'fp', request, expected: { confirmed: false, rejectCode, reason } })

const TP_PINS: readonly Pin[] = [
  tp('w4a2-stored-unrelated-escapes-tp', stored('\\tab caf%C3%A9 &amp; 50% off')),
  tp('w4a2-message-readable-percent-planes-tp', message('?q=caf%C3%A9+100%25', 'a \\x &amp; b')),
]
const FP_PINS: readonly Pin[] = [
  ...TP_PINS,
  fp('w4a2-stored-malformed-percent-fp', stored('caf%E9')),
  fp('w4a2-stored-cut-utf8-run-fp', stored('a%e2%82b')),
  fp(
    'w4a2-stored-twin-load-malformed-percent-fp',
    stored('banner', { referer: `${ORIGIN}/caf%E9` }),
    'causal_boundary_uncontrolled',
    'clean_twin_load_carries_payload',
  ),
  fp('w4a2-stored-js-prefix-html-only-fp', stored(`\\${htmlRefAt(ESCAPE_NONCE, 5)}`)),
  fp('w4a2-stored-js-prefix-percent-only-fp', stored(`\\${percentAt(ESCAPE_NONCE, 5)}`)),
  fp('w4a2-message-url-percent-nonce-fp', message(`#${percentAt(SINK_NONCE, 4)}`)),
  fp('w4a2-message-url-malformed-percent-fp', message('?q=caf%E9')),
  fp('w4a2-message-url-bare-percent-fp', message('?q=50%')),
  fp('w4a2-message-window-name-legacy-unescape-fp', message('', '%u0070')),
]

function check(pin: Pin): void {
  const r = kernel.evaluateCausalProof(pin.request)
  assert.equal(r.ok, pin.expected.confirmed, `${pin.id}: ${JSON.stringify(r)}`)
  if (r.ok || pin.expected.confirmed) return
  assert.equal(r.rejectCode, pin.expected.rejectCode, pin.id)
  const u = r.unsat as { readonly reason?: string; readonly code?: string }
  assert.equal(u.reason ?? u.code, pin.expected.reason, pin.id)
}

describe('W0-A2 sink nonce decoding on the one shared plane reader', () => {
  for (const pin of FP_PINS) it(`${pin.side} ${pin.id}`, () => check(pin))

  for (const [caseId, side, pins] of [
    ['r305-w4a-sink-nonce-plane-unify-fp', 'fp', FP_PINS],
    ['r305-w4a-sink-nonce-plane-unify-tp', 'tp', TP_PINS],
  ] as const)
    it(`${caseId} persists exactly these requests`, () => {
      const url = new URL(`./parity/corpus/${caseId}.json`, import.meta.url)
      const c = JSON.parse(readFileSync(url, 'utf8')) as {
        readonly side: string
        readonly expected: { readonly confirmed: boolean }
        readonly causalSealerPins: readonly Pin[]
      }
      assert.equal(c.side, side)
      assert.equal(c.expected.confirmed, side === 'tp')
      assert.deepEqual(c.causalSealerPins, JSON.parse(JSON.stringify(pins)))
      for (const pin of c.causalSealerPins) check(pin)
    })
})

describe('sinkNonceTexts: each decoding refuses or reads a malformed escape as it says', () => {
  const closure = (raw: string, nonUtf8Percent: 'skip_byte' | 'refuse') =>
    sinkNonceTexts(raw, { kind: 'render_closure', nonUtf8Percent })

  it('a refusing closure never reads past a byte that is not UTF-8, at any nesting', () => {
    for (const raw of ['%ff', 'a%e2%82b', '%25ff', '\\x25ff', '&#37;ff', `%41%c3${SINK_NONCE}`])
      assert.equal(closure(raw, 'refuse'), null, raw)
  })
  it('a refusing closure keeps a bare `%` literal and equals the lenient one on well-formed text', () => {
    for (const raw of ['50% off', 'caf%C3%A9 &amp; \\u0041', '%u0041%zz', '%F0%9F%98%80'])
      assert.deepEqual(closure(raw, 'refuse'), closure(raw, 'skip_byte'), raw)
  })
  it('the lenient closure behind `sinkNoncePlaneMayCarry` still reads past it', () => {
    assert.equal(sinkNoncePlaneMayCarry('/caf%E9', SINK_NONCE), false)
    assert.equal(sinkNoncePlaneMayCarry(`/caf%E9?q=${percentAt(SINK_NONCE, 4)}`, SINK_NONCE), true)
  })
  it('`uri_component` decodes once and refuses every malformed escape', () => {
    const uri = (raw: string) => sinkNonceTexts(raw, { kind: 'uri_component' })
    for (const raw of ['%', '50% off', '%zz', '%u0041', '%ff', '%e2%82'])
      assert.equal(uri(raw), null, raw)
    assert.deepEqual(uri('100%2525'), ['100%2525', '100%25'])
    assert.deepEqual(uri('&#65;\\x41'), ['&#65;\\x41', '&#65;\\x41'])
  })
})
