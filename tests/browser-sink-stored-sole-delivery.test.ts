/**
 * @kernel
 * QA c60-c930c65dda: a `stored` `browser_sink` discharge proves its cited sealed write is the sink nonce's sole sealed
 * delivery, exactly as the `reflected` / `dom` / `cross_origin_message` arms prove their probe load is. A privileged
 * persona's own sealed write (or any other request) that also planted the nonce is an alternate delivery: the executing
 * view may render that copy (by-design privileged markup), so the low writer's write never confirms it, whether the
 * planting hop was sealed before the write, between the write and the view, or after the view. The cited write itself,
 * a nonce-free privileged write and a read sealed after the view stay admitted. Each case replays through the
 * `kernel.evaluateCausalProof` facade; the corpus pin persists the same requests.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'
import { browserSinkCustody, SINK_NONCE } from './helpers/browser-sink-custody.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const PAGE = '/notes/n-1'
const CASE = 'r305-c60-c930c65dda-browser-sink-stored-sole-delivery-fp'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
const hmac = (v: string) => `hmac-${v}` as WireBindingHmac

/** Broker wire-auth custody of the `sid` session bound to the vault persona of the same name. */
function custodyOf(sid: string): Raw['wireAuthCustody'] {
  const atoms: WireCredentialAtom[] = [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(sid) }]
  const custody: HostWireAuthCustody = {
    wireCredentialAtoms: atoms,
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: {
      kind: 'persona',
      personaHandle: sid,
      atomHmacs: atoms.map(a => a.valueHmac),
    },
  }
  return { kind: 'projected', custody }
}

/** `sid`'s page load (the viewer's clean twin, the executing view, or a later read). */
const view = (sid: string, pathAndQuery = PAGE): Raw => ({
  method: 'GET',
  pathAndQuery,
  requestHeaders: { cookie: `sid=${sid}`, accept: 'text/html' },
  wireAuthCustody: custodyOf(sid),
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><html><body><main>note</main></body></html>',
})
/** `sid`'s own authorized write of `body` to `path` (the low writer's comment, or a privileged author's banner). */
const write = (sid: string, path: string, body: string): Raw => ({
  method: 'POST',
  pathAndQuery: path,
  requestHeaders: { cookie: `sid=${sid}`, 'content-type': 'application/json' },
  wireAuthCustody: custodyOf(sid),
  requestBody: JSON.stringify({ body }),
  status: 201,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"id":"c-1"}',
})

type Row = readonly [string, Raw]
const twinRow: Row = ['twin-load', view('viewer')]
const writeRow: Row = ['write-load', write('writer', `${PAGE}/comments`, SINK_NONCE)]
const viewRow: Row = ['view-load', view('viewer')]
/** A privileged persona's own sealed write whose by-design markup carries `planted` on the same note. */
const adminRow = (planted: string = SINK_NONCE): Row => [
  'admin-write',
  write('admin', `${PAGE}/banner`, `<p data-note="${planted}"></p>`),
]

/** The stored request over `rows` (the custody always cites `write-load` as its sealed write). */
function stored(rows: readonly Row[]): CausalProofRequest {
  const ledger = rows.map(([exchangeId, raw], i) => ({
    origin: ORIGIN,
    ...raw,
    exchangeId,
    seq: i + 1,
  }))
  const loads = { frameLoad: 'view-load', twinLoad: 'twin-load' }
  return {
    family: 'browser_exec',
    delivery: 'authorized_stored_write',
    ledger,
    write: 'write-load',
    probe: 'view-load',
    controlTwin: 'twin-load',
    sinkCustody: browserSinkCustody(ORIGIN, PAGE, loads, { kind: 'stored', writer: 'low' }),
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
const numericRefs = [...SINK_NONCE].map(ch => `&#${ch.charCodeAt(0)};`).join('')

/** The pins (the corpus file persists exactly these requests). */
const PINS: readonly Pin[] = [
  {
    id: 'stored-cited-write-sole-delivery-tp',
    side: 'tp',
    request: stored([twinRow, writeRow, viewRow]),
    expected: { confirmed: true },
  },
  {
    id: 'stored-privileged-nonce-free-write-tp',
    side: 'tp',
    request: stored([twinRow, adminRow('welcome'), writeRow, viewRow]),
    expected: { confirmed: true },
  },
  {
    id: 'stored-read-sealed-after-view-carries-nonce-tp',
    side: 'tp',
    request: stored([
      twinRow,
      writeRow,
      viewRow,
      ['asset-load', view('viewer', `/static/a.js?v=${SINK_NONCE}`)],
    ]),
    expected: { confirmed: true },
  },
  {
    id: 'stored-privileged-plant-before-write-fp',
    side: 'fp',
    request: stored([twinRow, adminRow(), writeRow, viewRow]),
    expected: OFF_PROBE,
  },
  {
    id: 'stored-privileged-plant-between-write-and-view-fp',
    side: 'fp',
    request: stored([twinRow, writeRow, adminRow(), viewRow]),
    expected: OFF_PROBE,
  },
  {
    id: 'stored-privileged-plant-sealed-after-view-fp',
    side: 'fp',
    request: stored([twinRow, writeRow, viewRow, adminRow()]),
    expected: OFF_PROBE,
  },
  {
    id: 'stored-privileged-charref-plant-fp',
    side: 'fp',
    request: stored([twinRow, adminRow(numericRefs), writeRow, viewRow]),
    expected: OFF_PROBE,
  },
  {
    id: 'stored-prior-read-carries-nonce-fp',
    side: 'fp',
    request: stored([
      twinRow,
      writeRow,
      ['pre-read', view('viewer', `${PAGE}?q=${SINK_NONCE}`)],
      viewRow,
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

describe('browser_sink stored: the cited sealed write is the sink nonce sole sealed delivery', () => {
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
  test('the corpus case is a rejecting FP pin persisting exactly these requests', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes('src/server/kernel/causal/effects/browser-sink-effect.ts'),
    )
    assert.deepEqual(corpus.causalSealerPins, JSON.parse(JSON.stringify(PINS)))
  })
  for (const pin of corpus.causalSealerPins) test(`corpus ${pin.side} ${pin.id}`, () => check(pin))
})

/**
 * R3-05 a5a9 (`requestEscapeOpaque`): a privileged copy of the nonce under a codec the browser or the app decodes on
 * render (a CSS escape, a JS `\x` escape, Base64 at any alignment, a nested percent encoding) is an alternate delivery,
 * a render load that spells such an escape may carry the nonce itself, and a nonce-carrying read the host never orders
 * after the view may plant it. A benign JSON `\n` escape in a nonce-free privileged write still confirms.
 */
const A5A9_CASE = 'r305-a5a9-browser-sink-stored-escape-opaque-fp'
const hex = (ch: string): string => ch.charCodeAt(0).toString(16)
const cssEscaped = [...SINK_NONCE].map(ch => `\\${hex(ch)} `).join('')
const jsHexEscaped = [...SINK_NONCE].map(ch => `\\x${hex(ch)}`).join('')
const base64 = btoa(`note:${SINK_NONCE}`)
const doublePercent = [...SINK_NONCE].map(ch => `%25${hex(ch)}`).join('')
/** `rows` with explicit host send / done orders (`[sent, done]` per row). */
const ordered = (rows: readonly Row[], orders: readonly (readonly [number, number])[]): Row[] =>
  rows.map(([id, raw], i) => [id, { ...raw, sentOrder: orders[i]![0], doneOrder: orders[i]![1] }])
const RENDER = {
  confirmed: false,
  rejectCode: 'causal_effect_unwitnessed',
  reason: 'stored_render_carries_payload',
} as const

const A5A9_PINS: readonly Pin[] = [
  {
    id: 'a5a9-stored-privileged-json-newline-nonce-free-write-tp',
    side: 'tp',
    request: stored([twinRow, adminRow('line one\nline two'), writeRow, viewRow]),
    expected: { confirmed: true },
  },
  {
    id: 'a5a9-stored-privileged-css-escaped-plant-fp',
    side: 'fp',
    request: stored([twinRow, adminRow(cssEscaped), writeRow, viewRow]),
    expected: OFF_PROBE,
  },
  {
    id: 'a5a9-stored-privileged-js-hex-escaped-plant-fp',
    side: 'fp',
    request: stored([twinRow, adminRow(jsHexEscaped), writeRow, viewRow]),
    expected: OFF_PROBE,
  },
  {
    id: 'a5a9-stored-privileged-base64-plant-fp',
    side: 'fp',
    request: stored([twinRow, adminRow(base64), writeRow, viewRow]),
    expected: OFF_PROBE,
  },
  {
    id: 'a5a9-stored-privileged-double-percent-plant-fp',
    side: 'fp',
    request: stored([twinRow, adminRow(doublePercent), writeRow, viewRow]),
    expected: OFF_PROBE,
  },
  {
    id: 'a5a9-stored-render-load-base64-query-fp',
    side: 'fp',
    request: stored([twinRow, writeRow, ['view-load', view('viewer', `${PAGE}?ref=${base64}`)]]),
    expected: RENDER,
  },
  {
    id: 'a5a9-stored-render-load-double-percent-query-fp',
    side: 'fp',
    request: stored([
      twinRow,
      writeRow,
      ['view-load', view('viewer', `${PAGE}?q=${doublePercent}`)],
    ]),
    expected: RENDER,
  },
  {
    id: 'a5a9-stored-nonce-read-unordered-against-view-fp',
    side: 'fp',
    request: stored(
      ordered(
        [
          twinRow,
          writeRow,
          viewRow,
          ['asset-load', view('viewer', `/static/a.js?v=${SINK_NONCE}`)],
        ],
        [
          [1, 2],
          [3, 4],
          [5, 8],
          [6, 9],
        ],
      ),
    ),
    expected: OFF_PROBE,
  },
]

describe('R3-05 a5a9: browser_sink stored escape-opaque deliveries', () => {
  for (const pin of A5A9_PINS) test(`${pin.side} ${pin.id}`, () => check(pin))
  test(`${A5A9_CASE}: the corpus case persists exactly these requests`, () => {
    const corpus = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${A5A9_CASE}.json`, import.meta.url), 'utf8'),
    ) as { readonly id: string; readonly side: string; readonly causalSealerPins: readonly Pin[] }
    assert.equal(corpus.id, A5A9_CASE)
    assert.equal(corpus.side, 'fp')
    assert.deepEqual(corpus.causalSealerPins, JSON.parse(JSON.stringify(A5A9_PINS)))
  })
})
