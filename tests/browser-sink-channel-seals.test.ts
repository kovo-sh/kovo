/**
 * @kernel
 * R3-05 D17 M1: two ways a sink nonce could reach the viewer's page without the cited stored write being what ran.
 *  - Another request whose header plane has no single reading (never recorded, partly recorded, or one name sent twice)
 *    may have carried the nonce, so the write is not its sole delivery.
 *  - A URL the viewer's page committed, or the executing frame's own URL, may spell the nonce in any encoding. A fragment
 *    never reaches the wire, so no sealed request shows it.
 * Ordinary noise beside the same boundary (recorded and recorded-empty header planes, encoded routes and fragments that
 * spell something else) still confirms, and a DOM execution may ride the fragment. Each case replays through the
 * `kernel.evaluateCausalProof` facade; the corpus pin persists the same requests.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  BrowserNavigation,
  BrowserSinkCustody,
} from '../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { browserSinkCustody, SINK_NONCE, withSidPersona } from './helpers/browser-sink-custody.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const PAGE = '/notes/n-1'
const CASE = 'r305-d17-m1-channel-seals-fp'

type Row = Omit<RawFactExchangeInput, 'seq'>

const view = (exchangeId: string): Row =>
  withSidPersona({
    exchangeId,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: PAGE,
    requestHeaders: { cookie: 'sid=viewer' },
    status: 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: '<!doctype html><html><body><main>note</main></body></html>',
  })
const post = (exchangeId: string, sid: string, path: string, body: string): Row =>
  withSidPersona({
    exchangeId,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: path,
    requestHeaders: { cookie: `sid=${sid}`, 'content-type': 'application/json' },
    requestBody: JSON.stringify({ body }),
    status: 201,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":"c-1"}',
  })

const TWIN = view('twin-load')
const WRITE = post('write-load', 'writer', `${PAGE}/comments`, SINK_NONCE)
const VIEW = view('view-load')
/** A privileged author's own save between the clean twin and the cited write; its recorded planes never spell the nonce. */
const ADMIN = post('admin-save', 'admin', `${PAGE}/banner`, 'Office closed on Friday')

const LOADS = { frameLoad: 'view-load', twinLoad: 'twin-load' }
const CUSTODY = browserSinkCustody(ORIGIN, PAGE, LOADS)
const ledgerOf = (rows: readonly Row[]) => rows.map((r, i) => ({ ...r, seq: i + 1 }))

function stored(rows: readonly Row[], sinkCustody: BrowserSinkCustody = CUSTODY) {
  return {
    family: 'browser_exec',
    delivery: 'authorized_stored_write',
    ledger: ledgerOf(rows),
    write: 'write-load',
    probe: 'view-load',
    controlTwin: 'twin-load',
    sinkCustody,
    premises: [],
  } as const satisfies CausalProofRequest
}
/** The confirming ledger with the privileged save's header plane replaced. */
const besideAdmin = (requestHeaders: unknown): CausalProofRequest =>
  stored([TWIN, { ...ADMIN, requestHeaders: requestHeaders as Row['requestHeaders'] }, WRITE, VIEW])

const probed = (over: Partial<BrowserNavigation>, custody = CUSTODY): BrowserSinkCustody => ({
  ...custody,
  probe: { ...custody.probe, ...over },
})
const framed = (frameUrl: string, custody = CUSTODY): BrowserSinkCustody =>
  probed(
    { executingContexts: { tuples: [{ frameUrl, runtimeOrigin: ORIGIN }], omitted: 0 } },
    custody,
  )
const viewed = (custody: BrowserSinkCustody): CausalProofRequest =>
  stored([TWIN, WRITE, VIEW], custody)

const URL_OF_PAGE = `${ORIGIN}${PAGE}`
/** The nonce with its first character percent-encoded. */
const ENCODED = `%${SINK_NONCE.charCodeAt(0).toString(16)}${SINK_NONCE.slice(1)}`
const BASE64 = Buffer.from(`<b>${SINK_NONCE}</b>`).toString('base64')

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: {
    readonly confirmed: boolean
    readonly rejectCode?: string
    readonly reason?: string
  }
}
const tp = (id: string, request: CausalProofRequest): Pin => ({
  id: `d17-m1-${id}-tp`,
  side: 'tp',
  request,
  expected: { confirmed: true },
})
const fp = (
  id: string,
  request: CausalProofRequest,
  reason: string,
  rejectCode = 'causal_effect_unwitnessed',
): Pin => ({
  id: `d17-m1-${id}-fp`,
  side: 'fp',
  request,
  expected: { confirmed: false, rejectCode, reason },
})
const OFF_PROBE = 'sink_nonce_delivered_off_probe'
const RENDER = 'stored_render_carries_payload'

/** The pins (the corpus file persists exactly these requests). */
const PINS: readonly Pin[] = [
  tp(
    'off-probe-noisy-recorded-headers',
    besideAdmin({
      ...ADMIN.requestHeaders,
      referer: `${URL_OF_PAGE}?q=caf%C3%A9&note=100%`,
      'x-trace': 'a\\u0041&amp;b',
    }),
  ),
  tp('off-probe-recorded-empty-headers', besideAdmin({})),
  tp(
    'noisy-urls',
    viewed(
      probed(
        { committedUrls: [`${ORIGIN}/login?next=%2Fnotes%2Fn-1`, `${URL_OF_PAGE}#caf%E9=100%`] },
        framed(
          `${URL_OF_PAGE}?tab=all#%74ab=comments&ref=${Buffer.from('comments').toString('base64')}`,
        ),
      ),
    ),
  ),
  tp('dom-fragment-delivery', {
    family: 'browser_exec',
    delivery: 'direct_navigation',
    ledger: ledgerOf([TWIN, VIEW]),
    probe: 'view-load',
    controlTwin: 'twin-load',
    sinkCustody: probed(
      { committedUrls: [`${URL_OF_PAGE}#${ENCODED}`] },
      framed(`${URL_OF_PAGE}#${ENCODED}`, browserSinkCustody(ORIGIN, PAGE, LOADS, { kind: 'dom' })),
    ),
    premises: [],
  }),
  fp('off-probe-headers-unrecorded', besideAdmin(null), OFF_PROBE),
  fp(
    'off-probe-headers-partly-recorded',
    besideAdmin({ ...ADMIN.requestHeaders, 'x-banner': null }),
    OFF_PROBE,
  ),
  fp(
    'off-probe-repeated-header',
    besideAdmin({ ...ADMIN.requestHeaders, 'X-Banner': 'one', 'x-banner': 'two' }),
    // The ledger's own seal refuses a repeated name before the effect runs.
    'ledger_unsealed',
    'causal_spec_malformed',
  ),
  fp('frame-url-encoded-fragment', viewed(framed(`${URL_OF_PAGE}#${ENCODED}`)), RENDER),
  fp('frame-url-base64-fragment', viewed(framed(`${URL_OF_PAGE}#html=${BASE64}`)), RENDER),
  fp(
    'committed-url-encoded-fragment',
    viewed(probed({ committedUrls: [URL_OF_PAGE, `${URL_OF_PAGE}#${ENCODED}`] })),
    RENDER,
  ),
  fp(
    'committed-url-before-redirect',
    viewed(probed({ committedUrls: [`${ORIGIN}/open#${ENCODED}`, URL_OF_PAGE] })),
    RENDER,
  ),
  fp(
    'committed-urls-malformed',
    viewed(probed({ committedUrls: [null] as unknown as readonly string[] })),
    'sink_custody_malformed',
  ),
]

function check(pin: Pin): void {
  const r = kernel.evaluateCausalProof(pin.request)
  assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
  if (r.ok) return
  const u = r.unsat as { readonly reason?: string; readonly code?: string }
  assert.deepEqual(
    { rejectCode: r.rejectCode, reason: u.reason ?? u.code },
    { rejectCode: pin.expected.rejectCode, reason: pin.expected.reason },
  )
}

describe('browser_sink stored: no unread header plane and no page URL may have delivered the nonce', () => {
  for (const pin of PINS)
    if (pin.side === 'tp') test(`TP twin: ${pin.id}`, () => check(pin))
    else test(`FP ${pin.id}`, () => check(pin))
})

test(`R3-05: ${CASE} is a rejecting FP corpus case persisting exactly these requests`, () => {
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly causalSealerPins: readonly Pin[]
  }
  assert.equal(corpus.id, CASE)
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  assert.deepEqual(corpus.causalSealerPins, JSON.parse(JSON.stringify(PINS)))
})
