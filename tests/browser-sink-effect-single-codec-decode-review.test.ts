/**
 * @kernel R3-05 review of P0 kernel-r305-stage2-cf10-kern-f6e41fd528f1-p0-a748735136 (`browser-sink-effect.ts`
 * `decodedLayers`): the decode closure must cover the percent-only decoder too, not only the HTML-only one the fix
 * names. A JS escape introducer before a nonce whose first character is a single-escape letter, with a later
 * character spelled as a `%XX` run, is consumed on every combined layer while a URL decode alone still spells the
 * nonce; the closure must keep vetoing it on a privileged write, a request header plane, the render load and the
 * clean-twin load. Rejecting FP corpus pin: `r305-rv-browser-sink-escape-prefix-percent-only-fp`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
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
import { browserSinkCustody } from './helpers/browser-sink-custody.ts'

const CASE_ID = 'r305-rv-browser-sink-escape-prefix-percent-only-fp'
/** A default-tier host sink nonce whose first character is a JS single-escape letter (`\t` reads TAB). */
const NONCE = 't3kSinkN0nce_7fQ2xLmZ9aB'
/** `\` + the nonce, its sixth character percent-encoded (`%6E` reads `n`): only the percent-only decode spells it. */
const PLANT = `\\${NONCE.slice(0, 5)}%${NONCE.charCodeAt(5).toString(16).toUpperCase()}${NONCE.slice(6)}`

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const PAGE = '/notes/n-1'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
const hmac = (v: string) => `hmac-${v}` as WireBindingHmac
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
const view = (sid: string, pathAndQuery = PAGE): Raw => ({
  method: 'GET',
  pathAndQuery,
  requestHeaders: { cookie: `sid=${sid}`, accept: 'text/html' },
  wireAuthCustody: custodyOf(sid),
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><html><body><main>note</main></body></html>',
})
const write = (sid: string, path: string, contentType: string, requestBody: string): Raw => ({
  method: 'POST',
  pathAndQuery: path,
  requestHeaders: { cookie: `sid=${sid}`, 'content-type': contentType },
  wireAuthCustody: custodyOf(sid),
  requestBody,
  status: 201,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"id":"c-1"}',
})
type Row = readonly [string, Raw]
const twinRow: Row = ['twin-load', view('viewer')]
const writeRow: Row = [
  'write-load',
  write('writer', `${PAGE}/comments`, 'application/json', JSON.stringify({ body: NONCE })),
]
const viewRow: Row = ['view-load', view('viewer')]
/** The privileged author's banner write, its raw JSON body spelling `planted` inside an attribute. */
const adminJson = (planted: string): Row => [
  'admin-write',
  write(
    'admin',
    `${PAGE}/banner`,
    'application/json',
    `{"body":"<p data-note=\\"${planted}\\"></p>"}`,
  ),
]
/** The privileged author's banner write as a form body (`planted` percent-encoded once). */
const adminForm = (planted: string): Row => [
  'admin-write',
  write(
    'admin',
    `${PAGE}/banner`,
    'application/x-www-form-urlencoded',
    `body=${encodeURIComponent(planted)}`,
  ),
]

function stored(rows: readonly Row[]): CausalProofRequest {
  const ledger = rows.map(([exchangeId, raw], i) => ({
    origin: ORIGIN,
    ...raw,
    exchangeId,
    seq: i + 1,
  }))
  const base = browserSinkCustody(ORIGIN, PAGE, { frameLoad: 'view-load', twinLoad: 'twin-load' })
  const sinkCustody = {
    ...base,
    mint: { nonce: NONCE, mintedByHost: true },
    probe: { ...base.probe, witnesses: base.probe.witnesses.map(w => ({ ...w, nonce: NONCE })) },
  }
  return {
    family: 'browser_exec',
    delivery: 'authorized_stored_write',
    ledger,
    write: 'write-load',
    probe: 'view-load',
    controlTwin: 'twin-load',
    sinkCustody,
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
const miss = (rejectCode: CausalRejectCode, reason: string) =>
  ({ confirmed: false, rejectCode, reason }) as const
const OFF_PROBE = miss('causal_effect_unwitnessed', 'sink_nonce_delivered_off_probe')

const PINS: readonly Pin[] = [
  {
    id: 'rv-a748735136-privileged-unrelated-escapes-percent-write-tp',
    side: 'tp',
    request: stored([
      twinRow,
      adminJson('\\tab \\n caf%C3%A9 \\t3kS %6Eote 50% off'),
      writeRow,
      viewRow,
    ]),
    expected: { confirmed: true },
  },
  {
    id: 'rv-a748735136-privileged-js-escape-prefix-percent-plant-fp',
    side: 'fp',
    request: stored([twinRow, adminJson(PLANT), writeRow, viewRow]),
    expected: OFF_PROBE,
  },
  {
    id: 'rv-a748735136-privileged-header-js-escape-prefix-percent-plant-fp',
    side: 'fp',
    request: stored([
      twinRow,
      [
        'admin-write',
        {
          ...write('admin', `${PAGE}/banner`, 'application/json', '{"body":"<p>banner</p>"}'),
          requestHeaders: {
            cookie: 'sid=admin',
            'content-type': 'application/json',
            'x-banner-note': PLANT,
          },
        },
      ],
      writeRow,
      viewRow,
    ]),
    expected: OFF_PROBE,
  },
  {
    id: 'rv-a748735136-render-load-js-escape-prefix-percent-query-fp',
    side: 'fp',
    request: stored([
      twinRow,
      writeRow,
      ['view-load', view('viewer', `${PAGE}?q=${encodeURIComponent(PLANT)}`)],
    ]),
    expected: miss('causal_effect_unwitnessed', 'stored_render_carries_payload'),
  },
  {
    id: 'rv-a748735136-twin-load-js-escape-prefix-percent-query-fp',
    side: 'fp',
    request: stored([
      ['twin-load', view('viewer', `${PAGE}?q=${encodeURIComponent(PLANT)}`)],
      writeRow,
      viewRow,
    ]),
    expected: miss('causal_boundary_uncontrolled', 'clean_twin_load_carries_payload'),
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

describe('browser sink requestMayCarry review: percent-only decode under a JS escape prefix', () => {
  for (const pin of PINS) it(`${pin.side} ${pin.id}`, () => check(pin))

  it('FP corpus pin: the case persists exactly these requests and replays them', () => {
    const pin = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
    ) as { side: string; expected: { confirmed: boolean }; causalSealerPins: Pin[] }
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    assert.deepEqual(pin.causalSealerPins, JSON.parse(JSON.stringify(PINS)))
    for (const p of pin.causalSealerPins) check(p)
  })
})
