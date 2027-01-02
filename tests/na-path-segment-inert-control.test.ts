/**
 * Rung-1 (<5s) pins of the B4 reflected inert-mint control when the minted nonce rides a URL PATH segment
 * (`/view/<variant>`): the control's own landing path carries the inert mint where the probe's carried the nonce, which
 * is the same page. Any redirect to another path or origin still fails closed as `document_off_page` (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  inertControlReject,
  observedLiveRecordOf,
  reflectedInertControlOf,
  sweptRecordOf,
  type InertControlBrowser,
  type ReflectedInertControl,
} from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import type { SweptRender } from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import { sealedLoad } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { newState } from './helpers/live-witness-round.ts'
import { openTestWriteSeal } from './helpers/prove-browser-custody.ts'

const ORIGIN = 'http://127.0.0.1:9'
const NONCE = 'nZ3_k-Q8wR5tYx1LmP7vBc2DfG9hJ4sA'
const variantOf = (value: string): string =>
  encodeURIComponent(`<script>__kovoAttestExecution("${value}")</script>`)

/** Where the server lands a requested URL. */
type Landing = (requested: URL) => string
const stays: Landing = u => u.href

function attestationOf(finalUrl: string, callbackCount: number): SweptRender['attestation'] {
  const callbacks = Array.from({ length: callbackCount }, () => ({
    frameUrl: finalUrl,
    runtimeOrigin: ORIGIN,
    attestedAtMs: 2,
    channel: 'isolated_binding' as const,
  }))
  return {
    hydration: QUIESCED_HYDRATION,
    renderedMarkupCarriesNonce: callbackCount > 0,
    renderedMarkupTruncated: false,
    callback:
      callbackCount > 0 ? { frameOrigin: ORIGIN, attestedAtMs: 2, frameUrl: finalUrl } : null,
    callbackCount,
    callbacks,
    documentLoad: sealedLoad(finalUrl, 'doc-1'),
    rejectedAttempts: 0,
    shortAlias: { status: 'unattached' },
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
  }
}

/** The recorded visit of `url` the server landed on `finalUrl`. */
function recordOf(url: string, finalUrl: string, callbackCount: number) {
  const documentLoad = { finalUrl, status: 200 }
  const render: SweptRender = {
    ...{ persona: 'bob', url, documentLoad, startedAtMs: 1, endedAtMs: 3, subresources: null },
    ...{ attestationNonce: NONCE, finalPageUrl: finalUrl, priorExchangeCount: 0 },
    attestation: attestationOf(finalUrl, callbackCount),
  }
  return sweptRecordOf(newState(), render, 'probe')
}

function browserOf(landing: Landing, callbackCount = 0, status = 200) {
  const visited: string[] = []
  const browser: InertControlBrowser = {
    kind: 'bound',
    port: {
      visit: async ({ url }) => {
        visited.push(url)
        const finalUrl = landing(new URL(url))
        return {
          ...{ kind: 'loaded', hydration: QUIESCED_HYDRATION, wire: [], finalUrl },
          ...{
            documentLoad: { finalUrl, status },
            startedAtMs: 4,
            endedAtMs: 5,
            subresources: null,
          },
          attestation: attestationOf(finalUrl, callbackCount),
        }
      },
    },
    budget: { remainingMs: () => 30_000 },
    log: undefined,
    openWriteSeal: openTestWriteSeal,
    emitCounter: () => undefined,
  }
  return { browser, visited }
}

const PROBE_URL = `${ORIGIN}/view/${variantOf(NONCE)}`
const probe = recordOf(PROBE_URL, PROBE_URL, 1)

/** Silent, on the settled render of the one URL the control visited: nothing on it called the binding. */
function assertSilentOn(outcome: ReflectedInertControl, visited: readonly string[]): void {
  assert.ok(outcome.kind === 'silent', outcome.kind)
  assert.deepEqual(Object.keys(outcome).sort(), ['kind', 'render'])
  const { url, attestation } = outcome.render
  assert.deepEqual([url], visited)
  assert.deepEqual([attestation.callbackCount, attestation.rejectedAttempts], [0, 0])
}
const OFF_PAGE = { kind: 'unrun', reason: 'document_off_page' }

describe('B4 inert control of a nonce in a URL path segment', () => {
  it('a control that lands on its own inert path is the probe page: silent, gate passed', async () => {
    const { browser, visited } = browserOf(stays)
    const outcome = await reflectedInertControlOf(probe, NONCE, browser)
    assertSilentOn(outcome, visited)
    assert.equal(inertControlReject(outcome), null)
    assert.equal(visited.length, 1)
    assert.notEqual(visited[0], PROBE_URL)
    assert.ok(!visited[0]!.includes(NONCE), 'the control URL carries the inert mint only')
  })

  it('a server redirect that carries the value into the path lands both on one page', async () => {
    const view: Landing = u => `${ORIGIN}/view/${encodeURIComponent(u.searchParams.get('v')!)}`
    const start = `${ORIGIN}/go?v=${variantOf(NONCE)}`
    const redirected = recordOf(start, view(new URL(start)), 1)
    const { browser, visited } = browserOf(view)
    assertSilentOn(await reflectedInertControlOf(redirected, NONCE, browser), visited)
  })

  it('a path-segment page that attests regardless of its input still fails closed as fired', async () => {
    const outcome = await reflectedInertControlOf(probe, NONCE, browserOf(stays, 1).browser)
    assert.deepEqual(outcome, { kind: 'fired', callbackCount: 1 })
  })

  const redirects: readonly (readonly [string, Landing])[] = [
    ['/login', () => `${ORIGIN}/login`],
    ['/404', () => `${ORIGIN}/404`],
    ['/login?next=<inert path>', u => `${ORIGIN}/login?next=${encodeURIComponent(u.pathname)}`],
    ['/login#<inert path>', u => `${ORIGIN}/login#${u.pathname}`],
    ['the parent route', () => `${ORIGIN}/view`],
    ['another item of the route', () => `${ORIGIN}/view/plain`],
    ['another route echoing the inert value', u => u.href.replace('/view/', '/error/')],
    ['another origin on the same path', u => `http://127.0.0.1:10${u.pathname}`],
  ]
  for (const [label, landing] of redirects)
    it(`a control redirected to ${label} is off page, never silent`, async () => {
      const outcome = await reflectedInertControlOf(probe, NONCE, browserOf(landing).browser)
      assert.deepEqual(outcome, OFF_PAGE)
      const reject = inertControlReject(outcome)
      assert.equal(reject?.code, 'browser_exec_inert_control_unrun')
      assert.match(reject.hint, /document_off_page/)
    })

  it('an error answer on the inert path itself is off page', async () => {
    const outcome = await reflectedInertControlOf(probe, NONCE, browserOf(stays, 0, 404).browser)
    assert.deepEqual(outcome, OFF_PAGE)
  })

  it('the plain replay of a silent live page swaps nothing: same path observed, redirect kept live', async () => {
    const live = recordOf(PROBE_URL, PROBE_URL, 0)
    const settled = browserOf(stays)
    const observed = await observedLiveRecordOf(newState(), live, 'probe', settled.browser)
    assert.notEqual(observed, live)
    assert.deepEqual(settled.visited, [PROBE_URL])
    const away = browserOf(() => `${ORIGIN}/login`).browser
    assert.equal(await observedLiveRecordOf(newState(), live, 'probe', away), live)
  })
})
