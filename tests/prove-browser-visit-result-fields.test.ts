/**
 * `kovo.browser` result relay: every `RuntimeBrowserVisitResult` field the bound port returns reaches the prove script
 * deep-frozen (pmr-9e6039a475d8: `documentLoad` and `c8Attestation.callbacks` were dropped / left mutable by the
 * per-field copy before the sandbox ever saw them). Absent optional fields stay absent.
 *
 * Hermetic: an in-memory browser port; no Chromium, no network, well under 5s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createProveBrowserApi,
  type ProveBrowserPort,
} from '../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { testBrowserCustody } from './helpers/prove-browser-custody.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'

const ORIGIN = 'http://127.0.0.1:9'

function fullResult(url: string): RuntimeBrowserVisitResult {
  return {
    status: 200,
    finalUrl: url,
    title: 'Home',
    domText: '',
    domHtml: '',
    domHtmlTruncated: false,
    exchangesOmitted: 0,
    exchanges: [],
    console: [],
    steps: [],
    c8Attested: true,
    hydration: QUIESCED_HYDRATION,
    c8Attestation: {
      verified: true,
      callbackCount: 1,
      rejectedAttempts: 0,
      shortAlias: { status: 'unattached' },
      binding: { kind: 'attached' },
      priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
      frameOrigin: ORIGIN,
      attestedAtMs: 7,
      callbacks: [
        {
          frameUrl: `${ORIGIN}/home`,
          runtimeOrigin: ORIGIN,
          attestedAtMs: 7,
          channel: 'isolated_binding',
        },
      ],
    },
    documentLoad: {
      url: `${ORIGIN}/start`,
      finalUrl: `${ORIGIN}/home`,
      status: 200,
      hops: [
        // A recorded hop carries its sealed WireTap exchange id; an unrecorded one carries none.
        { url: `${ORIGIN}/start`, status: 302 },
        { url: `${ORIGIN}/home`, status: 200, exchangeId: 'ex_home' },
      ],
    },
  }
}

const port = (result: (url: string) => RuntimeBrowserVisitResult): ProveBrowserPort => ({
  openLivePage: unexpectedRuntimeLivePage,
  visitPage: async (_persona, url) => result(url),
  runSession: async (_persona, url) => result(url),
})

describe('kovo.browser visit result relay', () => {
  test('documentLoad and attestation callbacks are relayed deep-frozen', async () => {
    const b = createProveBrowserApi({
      browserPort: port(fullResult),
      emitCounter: () => {},
      onCapturedExchange: () => {},
      allowedOrigins: [ORIGIN],
      personas: ['alice'],
      custody: testBrowserCustody(),
    })
    const r = await b.visit('alice', '/start')
    const expected = fullResult(`${ORIGIN}/start`)
    assert.deepEqual(r.documentLoad, expected.documentLoad)
    assert.deepEqual(r.c8Attestation, expected.c8Attestation)
    assert.ok(Object.isFrozen(r.documentLoad?.hops[0]))
    assert.equal(r.documentLoad?.hops[1]?.exchangeId, 'ex_home')
    assert.ok(!('exchangeId' in (r.documentLoad?.hops[0] ?? {})), 'an unrecorded hop gains no id')
    assert.ok(Object.isFrozen(r.c8Attestation?.callbacks[0]))
    assert.ok(!('har' in r), 'absent optional fields stay absent')
  })

  test('a prove script reads documentLoad hops through the sandbox', async () => {
    const browser = port(fullResult)
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'prove-browser-visit-result-fields',
      targetOrigin: ORIGIN,
      personas: [
        { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
      ],
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
      browserPort: {
        kind: 'bound',
        forRound: () => browser,
        crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
        crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
      },
    })
    const ok = await host.runExploreScript({
      script: `const v = await kovo.browser.visit('alice', '/start')
        return [v.documentLoad.hops.map(h => h.status), v.c8Attestation.callbacks[0].runtimeOrigin]`,
    })
    assert.equal(ok.ok, true, JSON.stringify(ok.error))
    assert.deepEqual(ok.returnValue, [[302, 200], ORIGIN])
  })
})
