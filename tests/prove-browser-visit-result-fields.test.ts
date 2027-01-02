/**
 * Host C-8 facts of an armed render (`armedVisitFactsOf`): the `documentLoad` and attestation callbacks the bound port
 * returned reach the round's navigation record whole and deep-frozen (pmr-9e6039a475d8: a per-field copy dropped them /
 * left them mutable), off a script's live page and off the host's isolated visit alike. A field the port never reported
 * stays absent.
 *
 * Hermetic: an in-memory browser port; no Chromium, no network, well under 5s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { liveNavigation, sweptNavigation } from './helpers/armed-navigation-record.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'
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

const port = (result: (url: string) => RuntimeBrowserVisitResult): ProveBrowserPort =>
  withRenderedLivePages({
    visitPage: async (_persona, url) => result(url),
    runSession: async (_persona, url) => result(url),
  })

const NAV = {
  persona: 'alice',
  url: `${ORIGIN}/start`,
  nonce: 'visitFieldsNonce_7fQ2xLm9Rk4',
  role: 'probe',
} as const

describe('armed render facts on the round record', () => {
  for (const [route, recordOf] of [
    ['live page', liveNavigation],
    ['isolated visit', sweptNavigation],
  ] as const) {
    test(`${route}: documentLoad and attestation callbacks are recorded deep-frozen`, async () => {
      const r = await recordOf(port(fullResult), NAV)
      const expected = fullResult(NAV.url)
      const { callbacks, callbackCount, rejectedAttempts, binding, priorNonceCalls } =
        expected.c8Attestation!
      assert.deepEqual(r.documentLoad, expected.documentLoad)
      assert.deepEqual(r.callbacks, callbacks)
      assert.deepEqual(r.callback, {
        ...{ frameOrigin: ORIGIN, attestedAtMs: 7, frameUrl: `${ORIGIN}/home` },
      })
      assert.deepEqual(
        [r.callbackCount, r.rejectedAttempts, r.binding, r.priorNonceCalls],
        [callbackCount, rejectedAttempts, binding, priorNonceCalls],
      )
      assert.ok(Object.isFrozen(r))
      assert.ok(Object.isFrozen(r.documentLoad))
      assert.ok(Object.isFrozen(r.documentLoad?.hops))
      assert.ok(Object.isFrozen(r.documentLoad?.hops[0]))
      assert.equal(r.documentLoad?.hops[1]?.exchangeId, 'ex_home')
      assert.ok(!('exchangeId' in (r.documentLoad?.hops[0] ?? {})), 'an unrecorded hop gains no id')
      assert.ok(Object.isFrozen(r.callbacks))
      assert.ok(Object.isFrozen(r.callbacks?.[0]))
      assert.ok(!('har' in r), 'absent optional fields stay absent')
    })
  }
})
