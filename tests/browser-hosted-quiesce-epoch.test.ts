/**
 * C47-MWPI W1-S2b (SE-06) Rung-1 guard (< 5s, no Docker / Chromium):
 *   - the WireTap clears a cookie the broker jar just deleted from the mirrored Playwright context;
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { wireTapDeps } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import {
  interceptBrowserRequest,
  jarDeletedMirrorCookieNames,
  type WireTapRoute,
  type WireTapSite,
  HOP_LEASE_ONLY,
} from '../src/server/boundary/browser/wire-tap.ts'
import type {
  BrokerExchangeResult,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

function cookieExchange(setCookies: BrokerExchangeResult['setCookies']): BrokerExchangeResult {
  return {
    origin: 'https://app.fixture.test',
    finalOrigin: 'https://app.fixture.test',
    redirectOrigins: [],
    method: 'POST',
    pathAndQuery: '/logout-preview',
    personaHandle: 'member',
    status: 200,
    mediaType: 'application/json',
    reqHeaders: {},
    respHeaders: { 'content-type': 'application/json' },
    setCookies,
    bodyPreview: '{}',
    body: '{}',
    bodySha256: '',
    bodyBytes: 2,
    bodyTruncated: false,
    durationMs: 1,
  } as unknown as BrokerExchangeResult
}

describe('SE-06 WireTap jar-deleted cookie sync', () => {
  test('pure: only non-HttpOnly names the jar no longer mirrors are cleared', () => {
    const touched = [
      { name: 'xsrf', httpOnly: false },
      { name: 'theme', httpOnly: false },
      { name: 'sid', httpOnly: true },
      { name: 'xsrf', httpOnly: false },
    ]
    assert.deepEqual(jarDeletedMirrorCookieNames(touched, [{ name: 'theme' }]), ['xsrf'])
  })

  test('a jar-rotating exchange clears the deleted cookie on the mirrored context', async () => {
    const origin = 'https://app.fixture.test'
    const cleared: Array<{ name: string } | undefined> = []
    const added: string[] = []
    const context = {
      addInitScript: async () => undefined,
      route: async () => undefined,
      addCookies: async (cookies: Array<{ name: string }>) =>
        void added.push(...cookies.map(c => c.name)),
      clearCookies: async (filter?: { name: string }) => void cleared.push(filter),
    }
    const broker = {
      executeHttp: async () =>
        cookieExchange([
          { name: 'xsrf', secure: true, httpOnly: false, sameSite: null },
          { name: 'theme', secure: true, httpOnly: false, sameSite: null },
        ]),
      sessionCookiesForBrowser: () => [
        {
          name: 'theme',
          value: 'dark-mode',
          domain: 'app.fixture.test',
          path: '/',
          secure: true,
          httpOnly: false,
          sameSite: 'Lax',
        },
      ],
    } as unknown as RequestBroker
    const site: WireTapSite = {
      broker,
      grant: makeLabGrant(origin, { tier: 2, allowLocalLab: false }),
      tier: 2,
      allowLocalLab: false,
      assetScope: undefined,
      pageOrigin: origin,
      persona: 'member',
      brokerScope: { runId: 'se06-run' },
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: { kind: 'unguarded' },
      secrets: [],
      timeoutMs: 2_000,
      signal: AbortSignal.timeout(4_000),
      xhrBodyBudget: { chars: 0 },
      harvestMode: 'safe_interactive',
      onDenied: () => undefined,
      onRecord: () => undefined,
    }
    let fulfilled = 0
    const route: WireTapRoute = {
      request: () => ({
        url: () => `${origin}/api/prefs`,
        method: () => 'POST',
        headers: () => ({ 'content-type': 'application/json' }),
        postData: () => '{"theme":"dark"}',
        resourceType: () => 'fetch',
        isNavigationRequest: () => false,
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async () => assert.fail('the exchange must be fulfilled, not aborted'),
      fulfill: async () => void (fulfilled += 1),
    }
    await interceptBrowserRequest(route, context, wireTapDeps, site)
    assert.equal(fulfilled, 1)
    assert.deepEqual(cleared, [{ name: 'xsrf' }], 'jar-deleted cookie cleared from the page')
    assert.deepEqual(added, ['theme'], 'live jar cookie still mirrored')
  })
})
