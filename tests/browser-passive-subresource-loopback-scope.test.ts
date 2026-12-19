/**
 * Proof harness (P1 candidate 4, scope escape via the passive subresource gate): an attestation-armed isolated visit
 * whose in-scope document references a script on a host-loopback literal (`https://127.0.0.1:<any port>/y.js`) must
 * never get that page-chosen origin through broker admission as a granted loopback origin (any port + loopback DNS
 * pin). Rung-1: fake Chromium (real ScopedBrowser / WireTap / gate); every hop the WireTap hands the broker is replayed
 * through the real RequestAdmissionEngine with the exact grant the WireTap passed (what the broker admits on).
 *   - legacy grant (no scopePolicy): the asset hop's `assetScopedGrant` widened canRead to the loopback origin (fixed:
 *     the gate never owns a non-public literal outside local lab); clean twin: the https CDN reference stays admitted.
 *   - scopePolicy grant: no loopback hop reaches the broker; a one-hop asset grant stays refused at admission.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import {
  isUnscopedSubresourceOrigin,
  passiveSubresourceGrant,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser-types.ts'
import type {
  BrokerExchangeResult,
  BrokerHttpRequest,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import {
  isGrantedLoopbackOrigin,
  isOriginInGrantScope,
} from '../src/server/boundary/transport/request-admission-scope.ts'
import { UNGUARDED_REQUESTS } from '../src/server/boundary/browser/wire-tap-request-guard.ts'

const APP = 'https://app.fixture.test'
const CDN = 'https://cdn.fixture.test'
const HOST_LOOPBACK = 'http://127.0.0.1:6379'
const NONCE = 'passive_loopback_scope_nonce_0123456789abcdef'
const HOST_LOOPBACK_TLS = 'https://127.0.0.1:8443'
const DOCUMENT =
  `<html><body><script src="${HOST_LOOPBACK}/x.js"></script>` +
  `<script src="${HOST_LOOPBACK_TLS}/y.js"></script>` +
  `<script src="${CDN}/w.js"></script></body></html>`

function fakeChromium(subrequests: readonly string[]): PlaywrightBrowserLike {
  return {
    close: async () => undefined,
    isConnected: () => true,
    newContext: async () => {
      let handler: ((route: unknown) => Promise<void> | void) | null = null
      const drive = async (url: string, resourceType: string) =>
        handler?.({
          request: () => ({
            url: () => url,
            method: () => 'GET',
            headers: () => ({}),
            postData: () => null,
            resourceType: () => resourceType,
            isNavigationRequest: () => resourceType === 'document',
            frame: () => ({ parentFrame: () => null }),
          }),
          abort: async () => undefined,
          fulfill: async () => undefined,
        })
      const page = {
        goto: async (url: string) => {
          await drive(url, 'document')
          for (const s of subrequests) await drive(s, 'script')
          return { status: () => 200 }
        },
        url: () => `${APP}/page`,
        title: async () => 'fixture',
        waitForTimeout: async () => undefined,
        waitForLoadState: async () => undefined,
        on: () => undefined,
        close: async () => undefined,
        evaluate: async (fn: () => unknown) =>
          fn.toString().includes('MutationObserver')
            ? undefined
            : {
                domHtml: '<html></html>',
                links: [],
                forms: [],
                cookieNames: [],
                localStorageKeys: [],
                sessionStorageKeys: [],
                postMessageListeners: {
                  count: 0,
                  hasOnMessage: false,
                  handlers: [],
                  observedEvents: 0,
                  canaryHandledWithoutOriginCheck: false,
                },
                canaryTriggered: false,
                canaryDetail: null,
                sinkTraces: [],
                selectorResult: null,
                fetchResult: null,
              },
      }
      return {
        addInitScript: async () => undefined,
        addCookies: async () => undefined,
        route: async (_pattern: string, h: (route: unknown) => Promise<void> | void) => {
          handler = h
        },
        routeWebSocket: async () => undefined,
        newPage: async () => page,
        close: async () => undefined,
      } as never
    },
  }
}

interface Hop {
  readonly req: BrokerHttpRequest
  readonly grant: Grant
}

function fakeBroker(sent: Hop[]): RequestBroker {
  return {
    executeHttp: async (req: BrokerHttpRequest, grant: Grant) => {
      sent.push({ req, grant })
      const body = req.origin === APP ? DOCUMENT : 'globalThis.local = 1'
      return {
        origin: req.origin,
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        status: 200,
        mediaType: req.origin === APP ? 'text/html' : 'application/javascript',
        reqHeaders: {},
        respHeaders: {},
        setCookies: [],
        bodyPreview: '',
        body,
        bodyBytes: Buffer.byteLength(body),
        durationMs: 1,
      } as unknown as BrokerExchangeResult
    },
    sessionCookiesForBrowser: () => [],
    getRegisteredSecrets: () => [],
    getStorage: () => undefined,
  } as unknown as RequestBroker
}

const legacyGrant = (): Grant => ({
  origin: APP,
  tier: 2,
  maxRpsPerOrigin: 1000,
  canRead: o => o === APP,
  audit: () => undefined,
})
const scopedGrant = (): Grant => ({
  ...legacyGrant(),
  scopePolicy: { mode: 'prod_readonly', targetOrigins: [APP] },
})

const isLoopbackLiteralOrigin = (origin: string) => new URL(origin).hostname === '127.0.0.1'

/** One armed visit; every broker hop replayed through real admission + the broker's DNS-pin loopback predicate. */
async function armedVisitHops(grant: Grant) {
  const sent: Hop[] = []
  const browser = new ScopedBrowser(fakeBroker(sent), {
    launchBrowser: async () =>
      fakeChromium([`${HOST_LOOPBACK}/x.js`, `${HOST_LOOPBACK_TLS}/y.js`, `${CDN}/w.js`]),
  })
  try {
    await browser.visitPage(
      {
        requestGuard: UNGUARDED_REQUESTS,
        origin: APP,
        pathAndQuery: '/page',
        session: 'probe-session',
        waitAfterLoadMs: 0,
        attestationNonce: NONCE,
      },
      grant,
      AbortSignal.timeout(5_000),
    )
  } finally {
    await browser.close()
  }
  const engine = new RequestAdmissionEngine()
  return sent.map(({ req, grant: g }) => {
    const decision = engine.admit(
      { kind: 'http', origin: req.origin, method: req.method, pathAndQuery: req.pathAndQuery },
      g,
    )
    return {
      href: `${req.origin}${req.pathAndQuery}`,
      origin: req.origin,
      admitted: decision.allowed,
      reasonCode: decision.reasonCode,
      loopbackPin: isGrantedLoopbackOrigin(req.origin, o => isOriginInGrantScope(g, o)),
    }
  })
}

describe('passive subresource gate: page-referenced host-loopback literals', () => {
  test('legacy grant: no loopback-literal hop is admitted by the broker (https CDN twin still admitted)', async () => {
    const hops = await armedVisitHops(legacyGrant())
    assert.deepEqual(
      hops.filter(h => h.origin === CDN).map(h => [h.href, h.admitted]),
      [[`${CDN}/w.js`, true]],
      'clean twin: the referenced https CDN script is an admitted passive asset hop',
    )
    const escaped = hops.filter(
      h => isLoopbackLiteralOrigin(h.origin) && (h.admitted || h.loopbackPin),
    )
    assert.deepEqual(
      escaped,
      [],
      'a page-chosen host-loopback origin must never pass broker admission or widen the loopback DNS pin',
    )
  })

  test('scopePolicy grant: no loopback-literal hop reaches the broker (https CDN twin still forwarded)', async () => {
    const hops = await armedVisitHops(scopedGrant())
    assert.deepEqual(
      hops.filter(h => isLoopbackLiteralOrigin(h.origin)),
      [],
    )
    assert.deepEqual(
      hops.filter(h => h.origin === CDN).map(h => h.href),
      [`${CDN}/w.js`],
    )
  })

  test('one-hop scope-policy asset grant is still never admitted on the broker surface', () => {
    const hop = passiveSubresourceGrant(scopedGrant(), HOST_LOOPBACK)
    assert.equal(isUnscopedSubresourceOrigin(HOST_LOOPBACK, scopedGrant(), undefined, false), false)
    const decision = new RequestAdmissionEngine().admit(
      { kind: 'http', origin: HOST_LOOPBACK, method: 'GET', pathAndQuery: '/x.js' },
      hop,
    )
    assert.equal(decision.allowed, false)
    assert.equal(decision.reasonCode, 'asset_origin_active_probe')
  })

  test('gate ownership by address class: public https only; loopback / private / plaintext only under local lab', () => {
    const owns = (origin: string, lab: boolean) =>
      [legacyGrant(), scopedGrant()].map(g =>
        isUnscopedSubresourceOrigin(origin, g, undefined, lab),
      )
    const never = [
      'http://169.254.169.254',
      'https://169.254.169.254',
      'https://[fe80::1]',
      'https://0.0.0.0',
      'https://203.0.113.7',
    ]
    for (const o of never)
      assert.deepEqual(
        [owns(o, false), owns(o, true)],
        [
          [false, false],
          [false, false],
        ],
        o,
      )
    const labOnly = [
      HOST_LOOPBACK,
      HOST_LOOPBACK_TLS,
      'https://[::1]:8443',
      'https://[::ffff:127.0.0.1]:8443',
      'https://127.1:8443',
      'https://localhost:8443',
      'https://localhost.:8443',
      'https://svc.localhost',
      'https://10.0.0.5',
      'https://192.168.1.10:8443',
      'http://cdn.fixture.test',
    ]
    for (const o of labOnly)
      assert.deepEqual(
        [owns(o, false), owns(o, true)],
        [
          [false, false],
          [true, true],
        ],
        o,
      )
    // Clean twins: a public https CDN (DNS name or public IP literal) is owned with or without local lab.
    for (const o of [CDN, 'https://8.8.8.8']) {
      assert.deepEqual(
        [owns(o, false), owns(o, true)],
        [
          [true, true],
          [true, true],
        ],
        o,
      )
    }
    // In-scope origins keep their own WireTap rules (never owned by the gate).
    assert.deepEqual(owns(APP, false), [false, false])
  })
})
