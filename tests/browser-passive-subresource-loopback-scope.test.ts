/**
 * Proof harness (P1 candidate 4, scope escape via the passive subresource gate): an attestation-armed isolated visit
 * whose in-scope document references a script on a host-loopback literal (`https://127.0.0.1:<any port>/y.js`) must
 * never get that page-chosen origin through broker admission as a granted loopback origin (any port + loopback DNS
 * pin). Rung-1: fake Chromium (real ScopedBrowser / WireTap / gate) over a real RequestBroker whose only stubs are the
 * outer-edge resolver and wire transport: admission, DNS pin and dial are the broker's own.
 *   - legacy grant (no scopePolicy): the asset hop's `assetScopedGrant` widened canRead to the loopback origin (fixed:
 *     the gate never owns a non-public literal outside local lab); clean twin: the https CDN reference stays admitted.
 *   - scopePolicy grant: no loopback hop reaches the broker; a one-hop asset grant stays refused at admission.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import {
  isUnscopedSubresourceOrigin,
  passiveSubresourceGrant,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  Grant,
  PublicAddress,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'

const APP = 'https://app.fixture.test'
const CDN = 'https://cdn.fixture.test'
const HOST_LOOPBACK = requireCanonicalOrigin('http://127.0.0.1:6379')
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

/** One request the real `RequestBroker` put on the outer-edge wire: its URL and the address it dialed. */
interface WireHop {
  readonly origin: string
  readonly href: string
  readonly dialed: string
}

const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

/** Real `RequestBroker` (admission + DNS pin) over a stub outer-edge resolver and wire transport. */
function wireBroker(sent: WireHop[]): RequestBroker {
  const transport = async (url: URL, address: PublicAddress): Promise<RawHttpResponse> => {
    sent.push({ origin: url.origin, href: url.href, dialed: address.address })
    const body = url.origin === APP ? DOCUMENT : 'globalThis.local = 1'
    return {
      status: 200,
      headers: { 'content-type': url.origin === APP ? 'text/html' : 'application/javascript' },
      body,
      bodyBytes: Buffer.byteLength(body),
    }
  }
  return new RequestBroker({ resolve: async () => [publicAddr], transport })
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

/** One armed visit through the real broker; returns every wire hop plus every broker/WireTap audit decision. */
async function armedVisitHops(base: Grant) {
  const sent: WireHop[] = []
  // Browser-gate refusals audit without meta; the broker's admission decision always carries its `reasonCode`.
  const audits: Array<{ outcome: string; origin: string; reasonCode: string | null }> = []
  const grant: Grant = {
    ...base,
    audit: (outcome, origin, _status, meta) =>
      void audits.push({ outcome, origin, reasonCode: meta?.reasonCode ?? null }),
  }
  const browser = new ScopedBrowser(wireBroker(sent), {
    launchBrowser: async () =>
      fakeChromium([`${HOST_LOOPBACK}/x.js`, `${HOST_LOOPBACK_TLS}/y.js`, `${CDN}/w.js`]),
  })
  try {
    await browser.visitPage(
      {
        runId: null,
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
  return { sent, audits }
}

describe('passive subresource gate: page-referenced host-loopback literals', () => {
  test('legacy grant: no loopback-literal hop is admitted by the broker (https CDN twin still admitted)', async () => {
    const { sent, audits } = await armedVisitHops(legacyGrant())
    assert.deepEqual(
      sent.map(h => h.href),
      [`${APP}/page`, `${CDN}/w.js`],
      'clean twin: the referenced https CDN script is an admitted passive asset hop on the wire',
    )
    assert.deepEqual(
      sent.filter(h => isLoopbackLiteralOrigin(h.origin) || h.dialed === '127.0.0.1'),
      [],
      'a page-chosen host-loopback origin must never reach the wire or widen the loopback DNS pin',
    )
    assert.ok(audits.some(a => a.origin === CDN && a.outcome === 'allowed'))
    assert.deepEqual(
      audits.filter(a => isLoopbackLiteralOrigin(a.origin)).map(a => [a.origin, a.outcome]),
      [
        [HOST_LOOPBACK, 'denied'],
        [HOST_LOOPBACK_TLS, 'denied'],
      ],
      'every page-chosen host-loopback reference is refused, never admitted',
    )
  })

  test('scopePolicy grant: no loopback-literal hop reaches the broker (https CDN twin still forwarded)', async () => {
    const { sent, audits } = await armedVisitHops(scopedGrant())
    assert.deepEqual(
      sent.map(h => h.href),
      [`${APP}/page`],
    )
    assert.deepEqual(
      audits.filter(a => isLoopbackLiteralOrigin(a.origin)),
      [
        { outcome: 'denied', origin: HOST_LOOPBACK, reasonCode: null },
        { outcome: 'denied', origin: HOST_LOOPBACK_TLS, reasonCode: null },
      ],
      'loopback references are refused at the browser gate, before broker admission',
    )
    assert.deepEqual(
      audits.filter(a => a.origin === CDN),
      [{ outcome: 'denied', origin: CDN, reasonCode: 'asset_origin_active_probe' }],
      'the https CDN twin is forwarded to the broker (refused there as a one-hop asset grant)',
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
        isUnscopedSubresourceOrigin(requireCanonicalOrigin(origin), g, undefined, lab),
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
