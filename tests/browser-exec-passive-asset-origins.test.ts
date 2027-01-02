/**
 * Rung-1 (<5s, no Chromium, no network) contract of the isolated visit's document-referenced passive subresource gate;
 * the real-Chromium execution twin is `tests/ui/browser-exec-passive-asset-origins.test.ts`.
 *   - gate (real `ScopedBrowser` + WireTap over a fake Playwright context and a real broker on a stub wire): on an attestation-armed
 *     visit only the exact `<script src>` URL the in-scope document references reaches the broker, as a passive asset
 *     hop (no persona, no session label / CSRF binding); its first bytes are SHA-256 pinned and served to the next
 *     visit without a re-fetch even when the origin now serves other bytes; an SRI mismatch, an unreferenced URL on
 *     the referenced origin, the referenced URL loaded as `fetch`, and an unreferenced origin are all refused and
 *     counted in `subresources.denied`; an unarmed visit admits nothing (0 FP);
 *   - policy primitives: structural reference scan, SRI verdict, one-hop scope-policy asset grant;
 *   - `browser_exec` settlement: `xss_no_sink_witness` names probeDocumentBytes + subresourceDenied.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import {
  classifyBrowserHttpRequest,
  documentSubresourceReferences,
  isUnscopedSubresourceOrigin,
  passiveSubresourceGrant,
  verifySubresourceIntegrity,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import type {
  BrowserVisitResult,
  PlaywrightBrowserLike,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  Grant,
  PublicAddress,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  mintBrowserExecNonce,
  roundBrowserCustody,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { openTestWriteSeal, unboundBrowserTraces } from './helpers/prove-browser-custody.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import {
  browserExecTestHost,
  sealedLoad,
  settleBrowserExecRound,
} from './helpers/browser-exec-causal-host.ts'

const APP = requireCanonicalOrigin('https://app.fixture.test')
const CDN = requireCanonicalOrigin('https://cdn.fixture.test')
const FOREIGN = 'https://foreign.fixture.test'
const NONCE = 'passive_asset_gate_nonce_0123456789abcdef'
const WIDGET = 'render(widget)'
const sri = (body: string) => `sha384-${createHash('sha384').update(body).digest('base64')}`

const DOCUMENT =
  `<html><body><script src="${CDN}/w.js"></script>` +
  `<script src="${CDN}/sri.js" integrity="${sri('expected bytes')}" crossorigin></script></body></html>`

interface Sub {
  readonly url: string
  readonly resourceType: string
  readonly method?: string
}
interface Outcome {
  readonly url: string
  readonly fulfilled: string | null
}

/** Minimal Playwright double: `goto` routes the document, then the scripted subrequests, through the ONE route handler. */
function fakeChromium(subrequests: readonly Sub[], outcomes: Outcome[]): PlaywrightBrowserLike {
  return {
    close: async () => undefined,
    isConnected: () => true,
    newContext: async () => {
      let handler: ((route: unknown) => Promise<void> | void) | null = null
      const drive = async (spec: Sub) => {
        let fulfilled: string | null = null
        await handler?.({
          request: () => ({
            url: () => spec.url,
            method: () => spec.method ?? 'GET',
            headers: () => ({}),
            postData: () => null,
            resourceType: () => spec.resourceType,
            isNavigationRequest: () => spec.resourceType === 'document',
            frame: () => ({ parentFrame: () => null }),
          }),
          abort: async () => undefined,
          fulfill: async (r: { body?: string | Buffer }) => {
            fulfilled = Buffer.isBuffer(r.body) ? r.body.toString('utf8') : (r.body ?? '')
          },
        })
        outcomes.push({ url: spec.url, fulfilled })
      }
      const page = {
        goto: async (url: string) => {
          await drive({ url, resourceType: 'document' })
          for (const s of subrequests) await drive(s)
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
                },
                sinkTraces: [],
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

/** One request that reached the outer-edge wire transport, as the real `RequestBroker` sent it. */
interface WireHop {
  readonly origin: string
  readonly pathAndQuery: string
  readonly cookie: string | null
  readonly authorization: string | null
}

const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

/**
 * Real `RequestBroker` over a stub outer-edge transport. Every response sets a per-origin cookie, so a hop that rode
 * a session jar carries it on the wire on the next visit; a passive asset hop never may.
 */
function wireBroker(sent: WireHop[], bodyFor: (path: string) => string): RequestBroker {
  const transport = async (
    url: URL,
    _addr: PublicAddress,
    _signal: AbortSignal,
    options?: { headers?: Record<string, string> },
  ): Promise<RawHttpResponse> => {
    const header = (name: string) =>
      Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === name)?.[1] ?? null
    sent.push({
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      cookie: header('cookie'),
      authorization: header('authorization'),
    })
    const body = bodyFor(`${url.pathname}${url.search}`)
    return {
      status: 200,
      headers: {
        'content-type': url.origin === APP ? 'text/html' : 'application/javascript',
        'set-cookie': [`sid_${url.hostname.split('.')[0]}=jar-bound; Path=/`],
      },
      body,
      bodyBytes: Buffer.byteLength(body),
    }
  }
  return new RequestBroker({ resolve: async () => [publicAddr], transport })
}

/** An account: its jar is what the page's own hops ride, and no passive hop may. */
const MEMBER: ResolvedPersona = {
  ...{ id: 'persona-member', handle: 'member', roleLabel: 'member', originAllowlist: [APP] },
  ...{ authKind: 'bearer', headerName: null, secret: 'fixture-member-value', canaryMarkers: [] },
}

const appGrant = (): Grant => ({
  personas: new Map([['member', MEMBER]]),
  origin: APP,
  tier: 2,
  maxRpsPerOrigin: 1000,
  canRead: o => o === APP,
  audit: () => undefined,
})

describe('passive subresource gate (fake Chromium, real WireTap)', () => {
  test('armed visits: referenced scripts and the chunks of their origin, credential-free, pinned; everything else refused', async () => {
    const sent: WireHop[] = []
    let cdnVersion = 1
    const broker = wireBroker(sent, path =>
      path === '/page' ? DOCUMENT : path === '/w.js' ? `${WIDGET}//v${cdnVersion}` : 'tampered',
    )
    const outcomes: Outcome[] = []
    const subs: Sub[] = [
      { url: `${CDN}/w.js`, resourceType: 'script' },
      { url: `${CDN}/sri.js`, resourceType: 'script' },
      { url: `${CDN}/unlisted.js`, resourceType: 'script' },
      { url: `${CDN}/w.js`, resourceType: 'fetch' },
      { url: `${FOREIGN}/x.js`, resourceType: 'script' },
    ]
    const browser = new ScopedBrowser(broker, {
      launchBrowser: async () => fakeChromium(subs, outcomes),
    })
    const grant = appGrant()
    const visit = (attestationNonce?: string): Promise<BrowserVisitResult> =>
      browser.visitPage(
        {
          runId: null,
          universe: CANONICAL_LOGIN,
          requestGuard: UNGUARDED_REQUESTS,
          origin: APP,
          pathAndQuery: '/page',
          persona: 'member',
          waitAfterLoadMs: 0,
          ...(attestationNonce ? { attestationNonce } : {}),
        },
        grant,
        AbortSignal.timeout(5_000),
      )
    try {
      const first = await visit(NONCE)
      assert.equal(first.attestation?.binding.kind, 'failed', 'a page with no CDP is never armed')
      const cdnHops = sent.filter(r => r.origin === CDN)
      assert.deepEqual(
        cdnHops.map(r => r.pathAndQuery),
        ['/w.js', '/sri.js', '/unlisted.js'],
        'a chunk of an origin a referenced script ran from is the only unreferenced URL admitted',
      )
      for (const hop of cdnHops) {
        assert.equal(hop.authorization, null, 'no persona credential on a passive hop')
        assert.equal(hop.cookie, null, 'no session jar on a passive hop')
      }
      assert.equal(sent.find(r => r.origin === APP)?.cookie, null, 'fresh jar')
      assert.equal(sent.filter(r => r.origin === FOREIGN).length, 0)
      const served = outcomes.filter(o => o.fulfilled !== null).map(o => o.url)
      assert.deepEqual(
        served,
        [`${APP}/page`, `${CDN}/w.js`, `${CDN}/unlisted.js`],
        'SRI mismatch / foreign origin / fetch refused',
      )
      const widgetSha = createHash('sha256').update(`${WIDGET}//v1`).digest('hex')
      const chunkSha = createHash('sha256').update('tampered').digest('hex')
      assert.deepEqual(first.subresources?.pinned, [
        { href: `${CDN}/w.js`, sha256: widgetSha },
        { href: `${CDN}/unlisted.js`, sha256: chunkSha },
      ])
      assert.equal(first.subresources?.documentBytes, Buffer.byteLength(DOCUMENT))
      assert.deepEqual(first.subresources?.denied, [
        { origin: CDN, count: 2 },
        { origin: FOREIGN, count: 1 },
      ])

      // Control arm: the origin now serves other bytes; the pinned first bytes are served without a re-fetch.
      cdnVersion = 2
      outcomes.length = 0
      sent.length = 0
      const second = await visit(NONCE)
      assert.deepEqual(
        sent.filter(r => r.origin === CDN).map(r => ({ path: r.pathAndQuery, cookie: r.cookie })),
        [{ path: '/sri.js', cookie: null }],
        'the CDN Set-Cookie from visit one never rides a passive hop',
      )
      assert.equal(
        sent.find(r => r.origin === APP)?.cookie,
        'sid_app=jar-bound',
        'the document hop rides the jar of its account',
      )
      assert.equal(outcomes.find(o => o.url === `${CDN}/w.js`)?.fulfilled, `${WIDGET}//v1`)
      assert.deepEqual(second.subresources?.pinned, first.subresources?.pinned)

      // Unarmed visit: document references never admit third-party code.
      outcomes.length = 0
      sent.length = 0
      const unarmed = await visit()
      assert.equal(sent.filter(r => r.origin === CDN).length, 0)
      assert.deepEqual(unarmed.subresources?.pinned, [])
      assert.ok(unarmed.subresources?.denied.some(d => d.origin === CDN && d.count === 4))
    } finally {
      await browser.close()
    }
  })
})

describe('passive subresource policy primitives', () => {
  test('structural scan: script src + stylesheet link only; comments and raw text are never markup', () => {
    const html =
      `<!-- <script src="https://c.example/commented.js"></script> -->` +
      `<SCRIPT SRC='https://c.example/a.js' integrity="sha256-x"></SCRIPT>` +
      `<link rel="preload stylesheet" href="/s.css">` +
      `<link rel=icon href="https://c.example/i.png">` +
      `<textarea><script src="https://c.example/inert.js"></script></textarea>` +
      `<script>const s = '<script src="https://c.example/string.js">'</script>`
    assert.deepEqual(documentSubresourceReferences(html, 'https://app.example/p/q'), [
      { href: 'https://c.example/a.js', kind: 'script', integrity: 'sha256-x' },
      { href: 'https://app.example/s.css', kind: 'stylesheet', integrity: null },
    ])
  })

  test('SRI verdict: strongest algorithm decides; unparseable fails closed', () => {
    const bytes = Buffer.from('body')
    const d = (alg: string) => createHash(alg).update(bytes).digest('base64')
    assert.equal(verifySubresourceIntegrity(null, bytes), 'absent')
    assert.equal(verifySubresourceIntegrity(`sha384-${d('sha384')}`, bytes), 'verified')
    assert.equal(verifySubresourceIntegrity(`sha256-${d('sha256')} sha512-AAAA`, bytes), 'mismatch')
    assert.equal(verifySubresourceIntegrity('md5-abc', bytes), 'unparseable')
  })

  test('scope-policy grants: one admitted hop is a passive asset GET; writes and other origins stay refused', () => {
    const base: Grant = {
      ...appGrant(),
      scopePolicy: { mode: 'ephemeral_lab', targetOrigins: [APP] },
    }
    assert.equal(isUnscopedSubresourceOrigin(CDN, base, undefined, false), true)
    assert.equal(isUnscopedSubresourceOrigin(APP, base, undefined, false), false)
    const hop = passiveSubresourceGrant(base, CDN)
    assert.equal(hop.canRead(CDN), false, 'an asset hop never widens the credentialed target grant')
    const classify = (g: Grant, method: string, url: string) =>
      classifyBrowserHttpRequest({
        method,
        url,
        tier: 2,
        canRead: o => g.canRead(o),
        allowLocalLab: false,
        scopePolicy: g.scopePolicy,
      })
    assert.deepEqual(classify(hop, 'GET', `${CDN}/w.js`), {
      allowed: true,
      assetHydration: true,
      readOnlyGraphql: false,
      reason: null,
    })
    assert.equal(classify(hop, 'POST', `${CDN}/w.js`).allowed, false)
    assert.equal(classify(base, 'GET', `${CDN}/w.js`).reason, 'out_of_scope')
    assert.equal(base.scopePolicy?.assetOrigins, undefined, 'the visit grant is never mutated')
  })
})

describe('browser_exec xss_no_sink_witness diagnostics', () => {
  test('the rejection names the probe page refused subresource origins and its document size', () => {
    const state: RoundState = {
      round: 1,
      explore: false,
      oracle: new HostMintedOracle(),
      mints: new Map(),
      canaries: [],
      mathChallenges: [],
      booleanPairs: [],
      booleanOperands: [],
      exchanges: [],
      deferred: [],
      oobMints: [],
      seq: 0,
      signal: new AbortController().signal,
      clock: new ProveRoundClock(liveHostRuntime),
      notes: new Map(),
      console: new ProveConsoleBuffer(t => t),
      session: 'r1:1',
      personaSessionOf: () => 'r1:1',
      caller: { kind: 'run_session' as const },
      bindings: newProveRoundBindings({}),
      ...newRoundExecLedgers(),
      settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
      retryAfter: 'honor',
    }
    const mint = mintBrowserExecNonce(state, 'run-passive-assets', Date.now())
    const custody = roundBrowserCustody(state, APP, unboundBrowserTraces(), openTestWriteSeal)
    const navigate = (roleTag: string, denied: { origin: string; count: number }[]) => {
      const startedAtMs = Date.now()
      // A reflected round: only the probe navigation carries the minted nonce (sealed loads: test fill).
      const page = `${APP}/page${roleTag === 'probe' ? `?q=${mint.nonce}` : ''}`
      custody.recordNavigation({
        committedUrls: [page],
        finalPageUrl: null,
        documentLoad: sealedLoad(page, `doc-${roleTag}`),
        entry: 'visit',
        renderedMarkupCarriesNonce: false,
        renderedMarkupTruncated: false,
        stepsCarryNonce: false,
        persona: 'bob',
        roleTag,
        attestationNonce: mint.nonce,
        callback: null,
        callbackCount: 0,
        rejectedAttempts: 0,
        shortAlias: { status: 'intact' },
        binding: { kind: 'attached' },
        priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
        startedAtMs,
        endedAtMs: startedAtMs + 1,
        priorExchangeCount: 0,
        subresources: { documentBytes: 4096, denied, pinned: [], heldBack: [] },
      })
    }
    navigate('probe', [{ origin: CDN, count: 3 }])
    navigate('control', [])
    const out = settleBrowserExecRound(
      state,
      { oracle: 'xss_reflected', script: '' },
      browserExecTestHost(p => `fp-${p}`),
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'binding_not_invoked')
    assert.ok(
      (out.hint ?? '').includes(`probeDocumentBytes=4096 subresourceDenied=[${CDN} x 3]`),
      out.hint ?? 'no hint',
    )
  })
})
