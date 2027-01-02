/**
 * Unauthenticated browser visits and live pages reach the broker with NO persona (`kovo.http` parity). The
 * shared scoped-browser grant binding strips `anonymous` / `anon` / `unauthenticated` before the visit request, so the
 * WireTap never hands the broker a handle no vault entry backs. Before the fix the handle rode every same-origin
 * request, the broker failed to resolve it (BrokerDenied), and the WireTap aborted the page document itself.
 *
 * Hermetic, defensive QA only: the REAL grant binding + REAL WireTap interceptor + REAL `RequestBroker` whose grant
 * approves only `owner` (`grant.personas`), so an unknown handle is the broker's own BrokerDenied. The target is a
 * `127.0.0.1` loopback listener that records which credential reached the wire. No Chromium, well under 5s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'

import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapContext,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { drivenLivePage, visitLivePage } from './helpers/captured-live-page.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'
import { listenDisposable } from './helpers/disposable.ts'

const OWNER_TOKEN = 'owner-loopback-token-4d1e'

interface Trace {
  readonly app: string
  /** Persona whose credential each request reaching the loopback target carried (`-` = none). */
  readonly broker: string[]
  /** Per-request WireTap disposition (`fulfilled` | `aborted`). */
  readonly routes: string[]
  /** `persona` on the visit request / lease scope the grant binding handed the port (`-` = absent). */
  readonly visit: string[]
  /** `persona` on each live page request the grant binding handed the port (`null` = zero credentials). */
  readonly live: (string | null)[]
}

function route(url: string, resourceType: string, trace: Trace): WireTapRoute {
  const APP = trace.app
  return {
    request: () => ({
      url: () => url,
      method: () => 'GET',
      headers: (): Record<string, string> =>
        resourceType === 'document' ? {} : { referer: `${APP}/home` },
      postData: () => null,
      resourceType: () => resourceType,
      isNavigationRequest: () => resourceType === 'document',
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async () => void trace.routes.push(`aborted:${resourceType}`),
    fulfill: async () => void trace.routes.push(`fulfilled:${resourceType}`),
  }
}

/** The run's one approved persona: a static bearer credential scoped to the loopback target. */
function ownerPersona(app: string): ResolvedPersona {
  return {
    id: 'p-owner',
    handle: 'owner',
    roleLabel: 'owner',
    originAllowlist: [app],
    authKind: 'bearer',
    headerName: null,
    secret: OWNER_TOKEN,
    canaryMarkers: [],
  }
}

/** A BrowserPort whose visit drives the REAL WireTap interceptor with the site the isolated visit builds. */
function runtimeOf(trace: Trace, broker: RequestBroker) {
  const APP = trace.app
  const ctx: WireTapContext = { route: async () => undefined }
  const port = createBrowserPort({
    openBrowser: async () => ({
      browser: {
        openLivePage: drivenLivePage(async req => void trace.live.push(req.persona)),
        visitPage: async (req: BrowserVisitRequest, grant: Grant, signal: AbortSignal) => {
          trace.visit.push(req.persona ?? '-')
          const site: WireTapSite = {
            broker,
            grant,
            tier: 1,
            allowLocalLab: false,
            assetScope: undefined,
            pageOrigin: req.origin,
            persona: req.persona,
            brokerScope: {},
            beforeWireSend: async () => undefined,
            quiesceOf: req.quiesceOf ?? HOP_LEASE_ONLY,
            requestGuard: req.requestGuard ?? { kind: 'unguarded' },
            secrets: [],
            timeoutMs: 5_000,
            signal,
            xhrBodyBudget: { chars: 0 },
            onDenied: () => undefined,
            onRecord: () => undefined,
          }
          const deps = {
            classify: classifyBrowserHttpRequest,
            resolvePersona: resolvePersonaForBrowserRequest,
          }
          await interceptBrowserRequest(route(`${APP}/home`, 'document', trace), ctx, deps, site)
          await interceptBrowserRequest(route(`${APP}/api/me`, 'fetch', trace), ctx, deps, site)
          return {
            ...QUIESCED_VISIT_OUTCOME,
            status: 200,
            finalUrl: `${APP}/home`,
            title: 'Public',
            domSnippet: 'public',
            xhrRequests: [],
            consoleMessages: [],
          } as unknown as BrowserVisitResult
        },
      },
      close: async () => undefined,
    }),
  })
  // Tier 2: the real broker refuses any persona-authenticated request below it.
  const grant: Grant = {
    tier: 2,
    canRead: (origin: string) => origin === APP,
    audit: () => undefined,
    personas: new Map([['owner', ownerPersona(APP)]]),
  }
  return bindScopedBrowserGrant({ port, grant, allowedOrigins: [APP], maxConcurrent: 1 })
}

/** A fresh loopback target + real broker; the target records the credential each request presented. */
async function harness(t: TestContext) {
  const broker: string[] = []
  const listener = await listenDisposable(t, (req, res) => {
    const auth = req.headers.authorization
    broker.push(auth === undefined ? '-' : auth === `Bearer ${OWNER_TOKEN}` ? 'owner' : `?${auth}`)
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end('<html>public</html>')
  })
  const real = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => real.closeTransport())
  const trace: Trace = { app: listener.origin, broker, routes: [], visit: [], live: [] }
  return { trace, app: listener.origin, runtime: runtimeOf(trace, real) }
}
const OK_ROUTES = ['fulfilled:document', 'fulfilled:fetch']

describe('scoped-browser unauthenticated persona reaches the broker as no persona', () => {
  for (const alias of ['anonymous', 'anon', 'unauthenticated']) {
    test(`browser visit and live page as '${alias}' attach zero credentials and load`, async t => {
      const { trace, app, runtime } = await harness(t)
      const opts = {
        universe: CANONICAL_LOGIN,
        requestGuard: UNGUARDED_REQUESTS,
        onCounter: () => undefined,
        signal: undefined,
      }
      assert.equal((await runtime.visitPage(alias, `${app}/home`, opts)).title, 'Public')
      assert.deepEqual(trace.visit, ['-'], 'the visit request carries no persona')
      assert.deepEqual(trace.broker, ['-', '-'], 'no request on the wire carries a credential')
      assert.deepEqual(trace.routes, OK_ROUTES, 'nothing is aborted')
      await visitLivePage(runtime, alias, `${app}/home`, { kind: 'none' })
      await visitLivePage(runtime, 'owner', `${app}/home`, { kind: 'none' })
      assert.deepEqual(trace.live, [null, 'owner'], 'nor does a live page of the alias')
    })
  }

  test('the bound seam browser runtime strips the alias too', async t => {
    const { trace, app, runtime } = await harness(t)
    await runtime.visitPage('anon', `${app}/home`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      onCounter: () => undefined,
      signal: undefined,
    })
    assert.deepEqual([trace.visit, trace.broker, trace.routes], [['-'], ['-', '-'], OK_ROUTES])
  })

  test('a configured persona speaks for the document and the page fetch; its bearer token rides the fetch alone', async t => {
    const { trace, app, runtime } = await harness(t)
    await runtime.visitPage('owner', `${app}/home`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      onCounter: () => undefined,
      signal: undefined,
    })
    // A browser attaches no `Authorization` to a document it loads: only the page's own fetch carries the token.
    assert.deepEqual(
      [trace.visit, trace.broker, trace.routes],
      [['owner'], ['-', 'owner'], OK_ROUTES],
    )
  })

  test('an unapproved handle reaching the binding is still denied by the broker (fail closed)', async t => {
    const { trace, app, runtime } = await harness(t)
    await runtime.visitPage('mallory', `${app}/home`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      onCounter: () => undefined,
      signal: undefined,
    })
    assert.deepEqual(trace.routes, ['aborted:document', 'aborted:fetch'])
    assert.deepEqual(trace.broker, [], 'the real broker denied before any request reached the wire')
  })
})
