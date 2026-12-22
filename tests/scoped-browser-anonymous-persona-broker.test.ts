/**
 * Unauthenticated `kovo.browser` visits reach the broker with NO persona (`kovo.http` parity). The
 * shared scoped-browser grant binding strips `anonymous` / `anon` / `unauthenticated` before the visit request, so the
 * WireTap never hands the broker a handle no vault entry backs. Before the fix the handle rode every same-origin
 * request, the broker failed to resolve it (BrokerDenied), and the WireTap aborted the page document itself.
 *
 * Hermetic, defensive QA only: the REAL grant binding + REAL WireTap interceptor over a fake broker that resolves
 * personas like `broker-http` (unknown handle => BrokerDenied). No Chromium, no network, well under 5s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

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
import type {
  BrokerExchangeResult,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import { createProveBrowserApi } from '../src/server/verify/coding-prove/prove-browser.ts'
import { testBrowserCustody } from './helpers/prove-browser-custody.ts'
import { UNGUARDED_REQUESTS } from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'

const APP = 'https://app.anon-parity.example'
const APPROVED = new Set(['owner'])

interface Trace {
  /** Persona each broker call carried (`-` = none). */
  readonly broker: string[]
  /** Per-request WireTap disposition (`fulfilled` | `aborted`). */
  readonly routes: string[]
  /** `persona` on the visit request / lease scope the grant binding handed the port (`-` = absent). */
  readonly visit: string[]
}

function route(url: string, resourceType: string, trace: Trace): WireTapRoute {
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

/** Resolves personas the way `broker-http` does: a handle the run grant does not approve is BrokerDenied. */
function brokerOf(trace: Trace): RequestBroker {
  return {
    executeHttp: async (req: { pathAndQuery: string; persona?: string }) => {
      trace.broker.push(req.persona ?? '-')
      if (req.persona !== undefined && !APPROVED.has(req.persona)) {
        throw new BrokerDenied(`Persona "${req.persona}" is not approved for this run.`)
      }
      return {
        origin: APP,
        method: 'GET',
        pathAndQuery: req.pathAndQuery,
        status: 200,
        mediaType: 'text/html',
        respHeaders: { 'content-type': 'text/html' },
        reqHeaders: {},
        body: '<html>public</html>',
        setCookies: [],
        redirectOrigins: [APP],
      } as unknown as BrokerExchangeResult
    },
    sessionCookiesForBrowser: () => [],
  } as unknown as RequestBroker
}

/** A BrowserPort whose visit drives the REAL WireTap interceptor with the site the isolated visit builds. */
function runtimeOf(trace: Trace) {
  const broker = brokerOf(trace)
  const ctx: WireTapContext = { addInitScript: async () => undefined, route: async () => undefined }
  const port = createBrowserPort({
    openBrowser: async () => ({
      browser: {
        openLivePage: unexpectedHandleLivePage,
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
  const grant = {
    canRead: (origin: string) => origin === APP,
    audit: () => undefined,
    scopePolicy: undefined,
  } as unknown as Grant
  return bindScopedBrowserGrant({ port, grant, allowedOrigins: [APP], maxConcurrent: 1 })
}

const trace = (): Trace => ({ broker: [], routes: [], visit: [] })
const OK_ROUTES = ['fulfilled:document', 'fulfilled:fetch']

describe('scoped-browser unauthenticated persona reaches the broker as no persona', () => {
  for (const alias of ['anonymous', 'anon', 'unauthenticated']) {
    test(`kovo.browser visit + session as '${alias}' attach zero credentials and load`, async () => {
      const t = trace()
      const api = createProveBrowserApi({
        browserPort: runtimeOf(t),
        emitCounter: () => undefined,
        onCapturedExchange: () => undefined,
        allowedOrigins: [APP],
        personas: ['owner'],
        custody: testBrowserCustody(),
      })
      assert.equal((await api.visit(alias, '/home')).title, 'Public')
      await api.session(alias, '/home', [{ kind: 'click', selector: '#go' }])
      assert.deepEqual(t.visit, ['-', '-'], 'the visit request carries no persona')
      assert.deepEqual(t.broker, ['-', '-', '-', '-'], 'no broker call names a persona')
      assert.deepEqual(t.routes, [...OK_ROUTES, ...OK_ROUTES], 'nothing is aborted')
    })
  }

  test('the bound seam browser runtime strips the alias too', async () => {
    const t = trace()
    await runtimeOf(t).visitPage('anon', `${APP}/home`, { requestGuard: UNGUARDED_REQUESTS })
    assert.deepEqual([t.visit, t.broker, t.routes], [['-'], ['-', '-'], OK_ROUTES])
  })

  test('a configured persona still rides every same-origin request to the broker', async () => {
    const t = trace()
    await runtimeOf(t).visitPage('owner', `${APP}/home`, { requestGuard: UNGUARDED_REQUESTS })
    assert.deepEqual([t.visit, t.broker, t.routes], [['owner'], ['owner', 'owner'], OK_ROUTES])
  })

  test('an unapproved handle reaching the binding is still denied by the broker (fail closed)', async () => {
    const t = trace()
    await runtimeOf(t).visitPage('mallory', `${APP}/home`, { requestGuard: UNGUARDED_REQUESTS })
    assert.deepEqual(t.routes, ['aborted:document', 'aborted:fetch'])
  })
})
