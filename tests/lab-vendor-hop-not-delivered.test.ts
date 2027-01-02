/**
 * A faked vendor page that the browser did not take is reported, and its request is ended: nothing waits for a page that
 * never comes. Both of Kovo's browsers answer a vendor hop, each through its own route handler, the lab gate and the
 * vendor's HTTPS front; the browser is the test's.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { LabVendorRoutes } from '../src/domain.ts'
import type { AuthBrowserContext } from '../src/server/boundary/auth/auth-browser-driver.ts'
import { createAuthWireObserver } from '../src/server/boundary/auth/auth-wire-observer.ts'
import { installFormLoginRouteGuard } from '../src/server/boundary/auth/persona-auth-browser.ts'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { LabVendorSession } from '../src/server/boundary/egress/lab-vendor-route.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { formPolicy } from './helpers/auth-origin-policy-helpers.ts'
import { claimPort } from './helpers/claimed-port.ts'
import { contextStandIn } from './helpers/sign-in-browser-stand-in.ts'
import { routedProvider } from './helpers/sign-in-flow-app.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const APP = 'http://app-a:3000'

/** How the browser fails at each answer of Kovo, if it does. */
interface Browser {
  readonly fulfill?: Error
  readonly abort?: Error
}

function routeOf(url: string, { fulfill, abort }: Browser) {
  const took: string[] = []
  const step = (name: string, failure: Error | undefined) => async () => {
    if (failure !== undefined) throw failure
    took.push(name)
  }
  const request = {
    ...{ url: () => url, method: () => 'GET', resourceType: () => 'document' },
    ...{ headers: () => ({}), postData: () => null, postDataBuffer: () => null },
    ...{ isNavigationRequest: () => true, frame: () => ({ parentFrame: () => null }) },
  }
  const route = {
    ...{ request: () => request, fulfill: step('fulfill', fulfill), abort: step('abort', abort) },
    continue: async () => assert.fail('a vendor hop never continues'),
  }
  return { route, took }
}

type SendHop = (routes: LabVendorRoutes, url: string, browser: Browser) => Promise<string[]>

const signInHop: SendHop = async (routes, url, browser) => {
  type Handler = Parameters<AuthBrowserContext['route']>[1]
  let handler: Handler = async () => assert.fail('no router is installed')
  const context = contextStandIn({
    route: async (_url, installed) => void (handler = installed),
    browser: () => null,
  })
  const policy = formPolicy({ origin: APP, allowLocalLab: true })
  await installFormLoginRouteGuard(
    { timeoutMs: 5_000, browserHostSafety: async () => assert.fail('no vendor is looked up') },
    context,
    {
      ...{ policy, pinnedHosts: new Map(), listedOrigins: new Set<string>(), hidden: () => [] },
      declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
      observer: createAuthWireObserver({
        ...{ policy, exactOriginHeadersOnly: false, recordCustody: false, publicHeaders: [] },
        ...{ onNavigationOrigin: undefined, provenHeaderNames: new Set() },
      }),
      vendor: { routes, session: new LabVendorSession(), secrets: () => [] },
      ...{ onRefusedWrite: () => undefined, onRefusedHop: () => undefined },
    },
  )
  const { route, took } = routeOf(url, browser)
  await handler(route)
  return took
}

const scanHop: SendHop = async (routes, url, browser) => {
  const never = async () => assert.fail('a vendor hop never enters the broker')
  const site: WireTapSite = {
    broker: new RequestBroker({ resolve: never, transport: never }),
    grant: {
      ...{ canRead: origin => origin === APP, audit: () => undefined, tier: 1 },
      ...{ allowLocalLab: true, labVendorRoutes: routes },
    },
    ...{ tier: 1, allowLocalLab: true, assetScope: undefined, pageOrigin: APP, persona: 'admin' },
    ...{ brokerScope: { runId: 'run-lab-vendor' }, beforeWireSend: async () => undefined },
    ...{ quiesceOf: HOP_LEASE_ONLY, requestGuard: { kind: 'unguarded' }, secrets: [] },
    ...{ timeoutMs: 5_000, signal: AbortSignal.timeout(5_000), xhrBodyBudget: { chars: 0 } },
    ...{ onDenied: () => undefined, onRecord: () => undefined },
  }
  const { route, took } = routeOf(url, browser)
  const tapped: WireTapRoute = route
  const deps = {
    classify: classifyBrowserHttpRequest,
    resolvePersona: resolvePersonaForBrowserRequest,
  }
  await interceptBrowserRequest(tapped, { route: async () => undefined }, deps, site)
  return took
}

/** What the browser took of one hop to the vendor, and the failures that were reported. */
async function hop(t: TestContext, send: SendHop, vendor: 'answers' | 'is gone', browser: Browser) {
  const { routes, origin } = await routedProvider(t, 'stripe', () => ({ body: '<p>pay</p>' }))
  assert.ok(routes.kind === 'gate')
  const nobody = { ...routes, proxy: { host: '127.0.0.1', port: await claimPort(t) } }
  const warn = t.mock.method(console, 'warn', () => undefined)
  try {
    const took = await send(vendor === 'answers' ? routes : nobody, `${origin}/pay`, browser)
    return { took, reported: warn.mock.calls.map(call => JSON.parse(String(call.arguments[0]))) }
  } finally {
    warn.mock.restore()
  }
}

const failed = (op: string, detail: string) => ({ type: 'browser.custody.failed', op, detail })
const gone = Object.assign(new Error('closed'), { name: 'TargetClosedError' })

for (const [name, send] of [
  ['sign-in', signInHop],
  ['scan', scanHop],
] as const) {
  test(`the ${name} browser reports a vendor page it did not take, and ends the request`, async t => {
    const broken = { fulfill: new Error('route.fulfill: Protocol error') }
    assert.deepEqual(await hop(t, send, 'answers', broken), {
      took: ['abort'],
      reported: [failed('route_fulfill', 'route.fulfill: Protocol error')],
    })
  })

  test(`the ${name} browser reports a refused vendor request it did not end`, async t => {
    const broken = { abort: new Error('route.abort: Protocol error') }
    assert.deepEqual(await hop(t, send, 'is gone', broken), {
      took: [],
      reported: [failed('route_abort', 'route.abort: Protocol error')],
    })
  })

  test(`the ${name} browser reports nothing of a page it took, or of one that is closed`, async t => {
    assert.deepEqual(await hop(t, send, 'answers', {}), { took: ['fulfill'], reported: [] })
    assert.deepEqual(await hop(t, send, 'is gone', {}), { took: ['abort'], reported: [] })
    const closed = { fulfill: gone, abort: gone }
    assert.deepEqual(await hop(t, send, 'answers', closed), { took: [], reported: [] })
  })
}
