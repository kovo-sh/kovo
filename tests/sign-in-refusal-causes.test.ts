/**
 * Each request Kovo refuses in a sign-in keeps the rule that refused it: a redirect refused for its address is not blamed on
 * the rule for what a page may write, and the advice (`kovo persona test`) follows. The production CDP gate, write gate and
 * recorder, in some cases with the production router's rules for a redirect; the test says what CDP says. Two cases run the
 * production sign-in browser (skipped, with the launch error, when this node has no Playwright Chromium).
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { ok } from '../src/server/core/fx/result.ts'
import type { AuthBrowserContext } from '../src/server/boundary/auth/auth-browser-driver.ts'
import { createAuthWireObserver } from '../src/server/boundary/auth/auth-wire-observer.ts'
import { SignInCustodyGate } from '../src/server/boundary/auth/form-login-write-guard.ts'
import { installFormLoginRouteGuard } from '../src/server/boundary/auth/persona-auth-browser.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { createSignInBlockRecorder } from '../src/server/boundary/auth/sign-in-blocked-requests.ts'
import { attachSignInCdpGate } from '../src/server/boundary/auth/sign-in-cdp-gate.ts'
import { ListedHostGate } from '../src/server/boundary/auth/sign-in-listed-hosts.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { LabVendorSession } from '../src/server/boundary/egress/lab-vendor-route.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { formPolicy } from './helpers/auth-origin-policy-helpers.ts'
import { FORM, signInAt } from './helpers/form-login-driver.ts'
import { blockedSignInReason, withCause } from './helpers/sign-in-cause.ts'
import { signInFlowApp } from './helpers/sign-in-flow-app.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const cli: any = await import(
  pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src/persona-sign-in-observed.mjs'))
    .href
)
const APP = 'http://app-a:3000'
const ELSEWHERE = 'https://other.example.test/welcome'
const WHY = '"https://other.example.test" is no origin the sign-in may navigate to'

interface Hop {
  readonly url: string
  readonly method?: string
  readonly type?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly redirectedFrom?: string
}

/** A sign-in browser whose page announces what it sends; the test pauses its requests as CDP does. */
function scriptedBrowser() {
  const blocks = createSignInBlockRecorder()
  let announce: (request: unknown) => void = () => undefined
  blocks.attach({
    on: (_event: string, listener: typeof announce) => void (announce = listener),
  })
  let onPaused: (hop: unknown) => void = () => undefined
  const told = new Map<string, (how: string) => void>()
  const session = {
    send: async (method: string, { requestId = '' }: { requestId?: string } = {}) =>
      told.get(requestId)?.(method),
    on: (event: string, listener: typeof onPaused) => {
      if (event === 'Fetch.requestPaused') onPaused = listener
    },
    detach: async () => undefined,
  }
  const context = {
    route: async () => undefined,
    browser: () => ({ newBrowserCDPSession: async () => session }),
    newCDPSession: async () => session,
    cookies: async () => [{ name: 'sid', value: 'held-1' }],
  } as unknown as AuthBrowserContext
  let hops = 0
  const ask = async ({ url, method = 'GET', type = 'Document', headers = {}, ...hop }: Hop) => {
    const requestId = `hop-${++hops}`
    announce({ url: () => url, resourceType: () => type.toLowerCase() })
    const { promise, resolve: answer } = Promise.withResolvers<string>()
    told.set(requestId, answer)
    onPaused({
      ...{ requestId, networkId: requestId, frameId: 'main', resourceType: type },
      ...(hop.redirectedFrom === undefined ? {} : { redirectedRequestId: hop.redirectedFrom }),
      request: { url, method, headers },
    })
    return await promise
  }
  return { ask, blocks, context }
}

const NO_HEADERS = { operator: asRawCallerHeaders({}), lab: [] }

/** The CDP gate alone, which refuses every redirect to {@link ELSEWHERE}. */
async function gatedBrowser() {
  const { ask, blocks, context } = scriptedBrowser()
  const writes = new SignInCustodyGate({ allowLocalLab: true })
  await attachSignInCdpGate(context, {
    ...{ writes, timeoutMs: 1_000, hidden: () => [] },
    destinationOf: url => (url.origin === APP ? 'exact' : 'other'),
    refusesHop: async ({ url }) =>
      url.href === ELSEWHERE ? { reason: WHY, refusedBy: 'origin_limit', overHttps: false } : null,
    declaredHeaders: NO_HEADERS,
    observeRefusedWrite: () => undefined,
    onRefusedWrite: blocks.onRefusedWrite,
    listedHosts: new ListedHostGate(new Set(), 1_000),
  })
  return { ask, blocks, writes }
}

/** The router's own rules for a redirect, for an account of the lab app {@link APP} whose host is at `addresses`. */
async function routedBrowser(addresses: readonly string[], pinned: readonly string[] = addresses) {
  const { ask, blocks, context } = scriptedBrowser()
  const policy = formPolicy({ origin: APP, allowLocalLab: true })
  await installFormLoginRouteGuard(
    {
      timeoutMs: 1_000,
      browserHostSafety: async () => ok({ safe: addresses.length > 0, addresses: [...addresses] }),
    },
    context,
    {
      ...{ policy, pinnedHosts: new Map([['app-a', pinned]]), declaredHeaders: NO_HEADERS },
      observer: createAuthWireObserver({
        ...{ policy, exactOriginHeadersOnly: false, recordCustody: false, publicHeaders: [] },
        ...{ onNavigationOrigin: undefined, provenHeaderNames: new Set() },
      }),
      vendor: { routes: { kind: 'none' }, session: new LabVendorSession(), secrets: () => [] },
      ...{ onRefusedWrite: blocks.onRefusedWrite, onRefusedHop: blocks.onRefusedHop },
      ...{ listedOrigins: new Set<string>(), hidden: () => [] },
    },
  )
  return { ask, blocks }
}

/** What `kovo persona test` advises for these refusals. */
const adviceFor = (blockedRequests: unknown): string => {
  const seen = cli.parseSignInObservation(withCause({ step: 'completion', blockedRequests }))
  const update = cli.blockedByKovo(seen) ? { kind: 'current' } : null
  return cli.signInObservationFix(seen, ['ada'], 'project-1', update)[0].text
}

test('a redirect refused for its address says so, and its advice is about that address', async () => {
  const { ask, blocks } = await gatedBrowser()
  assert.equal(await ask({ url: ELSEWHERE, redirectedFrom: 'job-0' }), 'Fetch.failRequest')
  const blocked = blocks.blockedRequests([])
  assert.deepEqual(
    blocked.map(({ url, refusedBy, reason, needed }) => ({ url, refusedBy, reason, needed })),
    [{ url: ELSEWHERE, refusedBy: 'redirect_address', reason: WHY, needed: true }],
  )
  const said = blockedSignInReason(blocked) ?? ''
  assert.match(
    said,
    /^Kovo did not follow a redirect of the sign-in to https:\/\/other\.example\.test\/welcome /,
  )
  assert.ok(said.includes(WHY), said)
  assert.doesNotMatch(said, /credentials|Kovo problem/)
  const advice = adviceFor(blocked)
  assert.match(advice, /redirect.*https:\/\/other\.example\.test.*--origin/)
  assert.doesNotMatch(advice, /what a sign-in page may send/)
})

test('a redirect to the https form of the lab address is not advised to add that address', async () => {
  const { ask, blocks } = await routedBrowser(['10.0.0.5'])
  const url = 'https://app-a:3000/home'
  assert.equal(await ask({ url, redirectedFrom: 'job-0' }), 'Fetch.failRequest')
  const blocked = blocks.blockedRequests([])
  assert.deepEqual(
    blocked.map(({ url: at, refusedBy, needed }) => ({ at, refusedBy, needed })),
    [{ at: url, refusedBy: 'kovo', needed: true }],
  )
  const said = blockedSignInReason(blocked) ?? ''
  assert.match(
    said,
    /http:\/\/app-a:3000 answers only http\)\. The app has to use its http address/,
  )
  assert.doesNotMatch(said, /Kovo problem/)
  const advice = adviceFor(blocked)
  assert.doesNotMatch(advice, /--origin/)
  assert.match(
    advice,
    /answers only http, the app leads to https: make the app use its http address/,
  )
})

test('a redirect to an address of the account that changed or is gone is not advised to add it', async () => {
  for (const [addresses, why] of [
    [[], /does not resolve/],
    [['10.0.0.6'], /no longer resolves to its pinned address/],
  ] as const) {
    const { ask, blocks } = await routedBrowser(addresses, ['10.0.0.5'])
    assert.equal(await ask({ url: `${APP}/home`, redirectedFrom: 'job-0' }), 'Fetch.failRequest')
    const blocked = blocks.blockedRequests([])
    assert.deepEqual(
      blocked.map(({ refusedBy, needed }) => ({ refusedBy, needed })),
      [{ refusedBy: 'kovo', needed: true }],
    )
    assert.match(blocked[0]?.reason ?? '', why)
    assert.doesNotMatch(adviceFor(blocked), /--origin/)
  }
})

test("the router's origin limit on a redirect is still advised to add the origin", async () => {
  const { ask, blocks } = await routedBrowser(['10.0.0.5'])
  assert.equal(await ask({ url: ELSEWHERE, redirectedFrom: 'job-0' }), 'Fetch.failRequest')
  const blocked = blocks.blockedRequests([])
  assert.deepEqual(
    blocked.map(({ refusedBy, needed }) => ({ refusedBy, needed })),
    [{ refusedBy: 'redirect_address', needed: true }],
  )
  assert.match(adviceFor(blocked), /--origin https:\/\/other\.example\.test/)
})

test('a refused write stays the write rule, also beside a refused redirect to the same address', async () => {
  const { ask, blocks, writes } = await gatedBrowser()
  const order = { url: `${APP}/api/orders`, type: 'Fetch' }
  await writes.withSubmit({ kind: 'handoff' }, 5, async () => {
    const signed = { ...order, method: 'POST', headers: { 'x-api-key': 'k-1' } }
    assert.equal(await ask(signed), 'Fetch.failRequest')
  })
  const [refused, ...more] = blocks.blockedRequests([])
  assert.deepEqual([refused?.refusedBy, refused?.needed, more.length], ['write_gate', true, 0])
  assert.match(adviceFor([refused]), /what a sign-in page may send/)
  // Two rules about one address are two refusals.
  const redirect = { kind: 'redirect', refusedBy: 'origin_limit', overHttps: false } as const
  blocks.onRefusedWrite({ ...redirect, url: new URL(order.url), reason: WHY })
  assert.deepEqual(
    blocks.blockedRequests([]).map(({ refusedBy }) => refusedBy),
    ['write_gate', 'redirect_address'],
  )
})

test('a redirect that a control led to stays listed, whatever refused it, and cost the sign-in nothing', async () => {
  const { ask, blocks } = await routedBrowser([], ['10.0.0.5'])
  const undo = blocks.checkpoint()
  await ask({ url: `${APP}/home`, redirectedFrom: 'job-0' })
  undo()
  assert.deepEqual(
    blocks.blockedRequests([]).map(({ refusedBy, needed }) => [refusedBy, needed]),
    [['kovo', false]],
  )
})

test("a worker's script is refused by neither rule", async () => {
  const { ask, blocks } = await gatedBrowser()
  const headers = { 'sec-fetch-dest': 'serviceworker' }
  await ask({ url: `${APP}/sw.js`, type: 'Script', headers })
  const [refused] = blocks.blockedRequests([])
  assert.deepEqual([refused?.refusedBy, refused?.needed], ['kovo', false])
})

/** Sign in, in Chromium, to an app that answers the sign-in with a redirect to `to`; null when there is no Chromium. */
async function signInLedTo(t: TestContext, to: (origin: string) => string) {
  try {
    const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
      buildPlaywrightChromiumLaunchOptions(),
    )
    await browser.close()
  } catch (err) {
    t.skip(`no Playwright Chromium on this node: ${String(err)}`)
    return null
  }
  const app = await signInFlowApp(t, {
    'GET /login': { body: FORM },
    'POST /login': () => ({ status: 303, headers: { location: to(app.origin) } }),
  })
  const failed = await signInAt(app.origin)
  assert.ok(failed instanceof PersonaAuthError, String(failed))
  return { failed, origin: app.origin }
}

test('in Chromium, an app that sends its signed-in page elsewhere is told where', async t => {
  const led = await signInLedTo(t, () => ELSEWHERE)
  if (led === null) return
  const { failed } = led
  assert.match(
    failed.message,
    /^Kovo did not follow a redirect of the sign-in to https:\/\/other\./,
  )
  const refused = failed.observation?.blockedRequests.map(({ refusedBy }) => refusedBy)
  assert.deepEqual(refused, ['redirect_address'])
})

test('in Chromium, an app that sends its signed-in page to https of its own lab address is told so', async t => {
  const led = await signInLedTo(t, origin => `${origin.replace('http:', 'https:')}/home`)
  if (led === null) return
  const { failed, origin } = led
  assert.ok(
    failed.message.includes(`the lab's address ${origin} answers only http`),
    failed.message,
  )
  const blocked = failed.observation?.blockedRequests ?? []
  assert.deepEqual(
    blocked.map(({ refusedBy, needed }) => ({ refusedBy, needed })),
    [{ refusedBy: 'kovo', needed: true }],
  )
  const advice = adviceFor(blocked)
  assert.doesNotMatch(advice, /--origin/)
  assert.match(advice, /answers only http/)
})
