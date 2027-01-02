/**
 * A lab app whose policy says `upgrade-insecure-requests` is served over plain HTTP, so the browser asks for its scripts at
 * `https://`, where nothing answers. Kovo's sign-in and scan browsers are handed the lab page without that one directive
 * (`lab-secure-cookie.ts`); every record keeps the header the app sent, and no other target's page is touched.
 *
 * The production sign-in driver and scan browser run a real headless Chromium against a loopback app under a lab service
 * name; those cases skip (with the launch error) when this node has no Playwright Chromium.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  isGrantedLabOrigin,
  loadLabPagesOverHttp,
} from '../src/server/boundary/auth/lab-secure-cookie.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { LivePageEntry } from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
  ScopedBrowser,
} from '../src/server/boundary/browser/scoped-browser.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { answeredExchangeOf } from '../src/server/boundary/browser/wire-tap-delivery.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import {
  handLabPagesOverHttp,
  responseHeadersAsSent,
} from '../src/server/boundary/browser/cross-site-sent-policy.ts'
import { FORM, signInAt } from './helpers/form-login-driver.ts'
import { PLAIN_LIVE_PAGE } from './helpers/live-page-test-fakes.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CSP = 'content-security-policy'
const LAB = 'http://shop-0123abcd-web:3000'
const POLICY = "default-src 'self'; upgrade-insecure-requests; object-src 'none'"
const WITHOUT = "default-src 'self'; object-src 'none'"
const SESSION = 'sid=lab_session_0123456789abcdef'

const labOnly = isGrantedLabOrigin({ allowLocalLab: true, grant: { canRead: o => o === LAB } })
const handed = (headers: Record<string, string>, origin = LAB, isLab = labOnly) =>
  loadLabPagesOverHttp(isLab)(new URL(`${origin}/login`), headers)

describe('the header a lab page is handed', () => {
  for (const [what, sent, kept] of [
    ['between two directives', POLICY, WITHOUT],
    ['first', "upgrade-insecure-requests; default-src 'self'", "default-src 'self'"],
    [
      'last, after a semicolon',
      "default-src 'self'; upgrade-insecure-requests;",
      "default-src 'self';",
    ],
    ['mixed case', 'img-src *;Upgrade-Insecure-REQUESTS ;font-src *', 'img-src *;font-src *'],
    ['given a value, which browsers ignore', 'upgrade-insecure-requests 1; img-src *', 'img-src *'],
    ['said twice', 'upgrade-insecure-requests; upgrade-insecure-requests; img-src *', 'img-src *'],
    ['in one of several policies', `img-src *, ${POLICY}`, `img-src *, ${WITHOUT}`],
    [
      'a whole policy of several',
      'img-src *, upgrade-insecure-requests, font-src *',
      'img-src *, font-src *',
    ],
    ['the first whole policy', 'upgrade-insecure-requests, font-src *', 'font-src *'],
  ] as const)
    test(`the directive ${what}`, () => {
      assert.deepEqual(handed({ [CSP]: sent, 'x-a': '1' }), { [CSP]: kept, 'x-a': '1' })
    })

  test('a header of nothing else is gone', () => {
    for (const sent of [
      'upgrade-insecure-requests',
      ' Upgrade-Insecure-Requests; ',
      'upgrade-insecure-requests,upgrade-insecure-requests',
    ])
      assert.deepEqual(
        handed({ 'Content-Security-Policy': sent, 'x-a': '1' }),
        { 'x-a': '1' },
        sent,
      )
  })

  test('a policy without the directive keeps its bytes, look-alikes included', () => {
    for (const sent of [
      " default-src  'self' ;; report-uri /upgrade-insecure-requests ;",
      'block-all-mixed-content; x-upgrade-insecure-requests; upgrade-insecure-requests-x',
    ])
      assert.deepEqual(handed({ [CSP]: sent }), { [CSP]: sent })
  })

  test('a report-only policy is never touched', () => {
    const headers = { 'content-security-policy-report-only': POLICY }
    assert.deepEqual(handed(headers), headers)
  })

  test('no other target is: not granted, no lab, https, a public name, a private-LAN address, or loopback', () => {
    const headers = { [CSP]: POLICY }
    const all = { canRead: () => true }
    const anyLab = isGrantedLabOrigin({ allowLocalLab: true, grant: all })
    const noLab = isGrantedLabOrigin({ allowLocalLab: false, grant: all })
    assert.equal(handed(headers, 'http://other-web:3000'), headers)
    assert.equal(handed(headers, LAB, noLab), headers)
    assert.equal(handed(headers, 'https://shop-0123abcd-web:3000', anyLab), headers)
    assert.equal(handed(headers, 'http://app-a.example:3000', anyLab), headers)
    // Chromium itself never upgrades loopback.
    assert.equal(handed(headers, 'http://127.0.0.1:3000', anyLab), headers)
    // A private-LAN address may be a company's own server: never a lab.
    assert.equal(handed(headers, 'http://10.0.0.5:3000', anyLab), headers)
    assert.deepEqual(handed(headers, 'http://other-web:3000', anyLab), { [CSP]: WITHOUT })
  })
})

describe('a cross-site record is read back from Chromium, and keeps the policy the app sent', () => {
  const proxied = (headers: Record<string, string>, origin = LAB) =>
    handLabPagesOverHttp(labOnly)(new URL(`${origin}/login`), headers) as Record<string, string>
  const recordOf = (received: Record<string, string>) => {
    const lines = Object.entries(received).map(([name, value]) => ({ name, value }))
    return responseHeadersAsSent({ kind: 'lossless', lines })
  }
  const linesOf = (headers: Record<string, string>) => ({
    kind: 'lossless',
    lines: Object.entries(headers).map(([name, value]) => ({ name, value })),
  })
  const hostLineOf = (received: Record<string, string>) =>
    Object.keys(received).find(name => name.startsWith('x-kovo-sent-policy-'))!

  test('Chromium gets the shortened policy, the record the one sent', () => {
    for (const [sent, kept] of [
      [POLICY, WITHOUT],
      ['upgrade-insecure-requests', undefined],
      [`frame-ancestors 'self', ${POLICY}`, `frame-ancestors 'self', ${WITHOUT}`],
    ] as const) {
      const headers = { 'x-a': '1', [CSP]: sent }
      const received = proxied(headers)
      assert.equal(received[CSP], kept)
      assert.deepEqual(recordOf(received), linesOf(headers))
    }
  })

  test('nothing is added where nothing was replaced', () => {
    const other = { [CSP]: "default-src 'self'", 'x-a': '1' }
    assert.equal(proxied(other), other)
    const sent = { [CSP]: POLICY }
    for (const origin of ['http://other-web:3000', 'https://shop-0123abcd-web', 'http://a.example'])
      assert.equal(proxied(sent, origin), sent, origin)
    assert.deepEqual(recordOf(sent), linesOf(sent))
  })

  test('a target that echoes the host line back cannot write its own record', () => {
    const earlier = proxied({ [CSP]: 'upgrade-insecure-requests' })
    const name = hostLineOf(earlier)
    for (const origin of [LAB, 'http://other-web:3000']) {
      const echoed = { [CSP]: "frame-ancestors 'none'", [name]: earlier[name]! }
      assert.deepEqual(recordOf(proxied(echoed, origin)), linesOf(echoed))
    }
  })

  test('a host line that cannot be read leaves the record truncated, never lossless', () => {
    const received = proxied({ [CSP]: POLICY })
    const name = hostLineOf(received)
    const truncated = { kind: 'truncated' }
    for (const value of [
      '',
      '!',
      Buffer.from('[{"name":"x-a","value":"1"}]').toString('base64url'),
    ])
      assert.deepEqual(recordOf({ ...received, [name]: value }), truncated, value)
    assert.deepEqual(
      recordOf({ [CSP]: WITHOUT, 'x-kovo-sent-policy-0': received[name]! }),
      truncated,
    )
  })
})

/** The policy the scan browser's page is handed at `origin`, and the one the exchange records (scripted wire). */
async function scannedPolicy(origin: string, allowLocalLab: boolean) {
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: allowLocalLab ? '10.0.0.5' : '93.184.216.34', family: 4 }],
    transport: async () => ({
      ...{ status: 200, body: '<p>home</p>', bodyBytes: 11 },
      headers: { 'content-type': 'text/html', [CSP]: POLICY },
    }),
  })
  const seen: { page?: string | undefined; recorded?: string | undefined; error?: unknown } = {}
  const route: WireTapRoute = {
    request: () => ({
      ...{ url: () => `${origin}/home`, method: () => 'GET', headers: () => ({}) },
      ...{ postData: () => null, resourceType: () => 'document' },
      ...{ isNavigationRequest: () => true, frame: () => ({ parentFrame: () => null }) },
    }),
    abort: async () => undefined,
    fulfill: async res => void (seen.page = res.headers?.[CSP]),
  }
  const site: WireTapSite = {
    ...{ broker, tier: 1, allowLocalLab, assetScope: undefined },
    grant: makeLabGrant(origin, { tier: 1, allowLocalLab }) as unknown as Grant,
    ...{ persona: undefined, pageOrigin: origin, brokerScope: { runId: 'policy-handed' } },
    beforeWireSend: async () => undefined,
    ...{ quiesceOf: HOP_LEASE_ONLY, requestGuard: UNGUARDED_REQUESTS, secrets: [] },
    ...{ timeoutMs: 2_000, signal: AbortSignal.timeout(2_000), xhrBodyBudget: { chars: 0 } },
    onDenied: () => undefined,
    onRecord: (_record, event) => {
      seen.recorded = answeredExchangeOf(event)?.respHeaders[CSP]
      seen.error = event.delivery.kind === 'answered' ? undefined : event.delivery.error
    },
  }
  const deps = {
    classify: classifyBrowserHttpRequest,
    resolvePersona: resolvePersonaForBrowserRequest,
  }
  await interceptBrowserRequest(route, { route: async () => undefined }, deps, site)
  await broker.closeTransport()
  return seen
}

test('the scan browser hands an https page, of a lab or not, the policy as sent', async () => {
  const asSent = { page: POLICY, recorded: POLICY, error: undefined }
  assert.deepEqual(await scannedPolicy('https://shop-0123abcd-web', true), asSent)
  assert.deepEqual(await scannedPolicy('https://app-a.example', false), asSent)
  assert.deepEqual(await scannedPolicy('http://shop-0123abcd-web', true), {
    ...asSent,
    page: WITHOUT,
  })
})

const APP_JS = `document.getElementById('app').innerHTML = ${JSON.stringify(FORM)}`
const PAGE =
  '<!doctype html><title>shell</title><main id="app"></main><script src="/app.js"></script>'

/** A production-mode app whose pages are empty until their script ran; `policies` = its CSP lines, one per header. */
async function scriptedApp(t: TestContext, policies: readonly string[]) {
  const seen: string[] = []
  const server = http.createServer((req, res) => {
    req.resume()
    seen.push(`${req.method} ${req.url}`)
    if (req.url === '/app.js')
      return void res.writeHead(200, { 'content-type': 'text/javascript' }).end(APP_JS)
    if (req.method === 'POST')
      return void res
        .writeHead(303, { location: '/home', 'set-cookie': `${SESSION}; Path=/; HttpOnly` })
        .end()
    res.setHeader(CSP, policies)
    res
      .writeHead(200, { 'content-type': 'text/html' })
      .end(req.url === '/home' ? '<p>Signed in</p>' : PAGE)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(async () => {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  })
  return { origin: `http://shop-0123abcd-web:${(server.address() as AddressInfo).port}`, seen }
}

/** The scan browser of a lab run on `origin`, whose name resolves to loopback, and what its recorder was given. */
function scanOf(t: TestContext, origin: string) {
  const recorded: BrokerExchangeResult[] = []
  const scoped = new ScopedBrowser(
    new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] }),
  )
  t.after(() => scoped.close())
  const grant = makeLabGrant(origin, { tier: 2 }) as unknown as Grant
  const runtime = bindLiveSeamBrowser(scoped, grant, [origin], exchange => {
    recorded.push(exchange)
    return `ex_${recorded.length}`
  })
  if (runtime === null) throw new Error('the live browser seam did not bind')
  const openLive = (entry: LivePageEntry) =>
    runtime.openLivePage('anonymous', {
      ...{ signal: new AbortController().signal, universe: CANONICAL_LOGIN },
      ...{ quiesceOf: HOP_LEASE_ONLY, requestGuard: UNGUARDED_REQUESTS, dialogNonces: () => [] },
      ...{ entry, jar: { jar: 'lease' }, ...PLAIN_LIVE_PAGE },
    })
  return { runtime, recorded, openLive }
}

describe("a lab app's page that needs its script, in a real Chromium", () => {
  let missing: string | null = null
  before(async () => {
    try {
      const options = buildPlaywrightChromiumLaunchOptions()
      await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
    } catch (err) {
      missing = `no Playwright Chromium on this node: ${String(err)}`
    }
  })

  for (const [what, policies] of [
    ['one header', [POLICY]],
    ['the directive alone', ['upgrade-insecure-requests']],
    ['repeated headers', ["default-src 'self'", 'Upgrade-Insecure-Requests; img-src *']],
  ] as const)
    test(`the sign-in browser loads the form's script and signs in (${what})`, async t => {
      if (missing !== null) return t.skip(missing)
      const app = await scriptedApp(t, policies)
      const session = await signInAt(app.origin)
      assert.ok(!(session instanceof Error), String(session))
      assert.ok(session.value.includes(SESSION))
      assert.ok(app.seen.includes('GET /app.js'))
    })

  test('the rest of the policy still holds: a script it forbids stays blocked', async t => {
    if (missing !== null) return t.skip(missing)
    const app = await scriptedApp(t, ["script-src 'none'; upgrade-insecure-requests"])
    const { openLive } = scanOf(t, app.origin)
    const page = await openLive({ kind: 'navigate' })
    await page.goto(`${app.origin}/login`, { waitUntil: 'networkidle' })
    assert.equal(await page.locator('input').count(), 0)
    await page.close()
    assert.ok(!app.seen.includes('GET /app.js'))
  })

  test('the scan browser loads it, and the recorded response keeps the header and its finding', async t => {
    if (missing !== null) return t.skip(missing)
    const app = await scriptedApp(t, ['upgrade-insecure-requests'])
    const { runtime, recorded } = scanOf(t, app.origin)
    const visit = await runtime.visitPage('anonymous', `${app.origin}/login`, {
      ...{
        universe: CANONICAL_LOGIN,
        requestGuard: UNGUARDED_REQUESTS,
        onCounter: () => undefined,
        timeoutMs: 15_000,
        signal: undefined,
      },
    })
    assert.match(visit.domHtml, /name="username"/, 'the script drew the form')
    assert.ok(app.seen.includes('GET /app.js'))
    const document = recorded.find(exchange => exchange.pathAndQuery === '/login')
    assert.equal(document?.respHeaders[CSP], 'upgrade-insecure-requests')
    assert.equal(document?.observation.contentSecurityPolicy, 'enforced')
    assert.equal(document?.observation.frameProtection, 'absent')
  })

  for (const kind of ['navigate', 'sealed'] as const)
    test(`${kind === 'navigate' ? 'a live page' : 'the stored page replayed for a proof'} loads it`, async t => {
      if (missing !== null) return t.skip(missing)
      const app = await scriptedApp(t, [POLICY])
      const { openLive, recorded } = scanOf(t, app.origin)
      const url = `${app.origin}/login`
      const headers = [
        ['content-type', 'text/html'],
        [CSP, "default-src 'self'"],
        [CSP, POLICY],
      ] as const
      const document = { exchangeRef: 'ex-stored', url, status: 200, body: PAGE, headers }
      const page = await openLive(kind === 'sealed' ? { kind, document } : { kind })
      await page.goto(url, { waitUntil: 'networkidle' })
      assert.equal(await page.locator('input').count(), 2, 'the script drew the form')
      await page.close()
      assert.ok(app.seen.includes('GET /app.js'))
      // The stored page is Kovo's own answer; a live one is recorded as the app sent it.
      const documents = recorded.filter(exchange => exchange.pathAndQuery === '/login')
      const asSent = documents.map(exchange => exchange.respHeaders[CSP])
      assert.deepEqual(asSent, kind === 'sealed' ? [] : [POLICY])
    })
})
