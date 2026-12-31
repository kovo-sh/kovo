/**
 * The CORS preflight in the scan browser, case by case against the same Chromium without interception: what the page
 * reads, and which requests the other app receives, must be the same. The other app answers each preflight, and each
 * request, with the `Access-Control-Allow-*` headers its URL names, so one page covers the apps that permit and refuse.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import {
  createSubresourcePinStore,
  PassiveSubresourceGate,
} from '../src/server/boundary/browser/passive-subresource-gate.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { HOP_LEASE_ONLY, type WireTapRoute } from '../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { bindLiveSeamBrowser } from '../src/server/engine/live-seam-browser.ts'
import { PLAIN_LIVE_PAGE } from './helpers/live-page-test-fakes.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

interface Case {
  readonly name: string
  /** `Access-Control-Allow-<key>` of every answer; `ORIGIN` echoes the request's own origin. */
  readonly allow: Readonly<Record<string, string>>
  readonly preflightStatus?: number
  readonly init: RequestInit
  readonly reads: 'read' | 'refused'
  /** The other app receives the request itself (never counting its preflight). */
  readonly arrives: boolean
}

const JSON_POST = { method: 'POST', body: '{}', headers: { 'content-type': 'application/json' } }
const ANY = { origin: '*', methods: '*', headers: '*' }
const EXACT = { origin: 'ORIGIN', credentials: 'true', methods: 'PUT, DELETE', headers: 'x-app' }
const CASES: readonly Case[] = [
  {
    ...{ name: 'json_post_any', allow: ANY, init: JSON_POST },
    ...{ reads: 'read', arrives: true },
  },
  {
    ...{ name: 'json_post_no_headers', allow: { origin: '*' }, init: JSON_POST },
    ...{ reads: 'refused', arrives: false },
  },
  {
    ...{ name: 'delete_exact', allow: EXACT, reads: 'read', arrives: true },
    init: { method: 'DELETE', credentials: 'include', headers: { 'X-App': '1' } },
  },
  {
    ...{ name: 'delete_other_method', allow: { ...EXACT, methods: 'PUT' } },
    ...{ init: { method: 'DELETE' }, reads: 'refused', arrives: false },
  },
  {
    ...{ name: 'delete_wrong_case', allow: { ...EXACT, methods: 'delete' } },
    ...{ init: { method: 'DELETE' }, reads: 'refused', arrives: false },
  },
  {
    ...{ name: 'delete_other_origin', allow: { ...EXACT, origin: 'https://app-b.example' } },
    ...{ init: { method: 'DELETE' }, reads: 'refused', arrives: false },
  },
  {
    ...{ name: 'delete_status', allow: EXACT, preflightStatus: 404 },
    ...{ init: { method: 'DELETE' }, reads: 'refused', arrives: false },
  },
  {
    ...{ name: 'include_wildcard', allow: ANY, reads: 'refused', arrives: false },
    init: { method: 'DELETE', credentials: 'include' },
  },
  {
    ...{ name: 'include_not_allowed', allow: { ...EXACT, credentials: 'false' } },
    ...{ init: { method: 'DELETE', credentials: 'include' }, reads: 'refused', arrives: false },
  },
  {
    ...{ name: 'authorization_wildcard', allow: ANY, reads: 'read', arrives: true },
    init: { headers: { authorization: 'Bearer page-token' } },
  },
  {
    ...{ name: 'simple_post_unpermitted', allow: {}, reads: 'refused', arrives: true },
    init: { method: 'POST', body: 'a=1', headers: { 'content-type': 'text/plain' } },
  },
  {
    ...{ name: 'simple_get_permitted', allow: { origin: '*' }, init: {} },
    ...{ reads: 'read', arrives: true },
  },
  {
    ...{ name: 'include_get_wildcard', allow: { origin: '*' }, init: { credentials: 'include' } },
    ...{ reads: 'refused', arrives: true },
  },
]
const EXPECTED = {
  reads: Object.fromEntries(CASES.map(c => [c.name, c.reads])),
  loads: { no_cors_script: 'ran', no_cors_fetch: 'opaque', cors_script: 'failed', form: 'sent' },
  arrived: [
    ...CASES.filter(c => c.arrives).map(c => c.name),
    ...['no_cors_script', 'no_cors_fetch', 'cors_script', 'form'],
  ].sort(),
}

async function serve(t: TestContext, app: (req: IncomingMessage, res: ServerResponse) => void) {
  const server = createServer(app)
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

interface Arrival {
  readonly name: string
  readonly cookie: string
}

/** Whether the page holds a cookie of its own that the other app's host shares (cookies ignore the port). */
type PageCookie = 'script_readable_cookie' | 'no_cookie'

async function twoApps(t: TestContext, pageCookie: PageCookie) {
  const arrivals: Arrival[] = []
  const preflightCookies: string[] = []
  const other = await serve(t, (req, res) => {
    const name = (req.url ?? '/').slice(1)
    const spec = CASES.find(c => c.name === name)
    const allow = Object.entries(spec?.allow ?? {}).map(([key, value]) => [
      `access-control-allow-${key}`,
      value === 'ORIGIN' ? (req.headers.origin ?? '') : value,
    ])
    if (req.method === 'OPTIONS') {
      if (req.headers.cookie !== undefined) preflightCookies.push(name)
      const status = spec?.preflightStatus ?? 204
      return void res.writeHead(status, Object.fromEntries(allow)).end()
    }
    arrivals.push({ name, cookie: req.headers.cookie ?? '' })
    const type = name.endsWith('_script') ? 'text/javascript' : 'text/plain'
    const body = `globalThis.ran = ${JSON.stringify(name)}`
    res.writeHead(200, { 'content-type': type, ...Object.fromEntries(allow) }).end(body)
  })
  const own = await serve(t, (_req, res) => {
    const cases = JSON.stringify(CASES.map(({ name, init }) => ({ name, init })))
    res.writeHead(200, { 'content-type': 'text/html' }).end(
      `<!doctype html><iframe name="sink"></iframe>
      <form id="f" method="post" target="sink" action="${other}/form"><input name="a" value="1"></form><script>
      ${pageCookie === 'no_cookie' ? '' : "document.cookie = 'theme=dark'"}
      const script = (name, cors) => new Promise(done => {
        const s = document.createElement('script')
        if (cors) s.crossOrigin = 'anonymous'
        s.onload = () => done(globalThis.ran === name ? 'ran' : 'loaded'); s.onerror = () => done('failed')
        s.src = '${other}/' + name; document.body.append(s)
      })
      const form = () => new Promise(done => {
        const sink = document.querySelector('iframe')
        sink.onload = () => done('sent'); document.getElementById('f').submit()
      })
      addEventListener('load', async () => {
        const reads = {}, loads = {}
        for (const { name, init } of ${cases})
          reads[name] = await fetch('${other}/' + name, init).then(r => r.text()).then(() => 'read', () => 'refused')
        loads.no_cors_script = await script('no_cors_script', false)
        loads.cors_script = await script('cors_script', true)
        loads.no_cors_fetch = await fetch('${other}/no_cors_fetch', { mode: 'no-cors' }).then(r => r.type)
        loads.form = await form()
        const p = document.createElement('p'); p.id = 'done'
        p.textContent = JSON.stringify({ reads, loads })
        document.body.append(p)
      })</script>`,
    )
  })
  return { own, other, arrivals, preflightCookies }
}

interface Page {
  goto(url: string): Promise<unknown>
  locator(s: string): { textContent(): Promise<string | null>; waitFor(o: object): Promise<void> }
}
const seenBy = async (page: Page, origin: string) => {
  await page.goto(`${origin}/`)
  await page.locator('#done').waitFor({ state: 'attached' })
  return JSON.parse((await page.locator('#done').textContent()) ?? 'null')
}

describe('cross-origin requests the other app permits, or does not', () => {
  const { reads, loads } = EXPECTED

  test('plain Chromium', async t => {
    const { own, arrivals } = await twoApps(t, 'no_cookie')
    const browser = await launchPlaywrightChromium<{
      close(): Promise<void>
      newPage(): Promise<Page>
    }>(buildPlaywrightChromiumLaunchOptions({ env: process.env }))
    t.after(() => browser.close())
    const seen = await seenBy(await browser.newPage(), own)
    assert.deepEqual({ ...seen, arrived: arrivals.map(a => a.name).sort() }, EXPECTED)
  })

  const inScanBrowser = async (t: TestContext, pageCookie: PageCookie) => {
    const { own, other, arrivals, preflightCookies } = await twoApps(t, pageCookie)
    const viewer = {
      ...{ id: 'p_viewer', handle: 'viewer', roleLabel: 'viewer', tenantRef: 'org-a' },
      ...{ privilege: 'member', originAllowlist: [own, other], canaryMarkers: [] },
      ...{ authKind: 'cookie', headerName: 'Cookie', secret: 'sid=scanBrowserPreflight42' },
    } as unknown as ResolvedPersona
    const grant = {
      ...makeLabGrant(own, { tier: 3, personas: new Map([['viewer', viewer]]) }),
      canRead: (o: string) => o === own || o === other,
      isStateChangeApproved: () => ({ kind: 'approved' }),
    } as unknown as Grant
    const scoped = new ScopedBrowser(new RequestBroker({ rejectUnauthorized: false }))
    t.after(() => scoped.close())
    const recorded: Readonly<Record<string, string>>[] = []
    const runtime = bindLiveSeamBrowser(scoped, grant, [own, other], ex => {
      if (ex.pathAndQuery === '/simple_post_unpermitted') recorded.push(ex.respHeaders)
      return 'ex'
    })
    assert.ok(runtime !== null)
    const page = await runtime.openLivePage('viewer', {
      signal: new AbortController().signal,
      universe: CANONICAL_LOGIN,
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: UNGUARDED_REQUESTS,
      dialogNonces: () => ['scanBrowserPreflightNonce0123456789abcdef'],
      entry: { kind: 'navigate' },
      jar: { jar: 'lease' },
      ...PLAIN_LIVE_PAGE,
    })
    t.after(() => page.close())
    const seen = await seenBy(page as unknown as Page, own)
    assert.deepEqual({ reads: seen.reads, loads: seen.loads }, { reads, loads })
    assert.deepEqual(preflightCookies, [], 'a preflight carries no credentials')
    const cookieOf = (name: string) => arrivals.find(a => a.name === name)?.cookie
    assert.match(cookieOf('delete_exact') ?? '', /sid=/, 'the app permits credentials')
    assert.equal(
      cookieOf('json_post_any'),
      '',
      'a wildcard permits the request without cookies only',
    )
    assert.equal(recorded.length, 1)
    assert.equal('access-control-allow-origin' in recorded[0]!, false, 'the record is verbatim')
    return arrivals
  }

  test('the scan browser, when Chromium shows which requests carry credentials', async t => {
    const arrivals = await inScanBrowser(t, 'script_readable_cookie')
    assert.deepEqual(arrivals.map(a => a.name).sort(), EXPECTED.arrived)
  })

  // Chromium tells an interceptor of `credentials: 'include'` only by the cookies it attached, and the host keeps
  // `HttpOnly` ones out of it. Such a request, permitted only without credentials, is sent without any: never the
  // persona's, and the page still cannot read the answer.
  test('the scan browser, when it cannot: the undecided requests arrive without cookies', async t => {
    const arrivals = await inScanBrowser(t, 'no_cookie')
    const undecided = arrivals.filter(a => !EXPECTED.arrived.includes(a.name))
    assert.deepEqual(undecided, [
      { name: 'include_wildcard', cookie: '' },
      { name: 'include_not_allowed', cookie: '' },
    ])
    const decided = arrivals.filter(a => !undecided.includes(a)).map(a => a.name)
    assert.deepEqual(decided.sort(), EXPECTED.arrived)
  })
})

test('a pinned subresource is judged by each request, not by the one that pinned it', async () => {
  const grant = makeLabGrant('https://app-a.example', { canRead: () => false }) as unknown as Grant
  const href = 'https://cdn.example/lib.js'
  const gate = new PassiveSubresourceGate({
    grant,
    assetScope: () => undefined,
    allowLocalLab: false,
    ledger: {
      referenceFor: () => ({ href, kind: 'script', integrity: null }),
      recordPinned: () => undefined,
    } as unknown as ConstructorParameters<typeof PassiveSubresourceGate>[0]['ledger'],
    pins: createSubresourcePinStore().valueFor(grant, 'run'),
    refuse: (url, reason) => assert.fail(`${url} refused: ${reason}`),
  })
  const allowOriginFor = async (headers: Record<string, string>) => {
    const fulfilled: (Record<string, string> | undefined)[] = []
    const route = {
      request: () => ({
        ...{ url: () => href, method: () => 'GET', headers: () => headers },
        resourceType: () => 'script',
      }),
      abort: () => Promise.reject(new Error('aborted')),
      fulfill: async (r: { headers?: Record<string, string> }) => void fulfilled.push(r.headers),
    } as unknown as WireTapRoute
    await gate.intercept(route, r => r.fulfill({ status: 200, headers: {}, body: 'x' }))
    assert.equal(fulfilled.length, 1)
    return fulfilled[0]?.['access-control-allow-origin']
  }
  assert.equal(await allowOriginFor({}), undefined, 'a no-cors load needs no permission')
  const refused = await allowOriginFor({ origin: 'https://app-a.example' })
  assert.ok(refused !== undefined && refused !== 'https://app-a.example')
  assert.equal(await allowOriginFor({ origin: 'null' }), refused, 'a sandboxed frame is no reader')
})
