/**
 * Real-Chromium `browser_csrf` on a CHIPS `Partitioned` session. Chromium attaches such a cookie to a cross-site
 * top-level form POST that lands on the target (its own partition), never to a subresource of the cross-site page:
 *
 * - vulnerable: an unprotected form POST rides the server-set `Partitioned` session and confirms;
 * - clean twins (0 FP): an `Origin`-checking endpoint refuses on the wire, a cross-site `fetch` DELETE carries no
 *   session, and a session keyed to another embedding site is never staged.
 *
 * The first test pins the seed against the cookie Chromium itself stores from the target's own `Set-Cookie`.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { chromium } from 'playwright-core'
import { cookieCodec } from '../../src/server/boundary/auth/auth-credential-codec.ts'
import { SignInFailed } from '../helpers/sign-in-result.ts'
import {
  crossSiteSeedCookies,
  openCrossSiteLiveOrigin,
} from '../../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../../src/server/boundary/browser/launch.ts'
import type { PersonaCookieRecord } from '../../src/server/boundary/custody/vault-bundle.ts'
import { custodyCookieOfRecord } from '../../src/server/boundary/custody/session-snapshot-codec.ts'
import { type Grant, RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { createCodingProveHost } from '../../src/server/verify/coding-prove/index.ts'
import type { ProveBrowserBinding } from '../../src/server/verify/coding-prove/prove-host-core.ts'
import { refreshBrowserSessionForTest } from '../helpers/browser-session-test-factory.ts'
import { attestedPersonas, proveHostTestPorts } from '../helpers/prove-host-test-ports.ts'

const SESSION = 'principal-a-session-0123456789abcdef'
const PRINCIPAL_A = 'principal_a'
const SET_COOKIE = `sid=${SESSION}; Path=/; Secure; HttpOnly; SameSite=None; Partitioned`
const EMAIL = 'principal_a@example.test'

type Defense = 'none' | 'origin_check'

interface App {
  readonly origin: string
  readonly state: { email: string; removed: number }
  /** `METHOD /path status cookie|-` of every mutation the server answered. */
  readonly wire: string[]
  close(): Promise<void>
}

async function startApp(defense: Defense): Promise<App> {
  const state = { email: EMAIL, removed: 0 }
  const wire: string[] = []
  const server = http.createServer((req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => {
      const { pathname } = new URL(req.url ?? '/', 'http://127.0.0.1')
      const authed = (req.headers.cookie ?? '').split(/;\s*/).includes(`sid=${SESSION}`)
      const origin = req.headers.origin ?? ''
      const allowed = authed && (defense === 'none' || origin === `http://${req.headers.host}`)
      const answer = (status: number, headers: http.OutgoingHttpHeaders, text = ''): void => {
        if (req.method === 'POST' || req.method === 'DELETE')
          wire.push(`${req.method} ${pathname} ${status} ${authed ? 'cookie' : '-'}`)
        res.writeHead(status, headers).end(text)
      }
      if (pathname === '/login') return answer(200, { 'set-cookie': SET_COOKIE }, 'signed in')
      if (pathname === '/api/me') {
        const json = { 'content-type': 'application/json' }
        return authed ? answer(200, json, JSON.stringify(state)) : answer(401, json, '{}')
      }
      if (req.method === 'POST' && pathname === '/settings/email') {
        if (!allowed) return answer(403, {}, 'forbidden')
        state.email = new URLSearchParams(body).get('email') ?? state.email
        return answer(303, { location: '/settings' })
      }
      if (pathname === '/api/item/1') {
        const cors = {
          'access-control-allow-origin': origin,
          'access-control-allow-credentials': 'true',
          'access-control-allow-methods': 'DELETE',
        }
        if (req.method === 'OPTIONS') return answer(204, cors)
        if (!allowed) return answer(403, cors, 'forbidden')
        state.removed += 1
        return answer(200, cors, 'removed')
      }
      answer(200, { 'content-type': 'text/html' }, '<p>ok</p>')
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    state,
    wire,
    close: () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  }
}

/** The persona's session as custody reads it off the target's own `Set-Cookie`. */
const issuedCookies = (origin: string): PersonaCookieRecord[] =>
  cookieCodec.readSetCookie(new Headers({ 'set-cookie': SET_COOKIE }), new URL(`${origin}/login`))

function grantFor(origin: string, cookies: PersonaCookieRecord[]): Grant {
  const session = { headerType: 'cookie', value: '', adapterUsed: 'test', bundle: { cookies } }
  return {
    tier: 1,
    canRead: (o: string) => o === origin,
    audit: () => undefined,
    personas: new Map([
      [PRINCIPAL_A, { authKind: 'login', secret: '', originAllowlist: [], session }],
    ]),
  } as unknown as Grant
}

function hostFor(app: App, cookies: PersonaCookieRecord[]) {
  const grant = grantFor(app.origin, cookies)
  const browserPort: ProveBrowserBinding = {
    kind: 'bound',
    forRound: () => ({
      visitPage: async () => {
        throw new Error('unused in cross-site test')
      },
      runSession: async () => {
        throw new Error('unused in cross-site test')
      },
      openLivePage: async () => {
        throw new Error('unused in cross-site test')
      },
    }),
    crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
    crossSite: {
      kind: 'bound',
      open: req =>
        openCrossSiteLiveOrigin({ ...req, upstreams: new Map() }, grant, new RequestBroker()),
    },
  }
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'cross-site-partitioned-session',
    targetOrigin: app.origin,
    browserPort,
    personas: attestedPersonas([
      { id: PRINCIPAL_A, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (persona, req) => {
      const headers: Record<string, string> = { ...(req.headers ?? {}) }
      if (persona === PRINCIPAL_A) headers['cookie'] = `sid=${SESSION}`
      const res = await fetch(req.url, { method: req.method, headers, body: req.body })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
      }
    },
  })
}

const script = (page: string, extra = ''): string => `
  const { owner, anon } = kovo.users
  if (!owner) throw new Error('missing owner')
  const email = kovo.mint('mutationCanary', { format: 'email' })
  const xs = await kovo.crossSite({ '/': ${page} })
  const visit = async (user) => {
    const page = await xs.newPage(user)
    await page.goto(xs.origin)
    ${extra}
  }
  const observe = () => owner.fetch('/api/me')
  await kovo.control(() => visit(anon), { observe })
  await kovo.probe(() => visit(owner), { observe })
`
const FORM_POST = script(
  '`<form method="POST" action="${kovo.origin}/settings/email"><input name="email" value="${email}"></form>' +
    '<script>document.forms[0].submit()</script>`',
)
const FETCH_DELETE = script(
  '`<script>fetch("${kovo.origin}/api/item/1", { method: "DELETE", credentials: "include" })</script>`',
  'await page.waitForResponse(/\\/api\\/item\\/1/)',
)

let chromiumGap: string | null = null
before(async () => {
  try {
    const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
      buildPlaywrightChromiumLaunchOptions({ env: process.env }),
    )
    await browser.close()
  } catch (err) {
    chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

describe('browser_csrf on a CHIPS Partitioned session (real Chromium)', () => {
  const apps: App[] = []
  after(async () => {
    for (const app of apps) await app.close()
  })

  async function run(
    defense: Defense,
    proof: string,
    cookiesOf: (origin: string) => PersonaCookieRecord[] = issuedCookies,
  ) {
    const app = await startApp(defense)
    apps.push(app)
    const host = hostFor(app, cookiesOf(app.origin))
    const result = await host.runProofScript({ oracle: 'browser_csrf', script: proof })
    return { app, result, detail: JSON.stringify({ result, wire: app.wire }, null, 2) }
  }

  test('the seed lands in the very partition Chromium stores the server-set cookie in', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const app = await startApp('none')
    apps.push(app)
    const browser = await chromium.launch(
      buildPlaywrightChromiumLaunchOptions({ env: process.env }),
    )
    try {
      const native = await browser.newContext()
      await (await native.newPage()).goto(`${app.origin}/login`)
      const seeded = await browser.newContext()
      const { seeds } = crossSiteSeedCookies(
        issuedCookies(app.origin).map(custodyCookieOfRecord),
        new URL(app.origin),
      )
      await seeded.addCookies([...seeds])
      const stored = await native.cookies()
      assert.equal(stored[0]?.partitionKey, 'http://127.0.0.1')
      assert.deepEqual(await seeded.cookies(), stored)
    } finally {
      await browser.close()
    }
  })

  test('a session refresh stays signed in on a first-party Partitioned session, and not on an embedded one', async () => {
    const app = await startApp('none')
    try {
      const refresh = (partitionKey: string) =>
        refreshBrowserSessionForTest({
          storageState: {
            cookies: [
              {
                ...{ name: 'sid', value: SESSION, domain: '127.0.0.1', path: '/', expires: -1 },
                ...{ httpOnly: true, secure: true, sameSite: 'None', partitionKey },
              },
            ],
            origins: [],
          },
          ...{ targetOrigin: app.origin, verifyPath: '/api/me', allowLocalLab: true },
          ...{ settleMs: 200, resolveHost: async () => ['127.0.0.1'] },
        })
      const { capture } = await refresh('http://127.0.0.1')
      assert.deepEqual(
        capture.cookies.map(c => [c.name, c.value]),
        [['sid', SESSION]],
      )
      await assert.rejects(
        refresh('https://embedder.example'),
        (err: unknown) => err instanceof SignInFailed && err.failure.kind === 'session_ended',
      )
    } finally {
      await app.close()
    }
  })

  test('vulnerable: a cross-site form POST rides the Partitioned session and confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result, detail } = await run('none', FORM_POST)
    assert.equal(result.confirmed, true, detail)
    assert.notEqual(app.state.email, EMAIL)
  })

  test('clean twin: an Origin-checking endpoint refuses the same POST on the wire (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result, detail } = await run('origin_check', FORM_POST)
    assert.equal(result.confirmed, false, detail)
    assert.match(result.reasonCode ?? '', /browser_csrf_request_refused/, detail)
    assert.ok(app.wire.includes('POST /settings/email 403 cookie'), detail)
    assert.equal(app.state.email, EMAIL)
  })

  test('clean twin: a cross-site DELETE fetch never carries the Partitioned session (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result, detail } = await run('none', FETCH_DELETE)
    assert.equal(result.confirmed, false, detail)
    assert.equal(app.state.removed, 0)
    assert.ok(app.wire.includes('DELETE /api/item/1 403 -'), detail)
    assert.ok(!app.wire.some(line => line.endsWith(' cookie')), detail)
  })

  test('clean twin: a session keyed to another embedding site is never staged (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result, detail } = await run('none', FORM_POST, origin =>
      issuedCookies(origin).map(c => ({ ...c, partitionKey: 'https://embedder.example' })),
    )
    assert.equal(result.confirmed, false, detail)
    assert.match(detail, /cross_site_no_seedable_cookies: sid\(partitioned\)/)
    assert.equal(app.state.email, EMAIL)
  })
})
