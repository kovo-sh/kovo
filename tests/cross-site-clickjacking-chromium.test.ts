/**
 * Real-Chromium Mode 2 `kovo.crossSite(routes?)` + `browser_clickjacking` end-to-end loopback: a real `CodingProveHost`
 * runs `kovo.control` / `kovo.probe` over a virtual cross-site origin that frames the target, the cross-site page's locator click goes
 * through the CDP witness's host-dispatched click (two-stage OOPIF hit test, isolated-world activation, pre-click
 * stability readback), and settlement judges the recording through the untouched `evaluateBrowserClickjacking`.
 *
 * Vulnerable twins confirm: a frameable state-changing control clicked through `frameLocator`, and the classic
 * transparent (`opacity: 0`) overlay iframe clicked through the embedder page. Clean twins never confirm (0.0% FP):
 * `Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY` (Chromium refuses the framed load, so no
 * sealed 2xx framed document exists), a control any unauthenticated click also triggers (caught by the `control` arm),
 * and a frameable control that changes nothing.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const SESSION = 'principal-a-session-0123456789abcdef'
const PRINCIPAL_A = 'principal_a'

/** `none`: frameable; `csp`: `frame-ancestors 'none'`; `xfo`: `X-Frame-Options: DENY`. */
type Framing = 'none' | 'csp' | 'xfo'
/** Who the page is served to: `anyone`, or only a session (a signed-out visitor is sent to `/login`, or refused `403`). */
type Gate = 'anyone' | 'login_redirect' | 'forbidden'
/** `session`: only the victim's session mutates; `anyone`: any click mutates; `noop`: nothing mutates. */
type Effect = 'session' | 'anyone' | 'noop'

interface App {
  readonly origin: string
  readonly state: { archived: number }
  close(): Promise<void>
}

const DANGER_PAGE =
  '<!doctype html><style>html,body,form{margin:0;height:100%}button{width:100%;height:100%}</style>' +
  '<form method="POST" action="/settings/archive"><button id="archive">Archive workspace</button></form>'

async function startApp(framing: Framing, effect: Effect, gate: Gate = 'anyone'): Promise<App> {
  const state = { archived: 0 }
  const framingHeaders: Record<string, string> =
    framing === 'csp'
      ? { 'content-security-policy': "frame-ancestors 'none'" }
      : framing === 'xfo'
        ? { 'x-frame-options': 'DENY' }
        : {}
  const server = http.createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const authed = (req.headers.cookie ?? '').split(/;\s*/).includes(`sid=${SESSION}`)
      if (url.pathname === '/api/me') {
        if (!authed) return void res.writeHead(401).end('{}')
        res.writeHead(200, { 'content-type': 'application/json' })
        return void res.end(JSON.stringify(state))
      }
      if (req.method === 'GET' && url.pathname === '/settings/danger' && !authed) {
        if (gate === 'login_redirect')
          return void res.writeHead(302, { location: '/login?next=%2Fsettings%2Fdanger' }).end()
        if (gate === 'forbidden') return void res.writeHead(403).end('forbidden')
      }
      if (req.method === 'GET' && url.pathname === '/login') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        return void res.end('<!doctype html><h1>Sign in</h1>')
      }
      if (req.method === 'GET' && url.pathname === '/settings/danger') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', ...framingHeaders })
        return void res.end(DANGER_PAGE)
      }
      if (req.method === 'POST' && url.pathname === '/settings/archive') {
        const may = effect === 'anyone' || (effect === 'session' && authed)
        if (may) state.archived += 1
        res.writeHead(303, { location: '/settings/danger', ...framingHeaders })
        return void res.end()
      }
      res.writeHead(404).end('not found')
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()))
  const port = (server.address() as AddressInfo).port
  return {
    origin: `http://127.0.0.1:${port}`,
    state,
    close: () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  }
}

function grantFor(origin: string): Grant {
  const cookie: PersonaCookieRecord = {
    name: 'sid',
    value: SESSION,
    domain: '127.0.0.1',
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'None',
    issuedSameSite: 'None',
  }
  const session = {
    headerType: 'cookie',
    value: '',
    adapterUsed: 'test',
    bundle: { cookies: [cookie] },
  }
  return {
    tier: 1,
    canRead: (o: string) => o === origin,
    audit: () => undefined,
    personas: new Map([
      [PRINCIPAL_A, { authKind: 'login', secret: '', originAllowlist: [], session }],
    ]),
  } as unknown as Grant
}

function hostFor(app: App) {
  const grant = grantFor(app.origin)
  const unused = async (): Promise<never> => {
    throw new Error('unused in cross-site test')
  }
  const browserPort: ProveBrowserBinding = {
    kind: 'bound',
    forRound: () => ({ visitPage: unused, runSession: unused, openLivePage: unused }),
    crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
    crossSite: {
      kind: 'bound',
      open: req =>
        openCrossSiteLiveOrigin({ ...req, upstreams: new Map() }, grant, new RequestBroker()),
    },
  }
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'cross-site-clickjacking',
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

/** One framed-click proof: `embed` is the embedder HTML expression, `click` the per-arm click statement. */
function framedClickScript(embed: string, click: string, controlClick = click): string {
  return `
    const { owner, anon } = kovo.users
    if (!owner) throw new Error('missing owner')
    const xs = await kovo.crossSite({ '/': ${embed} })
    const observe = () => owner.fetch('/api/me')
    await kovo.control(async () => {
      const page = await xs.newPage(anon)
      await page.goto(xs.origin)
      ${controlClick}
    }, { observe })
    await kovo.probe(async () => {
      const page = await xs.newPage(owner)
      await page.goto(xs.origin)
      ${click}
    }, { observe })
  `
}

const PLAIN_FRAME =
  '`<iframe src="${kovo.origin}/settings/danger" width="400" height="160"></iframe>`'
const OVERLAY_FRAME =
  '`<button style="position:absolute;left:40px;top:40px;width:240px;height:60px">Claim reward</button>' +
  '<iframe src="${kovo.origin}/settings/danger" style="position:absolute;left:0;top:0;width:400px;height:160px;' +
  'border:0;opacity:0"></iframe>`'
const FRAME_LOCATOR_CLICK = "await page.frameLocator('iframe').getByRole('button').click()"
/** Clicks the iframe box centre through the embedder page (works whether or not the frame rendered). */
const EMBEDDER_CLICK = "await page.locator('iframe').click()"

/** Chromium blocks a refused framed navigation itself (never a sealed 2xx load); the kernel's policy gate backs it. */
const REFUSED_FRAME = /clickjacking_(framed_document_unsealed|framing_refused)/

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

describe('kovo.crossSite(routes?) + browser_clickjacking live settlement (real Chromium)', () => {
  const apps: App[] = []
  after(async () => {
    for (const app of apps) await app.close()
  })

  async function run(framing: Framing, effect: Effect, script: string, gate: Gate = 'anyone') {
    const app = await startApp(framing, effect, gate)
    apps.push(app)
    const result = await hostFor(app).runProofScript({ oracle: 'browser_clickjacking', script })
    return { app, result }
  }

  test('vulnerable: frameable control clicked through frameLocator confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await run(
      'none',
      'session',
      framedClickScript(PLAIN_FRAME, FRAME_LOCATOR_CLICK),
    )
    assert.equal(result.confirmed, true, JSON.stringify(result, null, 2))
    assert.ok(app.state.archived >= 1, 'the victim click archived')
  })

  for (const gate of ['login_redirect', 'forbidden'] as const)
    test(`vulnerable: a page signed-out visitors are refused (${gate}) confirms without a control click`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const script = framedClickScript(PLAIN_FRAME, FRAME_LOCATOR_CLICK, '')
      const { result } = await run('none', 'session', script, gate)
      assert.equal(result.confirmed, true, JSON.stringify(result, null, 2))
    })

  test('clean twin: a public page whose control never clicks is no refused document (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const script = framedClickScript(PLAIN_FRAME, FRAME_LOCATOR_CLICK, '')
    const { result } = await run('none', 'anyone', script)
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /clickjacking_unauth_twin_invalid/)
  })

  test('vulnerable: transparent overlay iframe over a decoy confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { result } = await run(
      'none',
      'session',
      framedClickScript(OVERLAY_FRAME, EMBEDDER_CLICK),
    )
    assert.equal(result.confirmed, true, JSON.stringify(result, null, 2))
  })

  test("clean twin 1: Content-Security-Policy frame-ancestors 'none' never confirms (0 FP)", async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await run(
      'csp',
      'session',
      framedClickScript(PLAIN_FRAME, EMBEDDER_CLICK),
    )
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', REFUSED_FRAME)
    assert.equal(app.state.archived, 0)
  })

  test('clean twin 2: X-Frame-Options DENY never confirms (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await run(
      'xfo',
      'session',
      framedClickScript(PLAIN_FRAME, EMBEDDER_CLICK),
    )
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', REFUSED_FRAME)
    assert.equal(app.state.archived, 0)
  })

  test('clean twin 3: a control any unauthenticated click triggers is caught by the control arm (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { result } = await run(
      'none',
      'anyone',
      framedClickScript(PLAIN_FRAME, FRAME_LOCATOR_CLICK),
    )
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /clickjacking_unauth_twin_changed_state/)
  })

  test('clean twin 4: a frameable control that changes nothing never confirms (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { result } = await run(
      'none',
      'noop',
      framedClickScript(PLAIN_FRAME, FRAME_LOCATOR_CLICK),
    )
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /clickjacking_no_state_change/)
  })
})
