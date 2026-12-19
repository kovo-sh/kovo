/**
 * Real-Chromium Mode 2 `browser_csrf` loopback: `runCrossSiteCsrf` drives a real cross-site page (host-owned
 * `kovo-xs-<hex>.invalid` origin through the loopback proxy, zero routing) as the victim and as a cookie-less twin, and
 * `judgeCrossSiteCsrf` relays the untouched `evaluateBrowserCsrf` verdict over the sealed CDP facts.
 *
 * Vulnerable twins confirm (form POST with a `SameSite=None` session; top-level GET with a `Lax` session). Clean twins
 * never confirm (0 FP): a `Lax` session never rides the cross-site POST, an `Origin`-checking endpoint refuses it, a
 * `Strict` session never rides the top-level GET, a read-only GET changes nothing, and an endpoint that mutates without
 * any session never confirms (the twin runs first, so an idempotent write never hides behind the victim's).
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { runCrossSiteCsrf } from '../src/server/boundary/browser/cross-site-csrf.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { judgeCrossSiteCsrf } from '../src/server/verify/coding-prove/prove-cross-site-settlement.ts'

const SESSION = 'victim-session-0123456789abcdef'
const PERSONA = 'victim'

type Defense = 'none' | 'origin_check'
type Mutation = 'session' | 'anyone'

interface App {
  readonly origin: string
  readonly state: { email: string; deleted: number }
  close(): Promise<void>
}

async function startApp(defense: Defense, mutation: Mutation): Promise<App> {
  const state = { email: 'victim@example.test', deleted: 0 }
  const server = http.createServer((req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const authed = (req.headers.cookie ?? '').split(/;\s*/).includes(`sid=${SESSION}`)
      const may = mutation === 'anyone' || authed
      const originOk = defense === 'none' || req.headers.origin === `http://${req.headers.host}`
      if (url.pathname === '/api/me') {
        if (!authed) return void res.writeHead(401).end('{}')
        res.writeHead(200, { 'content-type': 'application/json' })
        return void res.end(JSON.stringify(state))
      }
      if (req.method === 'POST' && url.pathname === '/settings/email') {
        if (!may || !originOk) return void res.writeHead(403).end('forbidden')
        state.email = new URLSearchParams(body).get('email') ?? state.email
        return void res.writeHead(303, { location: '/settings' }).end()
      }
      if (req.method === 'GET' && url.pathname === '/items/delete') {
        if (!may) return void res.writeHead(403).end('forbidden')
        state.deleted += 1
        return void res.writeHead(200, { 'content-type': 'text/html' }).end('<p>deleted</p>')
      }
      if (req.method === 'GET' && url.pathname === '/items/view') {
        return void res.writeHead(200, { 'content-type': 'text/html' }).end('<p>items</p>')
      }
      res.writeHead(200, { 'content-type': 'text/html' }).end('<p>ok</p>')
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

function grantFor(origin: string, sameSite: 'None' | 'Lax' | 'Strict'): Grant {
  const cookie: PersonaCookieRecord = {
    name: 'sid',
    value: SESSION,
    domain: '127.0.0.1',
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite,
    issuedSameSite: sameSite,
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
    personas: new Map([[PERSONA, { authKind: 'login', secret: '', originAllowlist: [], session }]]),
  } as unknown as Grant
}

/** The victim's protected-state read (a brokered persona GET in production; a direct loopback read here). */
const readback = (origin: string) => async () => {
  const res = await fetch(`${origin}/api/me`, { headers: { cookie: `sid=${SESSION}` } })
  return { lossless: true, body: await res.text() }
}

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

describe('browser_csrf live settlement (real Chromium)', () => {
  const apps: App[] = []
  after(async () => {
    for (const app of apps) await app.close()
  })

  async function judge(
    defense: Defense,
    mutation: Mutation,
    sameSite: 'None' | 'Lax' | 'Strict',
    forgery: { method: 'GET' | 'POST'; path: string; form: [string, string][] },
  ) {
    const app = await startApp(defense, mutation)
    apps.push(app)
    const outcome = await runCrossSiteCsrf(
      {
        persona: PERSONA,
        method: forgery.method,
        url: `${app.origin}${forgery.path}`,
        form: forgery.form,
        upstreams: new Map(),
        signal: AbortSignal.timeout(60_000),
      },
      grantFor(app.origin, sameSite),
      readback(app.origin),
    )
    assert.equal(outcome.kind, 'recorded', JSON.stringify(outcome))
    if (outcome.kind !== 'recorded') throw new Error('unreachable')
    return { app, record: outcome.record, judged: judgeCrossSiteCsrf(outcome.record) }
  }

  const post = {
    method: 'POST' as const,
    path: '/settings/email',
    form: [['email', 'attacker@example.test']] as [string, string][],
  }
  const get = { method: 'GET' as const, path: '/items/delete', form: [] as [string, string][] }

  test('vulnerable: cross-site form POST rides a SameSite=None session and changes state', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, record, judged } = await judge('none', 'session', 'None', post)
    assert.equal(judged.confirmed, true, JSON.stringify({ judged, record }, null, 2))
    assert.equal(judged.reasonCode, 'confirmed')
    assert.equal(app.state.email, 'attacker@example.test')
    // Custody: the proxy hop's own credential never reaches the record; cookie values are HMACs.
    const lines = record.victim.crossSiteRequest.requestHeaders
    assert.equal(lines.kind, 'lossless')
    if (lines.kind === 'lossless') {
      assert.ok(!lines.lines.some(l => l.name.toLowerCase() === 'proxy-authorization'))
      assert.ok(!JSON.stringify(lines.lines).includes(SESSION))
    }
    assert.equal(record.twin.authenticated, false)
    assert.notEqual(record.twin.browserContextId, record.victim.browserContextId)
  })

  test('vulnerable: top-level GET navigation rides a SameSite=Lax session and changes state', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, judged } = await judge('none', 'session', 'Lax', get)
    assert.equal(judged.confirmed, true, JSON.stringify(judged))
    assert.equal(app.state.deleted, 1, 'only the victim arm deleted (the twin was refused)')
  })

  test('clean twin: a SameSite=Lax session never rides the cross-site POST', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, judged } = await judge('none', 'session', 'Lax', post)
    assert.equal(judged.confirmed, false)
    assert.equal(
      judged.reasonCode,
      'browser_csrf_ambient_cookie_unattested',
      JSON.stringify(judged),
    )
    assert.equal(app.state.email, 'victim@example.test')
  })

  test('clean twin: an Origin-checking endpoint refuses the cross-site POST', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, judged } = await judge('origin_check', 'session', 'None', post)
    assert.equal(judged.confirmed, false)
    assert.equal(judged.reasonCode, 'browser_csrf_request_refused', JSON.stringify(judged))
    assert.equal(app.state.email, 'victim@example.test')
  })

  test('clean twin: a SameSite=Strict session never rides the top-level GET', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, judged } = await judge('none', 'session', 'Strict', get)
    assert.equal(judged.confirmed, false, JSON.stringify(judged))
    assert.equal(app.state.deleted, 0)
  })

  test('clean twin: a read-only GET changes no protected state', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const view = { method: 'GET' as const, path: '/items/view', form: [] as [string, string][] }
    const { judged } = await judge('none', 'session', 'Lax', view)
    assert.equal(judged.confirmed, false)
    assert.equal(judged.reasonCode, 'browser_csrf_no_state_change', JSON.stringify(judged))
  })

  test('refuted: an endpoint that mutates without any session is caught by the unauthenticated twin', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { judged } = await judge('none', 'anyone', 'None', post)
    // The twin runs first, so its own (idempotent) write already changed the state: the victim arm shows no change of
    // its own (the kernel's victim gate rejects before its twin gate would). Never a confirmation.
    assert.equal(judged.confirmed, false)
    assert.equal(judged.reasonCode, 'browser_csrf_no_state_change', JSON.stringify(judged))
  })
})
