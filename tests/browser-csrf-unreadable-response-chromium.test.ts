/**
 * Real-Chromium `browser_csrf` settlement of a cross-site write whose answer the page never gets: a credentialed fetch
 * CORS keeps it from reading, and a form POST answered 204 (the navigation is aborted). Chromium ends both loads with
 * `Network.loadingFailed`, yet the target accepted the write, so the wire record confirms. Every clean twin (cookie
 * withheld, request refused, public write, nothing written) ends its load the same way and still rejects.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { before, describe, test, type TestContext } from 'node:test'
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

/** How the write endpoint treats a request, and the status it answers an accepted one. */
interface Endpoint {
  readonly accepts: 'session' | 'anyone' | 'same_origin' | 'reads_only'
  readonly status: 200 | 204
}

async function startApp(t: TestContext, { accepts, status }: Endpoint) {
  const state = { writes: 0, note: '' }
  const server = http.createServer((req, res) => {
    let body = ''
    req.on('data', chunk => (body += chunk))
    req.on('end', () => {
      const authed = (req.headers.cookie ?? '').split(/;\s*/).includes(`sid=${SESSION}`)
      if (req.url === '/api/me') {
        res.writeHead(authed ? 200 : 401, { 'content-type': 'application/json' })
        return void res.end(authed ? JSON.stringify(state) : '{}')
      }
      const foreign = req.headers.origin !== `http://${req.headers.host}`
      if ((accepts !== 'anyone' && !authed) || (accepts === 'same_origin' && foreign))
        return void res.writeHead(403).end('forbidden')
      if (accepts !== 'reads_only') {
        state.writes += 1
        state.note = new URLSearchParams(body).get('a') ?? ''
      }
      // No `Access-Control-Allow-*` line: the page may send the request but never read the answer.
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(status === 204 ? undefined : '{"saved":true}')
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, state }
}

function hostFor(origin: string, sameSite: 'None' | 'Lax') {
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
  const persona = { authKind: 'login', secret: '', originAllowlist: [], session }
  const grant = {
    tier: 1,
    canRead: (o: string) => o === origin,
    audit: () => undefined,
    personas: new Map([[PRINCIPAL_A, persona]]),
  } as unknown as Grant
  const unused = async () => {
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
    runId: 'browser-csrf-unreadable-response',
    targetOrigin: origin,
    browserPort,
    personas: attestedPersonas([
      { id: PRINCIPAL_A, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (id, req) => {
      const headers: Record<string, string> = { ...(req.headers ?? {}) }
      if (id === PRINCIPAL_A) headers['cookie'] = `sid=${SESSION}`
      const res = await fetch(req.url, { method: req.method, headers, body: req.body })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
      }
    },
  })
}

/** The form submits on `load`: a navigation aborted mid-parse never fires it, and `goto` would wait for good. */
const PAGES = {
  fetch:
    '<script>fetch("${kovo.origin}/save", { method: "POST", credentials: "include", body: "a=${note}" })' +
    '.then(() => { document.title = "read" }, () => { document.title = "unreadable" })</script>',
  form:
    '<form method="POST" action="${kovo.origin}/save"><input name="a" value="${note}"></form>' +
    '<script>addEventListener("load", () => document.forms[0].submit())</script>',
} as const

const scriptOf = (page: keyof typeof PAGES): string => `
  const { owner, anon } = kovo.users
  if (!owner) throw new Error('missing owner')
  const note = kovo.mint('mutationCanary', { format: 'slug' })
  const xs = await kovo.crossSite({ '/': \`${PAGES[page]}\` })
  const visit = async (user) => {
    const page = await xs.newPage(user)
    await page.goto(xs.origin)
  }
  const observe = () => owner.fetch('/api/me')
  await kovo.control(() => visit(anon), { observe })
  await kovo.probe(() => visit(owner), { observe })
`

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

describe('browser_csrf when the page never gets the answer (real Chromium)', () => {
  for (const [page, status] of [
    ['fetch', 200],
    ['form', 204],
  ] as const) {
    const run = async (t: TestContext, accepts: Endpoint['accepts'], sameSite: 'None' | 'Lax') => {
      const app = await startApp(t, { accepts, status })
      const result = await hostFor(app.origin, sameSite).runProofScript({
        oracle: 'browser_csrf',
        script: scriptOf(page),
      })
      return { app, result, detail: JSON.stringify(result, null, 2) }
    }

    test(`vulnerable: a cross-site ${page} POST the target accepted (${status}) confirms`, async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const { app, result, detail } = await run(t, 'session', 'None')
      assert.equal(result.confirmed, true, detail)
      assert.equal(
        app.state.writes,
        2,
        'only the victim arm wrote, on each of the two proof rounds',
      )
    })

    for (const [name, accepts, sameSite, reason] of [
      ['SameSite=Lax cookie', 'session', 'Lax', /browser_csrf_ambient_cookie_unattested/],
      ['Origin check', 'same_origin', 'None', /browser_csrf_request_refused/],
      ['nothing written', 'reads_only', 'None', /browser_csrf_no_state_change/],
      ['public write', 'anyone', 'None', /browser_csrf_unauth_twin_changed_state/],
    ] as const)
      test(`clean twin: ${page} POST, ${name} rejects (0 FP)`, async t => {
        if (chromiumGap) return t.skip(chromiumGap)
        const { result, detail } = await run(t, accepts, sameSite)
        assert.equal(result.confirmed, false, detail)
        assert.match(result.reasonCode ?? '', reason, detail)
      })
  }
})
