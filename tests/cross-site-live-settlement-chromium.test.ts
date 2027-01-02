/**
 * Real-Chromium Mode 2 `kovo.crossSite(routes?)` + `browser_csrf` end-to-end loopback: exercises `kovo.crossSite`
 * through a real `CodingProveHost` (`kovo.control` / `kovo.probe` + `browser_csrf` settlement -> untouched `evaluateBrowserCsrf`) and
 * verifies the general virtual cross-site origin primitive (POST, GET, DELETE, `routes` callback, default `200 OK`
 * capture, replay-aware `waitForRequest`, OAuth-style redirect, `<iframe>` / `frameLocator`, `postMessage`,
 * `waitForEvent('popup')`, and strict `renderKovoSdkDts()` typechecking).
 *
 * Vulnerable twins confirm (form POST with `SameSite=None`, top-level GET with `SameSite=Lax`, CORS-admitted DELETE
 * with `SameSite=None`). All 5 clean twins never confirm (0.0% FP): `SameSite=Lax` on POST, `Origin` check on POST,
 * `SameSite=Strict` on top-level GET, read-only GET, and unauthenticated mutation caught by the twin arm.
 *
 * CSO-R3 `browser_clickjacking` twin binding: on a PUBLIC framed action (any click changes state) a `control` arm that
 * framed a decoy document or clicked a different control reads "unchanged" and is rejected
 * (`clickjacking_unauth_twin_invalid`), while a genuine session-only framed action whose control repeats the probe's
 * exact click still confirms.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import ts from 'typescript-v6'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'

const SESSION = 'principal-a-session-0123456789abcdef'
const PRINCIPAL_A = 'principal_a'

type Defense = 'none' | 'origin_check'
type Mutation = 'session' | 'anyone'

interface App {
  readonly origin: string
  readonly state: { email: string; deleted: number; removed: number; archived: number }
  close(): Promise<void>
}

const FRAME_STYLE =
  '<!doctype html><style>html,body{margin:0}button{width:180px;height:60px}</style>'
/** A framed state-changing control (`Archive` posts `action`) beside a harmless `Cancel` control. */
const framedActionPage = (action: string): string =>
  `${FRAME_STYLE}<form method="POST" action="${action}"><button>Archive</button>` +
  '<button type="button">Cancel</button></form>'
/** A decoy document whose `Archive` button changes nothing. */
const DECOY_FRAME_PAGE = `${FRAME_STYLE}<button type="button">Archive</button>`

async function startApp(defense: Defense, mutation: Mutation): Promise<App> {
  const state = { email: 'principal_a@example.test', deleted: 0, removed: 0, archived: 0 }
  const items: string[] = []
  let signedOut = false
  const server = http.createServer((req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      const authed = (req.headers.cookie ?? '').split(/;\s*/).includes(`sid=${SESSION}`)
      const may = mutation === 'anyone' || authed
      const reqOrigin = req.headers.origin ?? ''
      const originOk = defense === 'none' || reqOrigin === `http://${req.headers.host}`

      if (url.pathname === '/api/me') {
        if (!authed) return void res.writeHead(401).end('{}')
        res.writeHead(200, { 'content-type': 'application/json' })
        return void res.end(signedOut ? '{}' : JSON.stringify({ ...state, items }))
      }
      if (req.method === 'POST' && url.pathname === '/api/items') {
        if (!authed) return void res.writeHead(401).end('{}')
        items.push(body)
        return void res.writeHead(201, { 'content-type': 'application/json' }).end('{"added":true}')
      }
      const removeItem = (name: string): void => {
        if (items.includes(name)) items.splice(items.indexOf(name), 1)
      }
      if (req.method === 'POST' && url.pathname === '/settings/email') {
        if (!may || !originOk) return void res.writeHead(403).end('forbidden')
        state.email = new URLSearchParams(body).get('email') ?? state.email
        return void res.writeHead(303, { location: '/settings' }).end()
      }
      if (req.method === 'GET' && url.pathname === '/items/delete') {
        if (!may) return void res.writeHead(403).end('forbidden')
        state.deleted += 1
        removeItem(url.searchParams.get('item') ?? '')
        return void res.writeHead(200, { 'content-type': 'text/html' }).end('<p>deleted</p>')
      }
      if (url.pathname.startsWith('/api/item/')) {
        const corsHeaders: Record<string, string> =
          reqOrigin && defense === 'none'
            ? {
                'access-control-allow-origin': reqOrigin,
                'access-control-allow-credentials': 'true',
                'access-control-allow-methods': 'DELETE, PUT, PATCH',
              }
            : {}
        if (req.method === 'OPTIONS') return void res.writeHead(204, corsHeaders).end()
        if (req.method === 'DELETE') {
          if (!may || !originOk) return void res.writeHead(403, corsHeaders).end('forbidden')
          state.removed += 1
          const name = url.pathname.slice('/api/item/'.length)
          // `first`: an item named by its place, never by what it holds. `session`: a sign-out.
          if (name === 'first') items.shift()
          else if (name === 'session') {
            signedOut = true
            res.setHeader('set-cookie', 'sid=; Max-Age=0; Path=/; Secure; SameSite=None')
          } else removeItem(name)
          return void res
            .writeHead(200, { ...corsHeaders, 'content-type': 'application/json' })
            .end('{"removed":true}')
        }
      }
      if (req.method === 'GET' && url.pathname === '/items/view') {
        return void res.writeHead(200, { 'content-type': 'text/html' }).end('<p>items</p>')
      }
      if (req.method === 'GET' && url.pathname === '/oauth/authorize') {
        const redirectUri = url.searchParams.get('redirect_uri')
        if (!redirectUri) return void res.writeHead(400).end('missing redirect_uri')
        const dest = new URL(redirectUri)
        dest.searchParams.set('code', 'oauth-code-7788')
        return void res.writeHead(302, { location: dest.href }).end()
      }
      if (req.method === 'GET' && url.pathname === '/frame-target') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        return void res.end(
          `<!doctype html><button id="act" onclick="parent.postMessage('frame-clicked','*')">Act</button>`,
        )
      }
      if (req.method === 'GET' && url.pathname.startsWith('/frame/')) {
        const page = url.pathname.slice('/frame/'.length)
        const action = page === 'danger' ? '/settings/archive' : '/public/archive'
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        return void res.end(page === 'decoy' ? DECOY_FRAME_PAGE : framedActionPage(action))
      }
      if (req.method === 'POST' && url.pathname === '/settings/archive') {
        if (authed) state.archived += 1
        return void res.writeHead(303, { location: '/frame/danger' }).end()
      }
      if (req.method === 'POST' && url.pathname === '/public/archive') {
        state.archived += 1
        return void res.writeHead(303, { location: '/frame/public' }).end()
      }
      if (req.method === 'GET' && url.pathname === '/popup-target') {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        return void res.end('<!doctype html><p id="pop">popup-ok</p>')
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
    personas: new Map([
      [PRINCIPAL_A, { authKind: 'login', secret: '', originAllowlist: [], session }],
    ]),
  } as unknown as Grant
}

function hostFor(app: App, sameSite: 'None' | 'Lax' | 'Strict') {
  const grant = grantFor(app.origin, sameSite)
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
    runId: 'cross-site-live-settlement',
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

/** `item`: an item the owner holds before either arm, named by the host's own mint. */
function diffScript(htmlExpr: string, extraAfterGoto = ''): string {
  return `
    const { owner, anon } = kovo.users
    if (!owner) throw new Error('missing owner')
    const item = kovo.mint('mutationCanary', { format: 'slug' })
    await owner.fetch('/api/items', { method: 'POST', body: item })
    const xs = await kovo.crossSite({ '/': ${htmlExpr} })
    const observe = () => owner.fetch('/api/me')
    await kovo.control(async () => {
      const page = await xs.newPage(anon)
      await page.goto(xs.origin)
      ${extraAfterGoto}
    }, { observe })
    await kovo.probe(async () => {
      const page = await xs.newPage(owner)
      await page.goto(xs.origin)
      ${extraAfterGoto}
    }, { observe })
  `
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

describe('kovo.crossSite(routes?) + browser_csrf live settlement (real Chromium)', () => {
  const apps: App[] = []
  after(async () => {
    for (const app of apps) await app.close()
  })

  async function runCsrf(
    defense: Defense,
    mutation: Mutation,
    sameSite: 'None' | 'Lax' | 'Strict',
    script: string,
  ) {
    const app = await startApp(defense, mutation)
    apps.push(app)
    const result = await hostFor(app, sameSite).runProofScript({
      oracle: 'browser_csrf',
      script,
    })
    return { app, result }
  }

  const postScript = `
    const { owner, anon } = kovo.users
    if (!owner) throw new Error('missing owner')
    const email = kovo.mint('mutationCanary', { format: 'email' })
    const xs = await kovo.crossSite({
      '/': \`<form method="POST" action="\${kovo.origin}/settings/email"><input name="email" value="\${email}"></form><script>document.forms[0].submit()</script>\`,
    })
    const observe = () => owner.fetch('/api/me')
    await kovo.control(async () => {
      const page = await xs.newPage(anon)
      await page.goto(xs.origin)
    }, { observe })
    await kovo.probe(async () => {
      const page = await xs.newPage(owner)
      await page.goto(xs.origin)
    }, { observe })
  `
  const getDeleteScript = diffScript(
    '`<script>location.assign("${kovo.origin}/items/delete?item=${item}")</script>`',
  )
  const getViewScript = diffScript(
    '`<script>location.assign("${kovo.origin}/items/view")</script>`',
  )
  const deleteFetchScript = diffScript(
    '`<script>fetch("${kovo.origin}/api/item/${item}", { method: "DELETE", credentials: "include" }).then(() => { document.title = "done" })</script>`',
    'await page.waitForResponse(/\\/api\\/item\\//)',
  )

  test('vulnerable: cross-site form POST rides a SameSite=None session and confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await runCsrf('none', 'session', 'None', postScript)
    assert.equal(result.confirmed, true, JSON.stringify(result, null, 2))
    assert.match(app.state.email, /^[0-9a-f]{34}@kovo-mint\.invalid$/)
  })

  test('vulnerable: top-level GET navigation rides a SameSite=Lax session and confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await runCsrf('none', 'session', 'Lax', getDeleteScript)
    assert.equal(result.confirmed, true, JSON.stringify(result, null, 2))
    assert.equal(
      app.state.deleted,
      2,
      'only the victim arm deleted on each of the two proof rounds',
    )
  })

  test('vulnerable: cross-site DELETE fetch rides a SameSite=None session and confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await runCsrf('none', 'session', 'None', deleteFetchScript)
    assert.equal(result.confirmed, true, JSON.stringify(result, null, 2))
    assert.equal(app.state.removed, 2)
  })

  const deleteByName = (name: string) =>
    diffScript(
      `\`<script>fetch("\${kovo.origin}/api/item/${name}", { method: "DELETE", credentials: "include" }).then(() => { document.title = "done" })</script>\``,
      'await page.waitForResponse(/\\/api\\/item\\//)',
    )

  test('vulnerable: a DELETE that names its target by another id removes the minted item and confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await runCsrf('none', 'session', 'None', deleteByName('first'))
    assert.equal(result.confirmed, true, JSON.stringify(result, null, 2))
    assert.equal(app.state.removed, 2)
  })

  test('clean twin: a cross-site sign-out hides the minted item and removes nothing (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await runCsrf('none', 'session', 'None', deleteByName('session'))
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /browser_csrf_mutation_canary_unbound/)
    assert.ok(app.state.removed > 0, 'the sign-out itself was served')
  })

  test('clean twin 1: SameSite=Lax session never rides cross-site POST (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await runCsrf('none', 'session', 'Lax', postScript)
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /browser_csrf_ambient_cookie_unattested/)
    assert.equal(app.state.email, 'principal_a@example.test')
  })

  test('clean twin 2: Origin-checking endpoint refuses cross-site POST (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await runCsrf('origin_check', 'session', 'None', postScript)
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /browser_csrf_request_refused/)
    assert.equal(app.state.email, 'principal_a@example.test')
  })

  test('clean twin 3: SameSite=Strict session never rides top-level GET (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await runCsrf('none', 'session', 'Strict', getDeleteScript)
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.equal(app.state.deleted, 0)
  })

  test('clean twin 4: read-only GET changes no protected state (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { result } = await runCsrf('none', 'session', 'Lax', getViewScript)
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /browser_csrf_no_state_change/)
  })

  test('clean twin 5: unauthenticated mutation is caught by the twin arm (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { result } = await runCsrf('none', 'anyone', 'None', postScript)
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /browser_csrf_no_state_change/)
  })

  // Mode 2 CDP enrolment: the page loads a target-origin static image, then auto-submits the form on `load`.
  const postWithAssetScript = `
    const { owner, anon } = kovo.users
    if (!owner) throw new Error('missing owner')
    const email = kovo.mint('mutationCanary', { format: 'email' })
    const xs = await kovo.crossSite({
      '/': \`<img src="\${kovo.origin}/logo.png"><form method="POST" action="\${kovo.origin}/settings/email"><input name="email" value="\${email}"></form><script>addEventListener('load', () => document.forms[0].submit())</script>\`,
    })
    const observe = () => owner.fetch('/api/me')
    await kovo.control(async () => {
      const page = await xs.newPage(anon)
      await page.goto(xs.origin)
    }, { observe })
    await kovo.probe(async () => {
      const page = await xs.newPage(owner)
      await page.goto(xs.origin)
    }, { observe })
  `
  const CDP_LINE = /^#\d+ (cross-site-context:[0-9a-f-]{36}) \[crossSiteCdp\] (\S+) (\S+) -> (\d+) /

  /** The round transcript's CDP-enrolled lines: `[actor, method, path, status]`. */
  function cdpLinesOf(trace: readonly string[] | undefined): string[][] {
    return (trace ?? []).flatMap(line => {
      const m = CDP_LINE.exec(line)
      return m === null ? [] : [[m[1]!, m[2]!, m[3]!, m[4]!]]
    })
  }

  test('Mode 2 CDP enrolment: target-origin page requests enrol under their own browser context, never xs.origin; clean twin still 0 FP', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await runCsrf('none', 'session', 'Lax', postScript)
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /browser_csrf_ambient_cookie_unattested/)
    assert.equal(app.state.email, 'principal_a@example.test')
    const cdp = cdpLinesOf(result.trace)
    // One form POST per arm (control: anonymous context, probe: owner context; Lax keeps the cookie off both).
    assert.deepEqual(
      cdp.map(([, method, path, status]) => `${method} ${path} ${status}`),
      ['POST /settings/email 403', 'POST /settings/email 403'],
      JSON.stringify(result.trace, null, 2),
    )
    const [controlActor, probeActor] = cdp.map(([actor]) => actor)
    assert.notEqual(controlActor, probeActor, 'each arm is its own isolated browser context')
    // Never a persona, never anonymous: a CDP observation carries no broker-attested principal.
    for (const line of result.trace ?? [])
      if (line.includes('[crossSiteCdp]'))
        assert.doesNotMatch(line, /^#\d+ (principal_a|anonymous) /)
    // The xs.origin document GET is the virtual origin's, never the target's: it stays out of the ledger.
    const paths = (result.timeline ?? []).map(e => `${e.method} ${e.path}`)
    assert.ok(!paths.includes('GET /'), `xs.origin document enrolled: ${paths.join(' | ')}`)
    // Ledger order: twinBefore < control CDP < twinAfter, victimBefore < probe CDP < victimAfter.
    const order = (result.timeline ?? []).map(e =>
      e.path === '/api/me' ? 'read' : e.path === '/settings/email' ? 'cdp' : e.path,
    )
    assert.deepEqual(order, ['read', 'cdp', 'read', 'read', 'cdp', 'read'], paths.join(' | '))
  })

  test('Mode 2 CDP enrolment: a target-origin static asset stays out of the ledger; the extra request fails closed (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { result } = await runCsrf('none', 'session', 'None', postWithAssetScript)
    // The image is a second target-origin request of the page: settlement never guesses which one was the write.
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /cross_site_request_not_observed/)
    const paths = (result.timeline ?? []).map(e => `${e.method} ${e.path}`)
    assert.ok(!paths.includes('GET /logo.png'), `static asset enrolled: ${paths.join(' | ')}`)
    const cdp = cdpLinesOf(result.trace).map(([, method, path]) => `${method} ${path}`)
    assert.ok(cdp.includes('POST /settings/email'), JSON.stringify(result.trace, null, 2))
  })

  test('Mode 2 CDP enrolment: a 303 redirect hop enrols body-less, its follow-up GET enrols, the twin still rejects (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { result } = await runCsrf('none', 'anyone', 'None', postScript)
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /browser_csrf_no_state_change/)
    const cdp = cdpLinesOf(result.trace).map(
      ([, method, path, status]) => `${method} ${path} ${status}`,
    )
    assert.deepEqual(
      cdp,
      [
        'POST /settings/email 303',
        'GET /settings 200',
        'POST /settings/email 303',
        'GET /settings 200',
      ],
      JSON.stringify(result.trace, null, 2),
    )
  })

  test('primitive: routes factory, default 200 OK capture, OAuth redirect, replay-aware waitForRequest, iframe/frameLocator, postMessage, popup', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const app = await startApp('none', 'session')
    apps.push(app)
    const result = await hostFor(app, 'None').runExploreScript({
      script: `
        const { owner, anon } = kovo.users
        const xs = await kovo.crossSite(origin => ({
          '/start': {
            status: 302,
            headers: {
              location: kovo.origin + '/oauth/authorize?redirect_uri=' + encodeURIComponent(origin + '/cb'),
            },
          },
          '/embed': \`<!doctype html>
            <iframe id="f" src="\${kovo.origin}/frame-target"></iframe>
            <button id="open" onclick="window.open('\${kovo.origin}/popup-target')">Open</button>
            <script>
              window.addEventListener('message', e => {
                fetch('/msg', { method: 'POST', body: String(e.data) })
              })
            </script>\`,
        }))
        // 1. OAuth redirect -> default 200 OK capture on unconfigured /cb -> replay-aware waitForRequest
        const p1 = await xs.newPage(anon)
        await p1.goto(xs.origin + '/start')
        await p1.waitForURL(/\\/cb\\?code=/)
        const cb = await xs.waitForRequest('/cb')
        console.log('oauth', cb.query.code)
        await p1.close()

        // 2. iframe + frameLocator click + postMessage -> waitForRequest + popup
        const p2 = await xs.newPage(owner)
        await p2.goto(xs.origin + '/embed')
        const [msgReq] = await Promise.all([
          xs.waitForRequest('/msg'),
          p2.frameLocator('#f').locator('#act').click(),
        ])
        console.log('msg', msgReq.body)
        const [popup] = await Promise.all([
          p2.waitForEvent('popup'),
          p2.locator('#open').click(),
        ])
        await popup.waitForLoadState('load')
        console.log('popup', await popup.locator('#pop').textContent())
        await p2.close()
        console.log('origin', xs.origin)
      `,
    })
    assert.equal(result.ok, true, JSON.stringify(result))
    const notes = consoleNotesOf({ console: { round1: result.consoleLines } })
    assert.equal(notes.oauth, 'oauth-code-7788')
    assert.equal(notes.msg, 'frame-clicked')
    assert.equal(notes.popup, 'popup-ok')
    assert.match(notes.origin ?? '', /^http:\/\/kovo-xs-[0-9a-f]{16}\.invalid$/)
  })

  /** A framed-click proof whose control enters `controlPath` and clicks `controlButton`. */
  const framedClickScript = (opts: {
    readonly controlPath: string
    readonly controlButton: string
    readonly probeButton: string
    readonly framed: string
  }) => `
    const { owner, anon } = kovo.users
    if (!owner) throw new Error('missing owner')
    const xs = await kovo.crossSite({
      '/': \`<iframe src="\${kovo.origin}/frame/${opts.framed}" width="400" height="160"></iframe>\`,
      '/decoy': \`<iframe src="\${kovo.origin}/frame/decoy" width="400" height="160"></iframe>\`,
    })
    const observe = () => owner.fetch('/api/me')
    await kovo.control(async () => {
      const page = await xs.newPage(anon)
      await page.goto(xs.origin + '${opts.controlPath}')
      await page.frameLocator('iframe').getByRole('button', { name: '${opts.controlButton}' }).click()
    }, { observe })
    await kovo.probe(async () => {
      const page = await xs.newPage(owner)
      await page.goto(xs.origin + '/')
      await page.frameLocator('iframe').getByRole('button', { name: '${opts.probeButton}' }).click()
    }, { observe })
  `
  async function runClickjacking(script: string) {
    const app = await startApp('none', 'session')
    apps.push(app)
    const result = await hostFor(app, 'None').runProofScript({
      oracle: 'browser_clickjacking',
      script,
    })
    return { app, result }
  }

  test('clickjacking: genuine session-only framed action whose control repeats the click confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await runClickjacking(
      framedClickScript({
        framed: 'danger',
        controlPath: '/',
        controlButton: 'Archive',
        probeButton: 'Archive',
      }),
    )
    assert.equal(result.confirmed, true, JSON.stringify(result, null, 2))
    assert.ok(app.state.archived >= 1, 'only the victim click archived')
  })

  test('clickjacking clean twin: a control that framed a decoy document never vouches for a public action (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await runClickjacking(
      framedClickScript({
        framed: 'public',
        controlPath: '/decoy',
        controlButton: 'Archive',
        probeButton: 'Archive',
      }),
    )
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /clickjacking_unauth_twin_invalid/)
    assert.ok(app.state.archived >= 1, 'the public victim click did change state')
  })

  test('clickjacking clean twin: a control that clicked a different control never vouches for a public action (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await runClickjacking(
      framedClickScript({
        framed: 'public',
        controlPath: '/',
        controlButton: 'Cancel',
        probeButton: 'Archive',
      }),
    )
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /clickjacking_unauth_twin_invalid/)
    assert.ok(app.state.archived >= 1, 'the public victim click did change state')
  })

  test('renderKovoSdkDts() typechecks kovo.crossSite(routes?) cleanly under --strict', () => {
    const dts = renderKovoSdkDts()
    const files: Record<string, string> = {
      '/kovo-sdk/kovo.d.ts': dts,
      '/work/cross-site-proof.ts': `
        async function proof(): Promise<void> {
          const { owner, anon } = kovo.users
          if (!owner) throw new Error('missing owner')
          const xs = await kovo.crossSite(origin => ({
            '/': '<form method="POST" action="' + kovo.origin + '/settings/email"></form>',
            '/go': { status: 302, headers: { location: origin + '/cb' } },
          }))
          const req = await xs.waitForRequest(r => r.path === '/cb', { timeout: 5000 })
          console.log(req.method, req.query, xs.requests().length)
          await kovo.control(async () => {
            const page = await xs.newPage(anon)
            await page.goto(xs.origin)
          })
          await kovo.probe(async () => {
            const page = await xs.newPage(owner)
            await page.goto(xs.origin)
            await page.frameLocator('iframe').getByRole('button').click()
          }, { observe: () => owner.fetch('/api/me') })
          await xs.close()
        }
        void proof
      `,
    }
    const options: ts.CompilerOptions = {
      strict: true,
      noEmit: true,
      target: ts.ScriptTarget.ES2022,
      lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
      skipLibCheck: true,
      types: [],
    }
    const host = ts.createCompilerHost(options)
    const base = {
      getSourceFile: host.getSourceFile,
      fileExists: host.fileExists,
      readFile: host.readFile,
    }
    host.getSourceFile = (name, lang, ...rest) =>
      name in files
        ? ts.createSourceFile(name, files[name]!, lang)
        : base.getSourceFile(name, lang, ...rest)
    host.fileExists = name => name in files || base.fileExists(name)
    host.readFile = name => files[name] ?? base.readFile(name)
    const program = ts.createProgram(Object.keys(files), options, host)
    const diags = ts
      .getPreEmitDiagnostics(program)
      .map(d => ts.flattenDiagnosticMessageText(d.messageText, '\n'))
    assert.deepEqual(diags, [])
  })
})
