/**
 * A sign-in that comes back from an identity provider's page, in the production sign-in browser on a plain-HTTP lab app:
 *   - the app sets its cookies as `SameSite=None; Secure`. The browser keeps them and sends them back, another site's page
 *     still gets nothing from them, and what Kovo records is the `None` the app sent;
 *   - the app loads its provider's library on its sign-in address alone;
 *   - a provider that signs the account in and has no way back, and one that calls the app's library too old, are told as that.
 * Skipped, with the launch error, when this node has no Playwright Chromium.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { cookieCodec } from '../src/server/boundary/auth/auth-credential-codec.ts'
import { attestIssuedSameSite } from '../src/server/boundary/auth/issued-same-site.ts'
import {
  keepLabSecureCookies,
  keepLabSecureCookiesOf,
} from '../src/server/boundary/auth/lab-secure-cookie.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { crossSiteSeedCookies } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  custodyCookieOfRecord,
  playwrightCookieOf,
} from '../src/server/boundary/custody/session-snapshot-codec.ts'
import { ACCOUNT, signInAt, type DriveOptions } from './helpers/form-login-driver.ts'
import { refreshBrowserSessionForTest } from './helpers/browser-session-test-factory.ts'
import { chromiumGap } from './helpers/real-sign-in-browser.ts'
import { routedProvider, signInFlowApp, type FlowRoute } from './helpers/sign-in-flow-app.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const SKIP = await chromiumGap()
const SESSION = 'provider_return_session_0123456789abcdef'
const NONE = 'Path=/; HttpOnly; Secure; SameSite=None'
const CODE = '424242'
/** The provider's page asks for the address and then for a code: Kovo never hands a faked provider the password. */
const ADDRESS_FORM = `<form method="post"><input name="username" type="email"><button type="submit">Next</button></form>`
const CODE_FORM = `<form method="post"><input name="code" autocomplete="one-time-code"><button type="submit">Go</button></form>`

const holds = (req: IncomingMessage, pair: string): boolean =>
  (req.headers.cookie ?? '').split('; ').includes(pair)

/** The app by a name of the lab: only an origin off loopback is untrustworthy to a browser, as `http://app:3000` is. */
const labOrigin = (loopback: string): string => loopback.replace('127.0.0.1', 'app-a')

/** An app that sends its visitor to the provider's own page; `finish` is that page's answer to the right code. */
async function hostedSignIn(
  t: TestContext,
  finish: (app: string) => { status?: number; headers?: Record<string, string>; body?: string },
  routes: Readonly<Record<string, FlowRoute>> = {},
  stateCookie = false,
) {
  let origin = ''
  const provider = await routedProvider(t, 'provider-a', (req, body) => {
    if (req.method !== 'POST') return { body: ADDRESS_FORM }
    const code = new URLSearchParams(body).get('code')
    if (code === null) return { body: CODE_FORM }
    return code === CODE ? finish(origin) : { body: `<p>Wrong code</p>${CODE_FORM}` }
  })
  const app = await signInFlowApp(t, {
    'GET /login': {
      status: 302,
      headers: {
        location: `${provider.origin}/sign-in`,
        ...(stateCookie ? { 'set-cookie': `state=lab-state-1; ${NONE}` } : {}),
      },
    },
    ...routes,
  })
  origin = labOrigin(app.origin)
  const signIn = (options: DriveOptions = {}) =>
    signInAt(origin, {
      ...{ vendorRoutes: provider.routes, idpOrigins: [provider.origin], timeoutMs: 8_000 },
      ...options,
    })
  return { ...app, origin, signIn }
}

test('a `None; Secure` cookie is kept over plain HTTP, sent back after the return, and recorded as the app sent it', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const homes: boolean[] = []
  const app = await hostedSignIn(
    t,
    origin => ({ status: 302, headers: { location: `${origin}/callback?code=c-1` } }),
    {
      // The provider's page led here from another site: the app knows its visitor by the cookie from before.
      'GET /callback': req =>
        holds(req, 'state=lab-state-1')
          ? { status: 303, headers: { location: '/', 'set-cookie': `sid=${SESSION}; ${NONE}` } }
          : { status: 400, body: 'unknown state' },
      'GET /': req => {
        homes.push(holds(req, `sid=${SESSION}`))
        return { body: '<p>home</p>' }
      },
    },
    true,
  )
  const session = await app.signIn()
  assert.ok(!(session instanceof Error), String(session))
  assert.ok(session.value.includes(`sid=${SESSION}`), session.value)
  assert.equal(homes.at(-1), true, 'the app itself got it back')
  const cookies = session.bundle?.cookies ?? []
  const sid = cookies.find(({ name }) => name === 'sid')
  assert.ok(sid)
  assert.deepEqual([sid.sameSite, sid.issuedSameSite, sid.secure], ['Lax', 'None', undefined])
  // A cross-site page of a run gets no cookie that the app sent as `None; Secure` and the lab cannot carry as that.
  const { seeds, dropped } = crossSiteSeedCookies(
    cookies.map(custodyCookieOfRecord),
    new URL(app.origin),
  )
  assert.deepEqual(seeds, [])
  assert.deepEqual(
    new Set(dropped.map(({ reason }) => reason)),
    new Set(['samesite_none_without_secure']),
  )
})

test("another site's page sends the kept cookie with no write, frame or fetch", async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const got = new Map<string, boolean>()
  let port = 0
  const server = createServer((req, res) => {
    const { pathname } = new URL(req.url ?? '/', 'http://app-a')
    got.set(`${req.method} ${pathname}`, holds(req, `sid=${SESSION}`))
    const html = { 'content-type': 'text/html' }
    if (pathname === '/in') {
      const sent = { 'set-cookie': [`sid=${SESSION}; ${NONE}`] }
      const handed = keepLabSecureCookies(() => true)(new URL(`http://app-a:${port}/in`), sent)
      return void res.writeHead(200, { ...html, ...handed }).end('in')
    }
    if (pathname !== '/other-site') return void res.writeHead(200, html).end('ok')
    const app = `http://app-a:${port}`
    res.writeHead(200, html).end(`<iframe src="${app}/frame"></iframe><a href="${app}/link">go</a>
      <form method="post" action="${app}/write"><button>send</button></form><script>
        window.asked = Promise.allSettled(['GET', 'POST'].map(method =>
          fetch('${app}/fetch', { method, mode: 'no-cors', credentials: 'include' })))
      </script>`)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => (server.closeAllConnections(), server.close()))
  port = (server.address() as AddressInfo).port
  const browser = await chromium.launch({
    args: ['--host-resolver-rules=MAP app-a 127.0.0.1, MAP other-b 127.0.0.1'],
  })
  t.after(() => browser.close())
  const page = await browser.newPage()
  await page.goto(`http://app-a:${port}/in`)
  await page.goto(`http://app-a:${port}/home`)
  const elsewhere = async () => {
    await page.goto(`http://other-b:${port}/other-site`)
    await page.evaluate('window.asked')
  }
  await elsewhere()
  await Promise.all([page.waitForURL('**/write'), page.click('button')])
  await elsewhere()
  await Promise.all([page.waitForURL('**/link'), page.click('a')])
  const carried = [
    'GET /home',
    'GET /frame',
    'GET /fetch',
    'POST /fetch',
    'POST /write',
    'GET /link',
  ]
  assert.deepEqual(
    carried.map(request => [request, got.get(request)]),
    [
      ['GET /home', true],
      ['GET /frame', false],
      ['GET /fetch', false],
      ['POST /fetch', false],
      ['POST /write', false],
      // The way a provider's page leads back.
      ['GET /link', true],
    ],
  )
})

test('a session is renewed under such a cookie, and stays recorded as `None`', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const sent: string[] = []
  const app = await signInFlowApp(t, {
    'GET /home': req => {
      sent.push(req.headers.cookie ?? '')
      return { headers: { 'set-cookie': `sid=${SESSION}-renewed; ${NONE}` }, body: '<p>home</p>' }
    },
  })
  const origin = labOrigin(app.origin)
  const url = new URL(origin)
  const lines = [`sid=${SESSION}; ${NONE}`, `device=${SESSION}-device; ${NONE}`]
  const handed = keepLabSecureCookies(() => true)(url, { 'set-cookie': lines })['set-cookie'] ?? []
  const held = handed.flatMap(line => cookieCodec.parseSetCookieRecord(line, url) ?? [])
  const renewed = await refreshBrowserSessionForTest({
    ...{ targetOrigin: origin, verifyPath: '/home', allowLocalLab: true, settleMs: 500 },
    storageState: {
      cookies: held.map(cookie => playwrightCookieOf(custodyCookieOfRecord(cookie))),
      origins: [],
    },
    custodyManifest: {
      ...{ v: 1, capturedAt: Date.now(), truncated: false },
      ...{ refreshTuples: [], loginEntryRoutes: [], sessionEndRoutes: [] },
    },
    resolveHost: async () => ['127.0.0.1'],
  })
  assert.equal(sent[0], `sid=${SESSION}; device=${SESSION}-device`, 'the browser was given both')
  const none = { kind: 'wire_attested', issued: 'None' }
  assert.deepEqual(
    renewed.capture.cookies.map(({ name, value, sameSite }) => [name, value, sameSite]).sort(),
    [
      ['device', `${SESSION}-device`, none],
      ['sid', `${SESSION}-renewed`, none],
    ],
  )
})

test('the record keeps the attribute the app sent, whichever sign-in read the line', () => {
  const url = new URL('http://app-a:3000/login')
  const recordOf = (line: string) => {
    const answer = new Response(null, { headers: { 'set-cookie': line } })
    const handed = keepLabSecureCookiesOf(answer, { url, labOrigin: true })
    const [record] = cookieCodec.readSetCookie(handed.headers, url)
    // A browser's jar tells the attribute it holds the cookie under, and nothing of the one that was sent.
    const jar = record && { ...record, issuedSameSite: undefined }
    const responseHeaders = { 'set-cookie': handed.headers.getSetCookie() }
    const exchange = {
      ...{ method: 'POST', url: url.href, requestHeaders: {}, responseHeaders },
      requestBody: { kind: 'empty' } as const,
    }
    const [attested] = attestIssuedSameSite(jar ? [jar] : [], [exchange], [])
    return [record?.sameSite, record?.issuedSameSite, attested?.issuedSameSite]
  }
  assert.deepEqual(recordOf('sid=v1; Secure; SameSite=None'), ['Lax', 'None', 'None'])
  assert.deepEqual(recordOf('sid=v1; samesite = NONE ; secure; Partitioned'), [
    'Lax',
    'None',
    'None',
  ])
  // The last attribute of a name counts.
  assert.deepEqual(recordOf('sid=v1; SameSite=None; Secure; SameSite=Strict'), [
    'Strict',
    'Strict',
    'Strict',
  ])
  assert.deepEqual(recordOf('sid=v1; Secure; SameSite=Lax'), ['Lax', 'Lax', 'Lax'])
  assert.deepEqual(recordOf('sid=v1; Secure'), [undefined, 'omitted', 'omitted'])
  // The app's own mistake stays one: no browser keeps this cookie anywhere.
  assert.deepEqual(recordOf('sid=v1; SameSite=None'), ['None', undefined, undefined])
})

test('an app whose library runs on its sign-in address alone signs in, and no write reaches it', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  let signedIn = false
  const cors = { 'access-control-allow-origin': '*' }
  const provider = await routedProvider(t, 'provider-a', (req, body) => {
    if (req.method === 'POST') signedIn ||= new URLSearchParams(body).get('code') === CODE
    return { headers: cors, json: { session: signedIn ? SESSION : null } }
  })
  // The library tells the app before it stores the session, and waits for the answer for good.
  const library = `<main></main><script type="module">
    const ask = async init => (await (await fetch('${provider.origin}/session', init)).json()).session
    const store = token => { document.cookie = 'app_session=' + token + '; Path=/' }
    const known = await ask()
    if (known) store(known)
    else {
      const main = document.querySelector('main')
      const submitted = html => new Promise(done => {
        main.innerHTML = html
        main.firstChild.addEventListener('submit', event => {
          event.preventDefault()
          done(new URLSearchParams(new FormData(event.target)))
        })
      })
      await ask({ method: 'POST', body: await submitted(${JSON.stringify(ADDRESS_FORM)}) })
      const token = await ask({ method: 'POST', body: await submitted(${JSON.stringify(CODE_FORM)}) })
      await new Promise(done => fetch('/login', { method: 'POST', body: '[]' }).then(done, () => {}))
      store(token)
    }
  </script>`
  const homes: boolean[] = []
  const app = await signInFlowApp(t, {
    'GET /login': { body: library },
    'GET /': req => {
      homes.push(holds(req, `app_session=${SESSION}`))
      return { body: '<p>a first page without the library</p>' }
    },
  })
  const session = await signInAt(app.origin, { vendorRoutes: provider.routes, timeoutMs: 8_000 })
  assert.ok(!(session instanceof Error), String(session))
  assert.ok(session.value.includes(`app_session=${SESSION}`), session.value)
  assert.deepEqual(homes, [false, true], 'the app itself answered the session at the end')
  assert.deepEqual(app.writes, [])
})

const failedWith = (ended: unknown): PersonaAuthError => {
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  return ended
}

for (const [name, finish, says] of [
  [
    'shows its own page',
    () => ({ body: '<p>You are signed in.</p>' }),
    /the browser stopped at https:\/\/idp\.example\.test\/sign-in,/,
  ],
  [
    'leads to an address the sign-in may not go to',
    () => ({ body: "<script>location.href = 'http://elsewhere-b:3000/welcome'</script>" }),
    /the browser stopped at \S*elsewhere-b:3000\/welcome,.* elsewhere-b:3000\/welcome, but Kovo did not allow it/,
  ],
] as const)
  test(`a provider that signs the account in and then ${name} refused nobody`, async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const app = await hostedSignIn(t, finish)
    const failed = failedWith(await app.signIn())
    assert.equal(failed.observation?.cause.kind, 'no_way_back_from_provider', failed.message)
    assert.equal(failed.code, 'AUTH_FAILED')
    assert.match(failed.message, /seems signed in at the identity provider.*no way back to the app/)
    assert.match(failed.message, says)
    assert.doesNotMatch(failed.message, /credentials/)
  })

test('a code that the provider refuses on its own page is no sign-in there', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const app = await hostedSignIn(t, () => ({ body: `<p>Wrong code</p>${CODE_FORM}` }))
  const failed = failedWith(await app.signIn())
  assert.equal(failed.code, 'MFA_REQUIRED')
  assert.notEqual(failed.observation?.cause.kind, 'no_way_back_from_provider')
  assert.doesNotMatch(failed.message, /signed in at the identity provider/)
})

test('a library the provider calls too old is said as that, beside a control that leads to a provider', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const provider = await routedProvider(t, 'provider-a', () => ({ body: ADDRESS_FORM }))
  const app = await signInFlowApp(t, {
    'GET /login': {
      body: `<form><input name="username" type="email"><input name="password" type="password">
        <button type="submit">Go</button></form><a href="/start">Continue elsewhere</a><script>
        document.querySelector('form').addEventListener('submit', event => {
          event.preventDefault()
          const body = new URLSearchParams(new FormData(event.target))
          fetch('/provider/sign_ins', { method: 'POST', body })
        })
      </script>`,
    },
    // The app hands the library's requests on to its provider.
    'POST /provider/sign_ins': {
      status: 403,
      json: { errors: [{ code: 'clerk_js_outdated', message: 'Too old' }] },
    },
    'GET /start': { status: 302, headers: { location: `${provider.origin}/authorize` } },
  })
  const failed = failedWith(
    await signInAt(app.origin, {
      ...{ vendorRoutes: provider.routes, idpOrigins: [provider.origin], timeoutMs: 4_000 },
    }),
  )
  assert.equal(failed.observation?.cause.kind, 'sdk_outdated', failed.message)
})
