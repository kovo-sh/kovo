/**
 * A lab app in production mode marks its session cookie `Secure`, and the lab serves it over plain HTTP
 * (`http://<lab>-web:3000`). The production sign-in driver, its egress proxy and a real headless Chromium must keep that
 * cookie and send it back, for the lab's registered origins only.
 *
 * Chromium's `--unsafely-treat-insecure-origin-as-secure` is not how: the headless shell Kovo ships never hands that flag
 * to its renderer and network processes, so there it changes neither cookies nor `isSecureContext`. The sign-in proxy
 * drops `Secure` from exactly these origins' `Set-Cookie` lines instead (`lab-secure-cookie.ts`).
 *
 * At a lab's secure address (`http://<service>.<app>-<8 hex digits>.localhost`) Chromium itself takes the origin for a
 * secure one, so nothing is dropped or changed there; and as such a name may lead to this computer once its service is
 * stopped, Kovo's own lookup refuses it then.
 *
 * Loopback only; the Chromium cases skip (with the launch error) when this node has no Playwright Chromium.
 */
import assert from 'node:assert/strict'
import dns from 'node:dns/promises'
import http from 'node:http'
import { syncBuiltinESMExports } from 'node:module'
import type { AddressInfo } from 'node:net'
import { before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { CredentialTransport } from '../src/server/boundary/auth/credential-transport.ts'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import {
  defaultResolveHost,
  resolveAndValidateHost,
} from '../src/server/boundary/egress/gateway-address.ts'
import { defaultEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import { isErr, isOk } from '../src/server/core/fx/result.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { awaitOriginRecovery } from '../src/server/boundary/transport/origin-recovery-probe.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { FORM, signInAt } from './helpers/form-login-driver.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const LAB_HOST = 'web.shop-0123abcd.localhost'
/** An address on the lab's network, where nothing of a test listens. */
const LAB_ADDRESS = '172.30.0.9'
/** What the system's lookup says of {@link LAB_HOST}; Kovo's own lookup (`defaultResolveHost`) runs for real. */
let systemAnswer: readonly string[] = [LAB_ADDRESS]
const realLookup = dns.lookup
dns.lookup = (async (host: string, options: never) =>
  host.toLowerCase().replace(/\.$/, '') === LAB_HOST
    ? systemAnswer.map(address => ({ address, family: address.includes(':') ? 6 : 4 }))
    : await realLookup(host, options)) as typeof dns.lookup
syncBuiltinESMExports()

const SESSION = 'sid=lab_session_0123456789abcdef'

/**
 * A form that signs in only with what a secure context gives its script, on a page whose policy asks for https. It tells
 * whether the page found `navigator.serviceWorker`.
 */
const SECURE_CONTEXT_FORM = `${FORM}<script src="/app.js"></script>`
const SECURE_CONTEXT_JS = `const form = document.getElementById('login')
form.addEventListener('submit', async event => {
  event.preventDefault()
  const bytes = new TextEncoder().encode(form.password.value)
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  const add = (name, value) => form.append(Object.assign(document.createElement('input'), { type: 'hidden', name, value }))
  add('digest', digest.length)
  add('worker', 'serviceWorker' in navigator ? 'found' : 'none')
  form.submit()
})`

/** A production-mode app on loopback, the `Cookie` header of every `/home` it answered, and each request it got. */
async function secureCookieApp(
  t: TestContext,
  setCookie = `${SESSION}; Path=/; HttpOnly; Secure; SameSite=Lax`,
  form = FORM,
) {
  const homeCookies: string[] = []
  const seen: string[] = []
  const signIns: URLSearchParams[] = []
  const server = http.createServer((req, res) => {
    seen.push(`${req.method} ${req.url}`)
    if (req.method === 'POST') {
      let body = ''
      req.on('data', chunk => (body += chunk))
      req.on('end', () => {
        signIns.push(new URLSearchParams(body))
        res.writeHead(303, { location: '/home', 'set-cookie': setCookie }).end()
      })
      return
    }
    req.resume()
    if (req.url === '/app.js')
      return void res.writeHead(200, { 'content-type': 'text/javascript' }).end(SECURE_CONTEXT_JS)
    res.setHeader('content-security-policy', 'upgrade-insecure-requests')
    const home = req.url === '/home'
    if (home) homeCookies.push(req.headers.cookie ?? '')
    res.writeHead(200, { 'content-type': 'text/html' }).end(home ? '<p>Signed in</p>' : form)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(async () => {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  })
  return { port: (server.address() as AddressInfo).port, homeCookies, seen, signIns }
}

describe("a Secure session cookie on the lab's plain-http origin", () => {
  let missing: string | null = null
  before(async () => {
    try {
      const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions(),
      )
      await browser.close()
    } catch (err) {
      missing = `no Playwright Chromium on this node: ${String(err)}`
    }
  })

  test('the sign-in browser keeps it and sends it back to a lab origin', async t => {
    if (missing !== null) return t.skip(missing)
    const app = await secureCookieApp(t)
    const session = await signInAt(`http://shop-0123abcd-web:${app.port}`)
    assert.ok(!(session instanceof Error), String(session))
    assert.ok(session.value.includes(SESSION), 'the minted session holds the cookie')
    assert.deepEqual(app.homeCookies, [SESSION], 'the page after the sign-in was sent the cookie')
  })

  for (const [what, setCookie, sameSite, form] of [
    [
      'a `__Secure-` cookie sent as `None`',
      '__Secure-SID; Path=/; HttpOnly; Secure; SameSite=None',
      'None',
      FORM,
    ],
    [
      'a `__Host-` cookie, by a form that needs `crypto.subtle`,',
      '__Host-SID; Path=/; HttpOnly; Secure; SameSite=Lax',
      'Lax',
      SECURE_CONTEXT_FORM,
    ],
  ] as const)
    test(`at the secure lab address ${what} is kept as the app sent it`, async t => {
      if (missing !== null) return t.skip(missing)
      const line = setCookie.replace('SID', SESSION)
      const pair = line.split(';', 1)[0]!
      const app = await secureCookieApp(t, line, form)
      const session = await signInAt(`http://${LAB_HOST}:${app.port}`)
      assert.ok(!(session instanceof Error), String(session))
      assert.deepEqual(app.homeCookies, [pair])
      const [cookie, ...others] = session.bundle?.cookies ?? []
      assert.deepEqual(others, [])
      assert.equal(`${cookie?.name}=${cookie?.value}`, pair)
      assert.deepEqual(
        [cookie?.secure, cookie?.sameSite, cookie?.issuedSameSite],
        [true, sameSite, sameSite],
      )
      const [signIn] = app.signIns
      const ofScript = form === FORM ? [null, null] : ['32', 'none']
      assert.deepEqual([signIn?.get('digest'), signIn?.get('worker')], ofScript)
    })

  test('an origin outside the lab gets no such treatment', async t => {
    const app = await secureCookieApp(t)
    for (const host of [
      ...['sso.app-a.example', 'evil.localhost', 'web.shop.localhost', 'localhost.evil.test'],
      ...[`${LAB_HOST}.evil.test`, `a.${LAB_HOST}`, `${LAB_HOST}.`],
    ]) {
      const session = await signInAt(`http://${host}:${app.port}`)
      assert.ok(session instanceof Error, `no session from ${host} over plain HTTP`)
      assert.match(session.message, /credentials are never sent over plaintext HTTP/, host)
    }
    assert.deepEqual(app.seen, [])
  })

  test('a stopped lab is told apart, and what answers on this computer gets nothing', async t => {
    if (missing !== null) return t.skip(missing)
    const app = await secureCookieApp(t)
    systemAnswer = ['127.0.0.1']
    t.after(() => (systemAnswer = [LAB_ADDRESS]))
    const origin = `http://${LAB_HOST}:${app.port}`
    const session = await signInAt(origin, { resolveHost: defaultResolveHost })
    assert.ok(session instanceof Error)
    assert.ok(
      session.message.startsWith(`The lab app at ${origin} is not running`),
      session.message,
    )
    assert.deepEqual(app.seen, [])
  })

  test("a foreign page's call carries the `None` cookie of the lab and not its `Lax` one", async t => {
    if (missing !== null) return t.skip(missing)
    const app = await secureCookieApp(t)
    const canonicalOrigin = `http://${LAB_HOST}:3000`
    // A copy of the lab, so that the lab's own address stays one on its network.
    const dial = {
      ...{ forkId: `kovo-copy-${'ab'.repeat(16)}`, s0Epoch: null, templateId: null },
      ...{ canonicalOrigin, loopbackOrigin: `http://127.0.0.1:${app.port}` },
    }
    const signal = AbortSignal.timeout(30_000)
    const opened = await openCrossSiteLiveOrigin(
      {
        ...{ targetOrigin: canonicalOrigin, universe: { kind: 'fork', dial } as const, signal },
        ...{ cookieSource: { kind: 'persona_baseline' } as const, upstreams: new Map() },
        custody: { kind: 'guarded', admit: async () => undefined },
      },
      grantOf(canonicalOrigin, [
        labCookie('__Secure-none', 'None'),
        labCookie('__Secure-lax', 'Lax'),
      ]),
      new RequestBroker(),
    )
    assert.ok(opened.kind === 'open', JSON.stringify(opened))
    t.after(() => opened.close())
    const body = `<script>fetch('${canonicalOrigin}/home', { mode: 'no-cors', credentials: 'include' })
      .finally(() => { location.hash = 'done' })</script>`
    const headerEntries: [string, string][] = [['content-type', 'text/html']]
    opened.setRoutes(new Map([['/', { status: 200, headerEntries, body }]]))
    const { page } = await opened.newPage('owner', signal, { kind: 'unarmed' })
    await page.goto(opened.origin)
    await page.waitForURL(url => url.hash === '#done')
    assert.deepEqual(app.homeCookies, ['__Secure-none=lab_none_0123456789abcdef'])
  })
})

const labCookie = (name: string, sameSite: 'None' | 'Lax'): PersonaCookieRecord => ({
  ...{ name, value: `lab_${sameSite.toLowerCase()}_0123456789abcdef`, domain: LAB_HOST, path: '/' },
  ...{ secure: true, httpOnly: true, sameSite, issuedSameSite: sameSite },
})

/** A scan's grant for the lab at `origin`, whose signed-in account `owner` holds `cookies`. */
function grantOf(origin: string, cookies: readonly PersonaCookieRecord[]): Grant {
  const value = cookies.map(cookie => `${cookie.name}=${cookie.value}`).join('; ')
  const session = { headerType: 'cookie', value, adapterUsed: 'test', bundle: { cookies } }
  const owner = {
    ...{ id: 'owner', handle: 'owner', authKind: 'login', secret: '', secretRef: '' },
    ...{ originAllowlist: [origin], session },
  }
  return {
    ...makeLabGrant(origin, { allowLocalLab: true }),
    personas: new Map([['owner', owner]]),
  } as unknown as Grant
}

/** One read of `origin` by the scan, as `owner`. */
const scanRead = (broker: RequestBroker, origin: string) =>
  broker.executeHttp(
    {
      ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
      ...{ origin, method: 'GET', pathAndQuery: '/home', persona: 'owner' },
    } as Parameters<RequestBroker['executeHttp']>[0],
    grantOf(origin, [labCookie('__Secure-sid', 'None')]),
    AbortSignal.timeout(5_000),
  )

test('a scan request to the secure lab address carries the `__Secure-` cookie', async t => {
  const app = await secureCookieApp(t)
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  assert.equal((await scanRead(broker, `http://${LAB_HOST}:${app.port}`)).status, 200)
  assert.deepEqual(app.homeCookies, ['__Secure-sid=lab_none_0123456789abcdef'])
})

test("nothing connects to a lab whose name leads to this computer, by Kovo's own lookup at each connection", async t => {
  const app = await secureCookieApp(t)
  t.after(() => (systemAnswer = [LAB_ADDRESS]))
  const origin = `http://${LAB_HOST}:${app.port}`
  const denied: string[] = []
  const policy = {
    ...{ allowLocalLab: true, allowedOrigins: [origin] },
    onDenied: ({ code }: { code: string }) => void denied.push(code),
  }
  const notRunning = { code: 'lab_not_running', message: /the lab is not running/ }
  for (const answer of [
    ...[['127.0.0.1'], ['::1'], ['127.8.0.1'], ['::ffff:127.0.0.1']],
    ...[
      [LAB_ADDRESS, '127.0.0.1'],
      [LAB_ADDRESS, '::1'],
      ['::1', LAB_ADDRESS],
    ],
  ]) {
    systemAnswer = [LAB_ADDRESS]
    const found = await resolveAndValidateHost(origin, policy)
    assert.ok(isOk(found))
    assert.deepEqual(found.value.addresses, [{ address: LAB_ADDRESS, family: 4 }])
    systemAnswer = answer
    const refused = await resolveAndValidateHost(origin, policy)
    assert.ok(isErr(refused), answer.join())
    assert.equal(refused.error.code, notRunning.code)
    assert.match(refused.error.reason, notRunning.message)
    // DNS compares names without their case and their last dot.
    await assert.rejects(
      defaultResolveHost(`${LAB_HOST.toUpperCase()}.`),
      notRunning,
      answer.join(),
    )
    assert.equal(denied.splice(0).join(), 'lab_not_running')
  }

  const broker = new RequestBroker()
  t.after(() => broker.closeTransport())
  await assert.rejects(scanRead(broker, origin), /the lab is not running/)
  const transport = new CredentialTransport({
    ...{ fetchImpl: undefined, resolveHost: defaultResolveHost, resolveHostInjected: false },
    ...{ egress: defaultEgressBoundary, killSwitch: new GlobalKillSwitch(), timeoutMs: 5_000 },
  })
  const scope = { allowlist: [origin], plaintext: 'local_lab' } as const
  const target = await transport.assertCredentialTarget(`${origin}/login`, scope, 'JSON login URL')
  assert.ok(isErr(target))
  assert.equal(target.error.kind, 'not_connected')
  assert.match(target.error.message, /the lab is not running/)
  const recovery = await awaitOriginRecovery(`${origin}/home`, 1)
  assert.ok(recovery.kind === 'unrecovered', recovery.kind)
  assert.match(recovery.lastError, /the lab is not running/)
  assert.deepEqual(app.seen, [])
})
