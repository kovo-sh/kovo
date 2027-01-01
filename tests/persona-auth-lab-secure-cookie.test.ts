/**
 * Login test accounts on Kovo's plain-HTTP local lab whose app sets its session cookie with `Secure` (common in
 * production builds):
 * - under the plaintext lab grant (local-lab project + exact lab origin), the form-login proxy strips `Secure` from
 *   that origin's `Set-Cookie` so the sign-in browser keeps the cookie and sends it back; `__Secure-` / `__Host-`
 *   cookies and every non-lab or trustworthy origin stay untouched;
 * - a sign-in whose `Secure` cookie the browser dropped reports that reason, never a rejected password (a real
 *   `PersonaAuthManager`; only the Playwright browser driver is faked); with the server's lab flag off the same
 *   plain-HTTP sign-in is refused before any browser launch;
 * - a cookie test account whose protected page redirects to the project's recorded sign-in page reports `expired`
 *   (a real `RequestBroker` against a `127.0.0.1` loopback app).
 */
import { asAuthBrowserDriver, inFormField } from './helpers/auth-browser-driver-fake.ts'
import type {
  AuthBrowserDriver,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { PersonaAuthError, PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { cookieCodec } from '../src/server/boundary/auth/auth-credential-codec.ts'
import {
  attestIssuedSameSite,
  cookiesIssuedBy,
} from '../src/server/boundary/auth/issued-same-site.ts'
import {
  keepLabSecureCookies,
  keepLabSecureCookiesOf,
} from '../src/server/boundary/auth/lab-secure-cookie.ts'
import { LOGIN_AFFORDANCES } from '../src/server/boundary/auth/login-affordances.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'
import { storeLegacyLabScope } from './helpers/legacy-lab-scope.ts'
import { settledWaitFor } from './helpers/settled-locator-wait.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'

const SESSION_LINE = 'sid=lab_session_0123456789abcdef; Path=/; HttpOnly; Secure; SameSite=Lax'
const HOST_PREFIXED_LINE = '__Host-csrf=lab_csrf_0123456789; Path=/; Secure'
const LAB_ORIGIN = 'http://app:3000'
/** An allowlisted plain-HTTP origin that is NOT lab-shaped (a dotted public hostname): outside the lab grant. */
const NON_LAB_ORIGIN = 'http://sso.app-a.example:3000'

function labStore(t: TestContext, seed: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-secure-cookie-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Lab secure cookie',
    seeds: [seed],
    environment: 'local-lab',
  })
  return { storage, projectId }
}

/** A plain-HTTP lab app on loopback whose login page sets a `Secure` session cookie and a `__Host-` cookie. */
async function secureCookieApp(t: TestContext): Promise<string> {
  const server = createServer((_req, res) => {
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'set-cookie': [SESSION_LINE, HOST_PREFIXED_LINE],
    })
    res.end('<!doctype html><p>login</p>')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.closeAllConnections())
  t.after(() => server.close())
  return `http://app:${(server.address() as AddressInfo).port}`
}

/** One absolute-form request through the form-login proxy, returning the raw `Set-Cookie` lines Chromium would see. */
async function setCookieViaProxy(
  proxy: { server: string; username: string; password: string },
  target: string,
): Promise<string[]> {
  const proxyUrl = new URL(proxy.server)
  const auth = Buffer.from(`${proxy.username}:${proxy.password}`).toString('base64')
  return await new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: proxyUrl.hostname,
        port: Number(proxyUrl.port),
        method: 'GET',
        path: target,
        headers: { host: new URL(target).host, 'proxy-authorization': `Basic ${auth}` },
      },
      res => {
        res.resume()
        res.on('end', () => resolve(res.headers['set-cookie'] ?? []))
      },
    )
    req.on('error', reject)
    req.end()
  })
}

test('lab project + lab origin over http: the sign-in proxy keeps the Secure session cookie', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const origin = await secureCookieApp(t)
  const { storage, projectId } = labStore(t, origin)
  const persona = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'lab_user',
    roleLabel: 'User A',
    originAllowlist: [origin],
    authKind: 'login',
    loginConfig: {
      adapter: 'browser_session',
      email: 'alice@lab.test',
      loginUrl: `${origin}/login`,
    },
    secret: 'lab-pass-1',
    canaryMarkers: [],
  })
  let lines: string[] = []
  const browser = asAuthBrowserDriver({
    async newContext(options) {
      const proxy = (options as { proxy: { server: string; username: string; password: string } })
        .proxy
      lines = await setCookieViaProxy(proxy, `${origin}/login`)
      throw new PersonaAuthError('AUTH_FAILED', 'probe-complete')
    },
    async close() {},
  })
  const manager = new PersonaAuthManager({
    launchBrowser: async () => browser,
    resolveHost: async host => (host === 'app' ? ['127.0.0.1'] : []),
  })
  await assert.rejects(
    manager.authenticatePersona(storage, projectId, persona.id),
    /probe-complete/,
  )
  assert.deepEqual(lines, [
    'sid=lab_session_0123456789abcdef; Path=/; HttpOnly; SameSite=Lax',
    // A `__Host-` cookie requires `Secure`: stripping it would make the browser reject the cookie anyway.
    HOST_PREFIXED_LINE,
  ])
})

test('outside the lab scope the Secure attribute is untouched (non-lab, https, and loopback origins)', () => {
  const keep = keepLabSecureCookies(origin => origin === 'http://app:3000')
  const headers = { 'set-cookie': [SESSION_LINE] }
  assert.deepEqual(keep(new URL('http://app-b:3000/login'), headers), headers)
  assert.deepEqual(keep(new URL('https://app:3000/login'), headers), headers)
  const loopbackOnly = keepLabSecureCookies(() => true)
  assert.deepEqual(loopbackOnly(new URL('http://127.0.0.1:3000/login'), headers), headers)
  assert.deepEqual(keep(new URL('http://app:3000/login'), headers)['set-cookie'], [
    'sid=lab_session_0123456789abcdef; Path=/; HttpOnly; SameSite=Lax',
  ])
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
    const [attested] = attestIssuedSameSite(jar ? [jar] : [], cookiesIssuedBy([exchange]), [])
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

/**
 * A real `PersonaAuthManager` form login (only the Playwright browser driver is faked, at the outer edge) whose submit
 * returns a `Set-Cookie` line from `origin` the browser never kept (`context.cookies()` stays empty), so the page stays
 * on the password form, under the plaintext lab grant (local-lab project, lab-enabled server). `cookieOrigin` = the
 * allowlisted origin whose sign-in response set the dropped cookie (the lab origin itself by default).
 * `labEnabledAtSignIn: false` signs in after the server's lab flag is off (the same project is then HTTPS-only).
 */
async function signInDroppingCookie(
  t: TestContext,
  line: string,
  cookieOrigin = LAB_ORIGIN,
  opts: { labEnabledAtSignIn: boolean; launches?: { count: number } } = {
    labEnabledAtSignIn: true,
  },
) {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const origin = LAB_ORIGIN
  const { storage, projectId } = labStore(t, origin)
  storeLegacyLabScope(storage, projectId, cookieOrigin)
  const persona = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'alice',
    roleLabel: 'User A',
    originAllowlist: [...new Set([origin, cookieOrigin])],
    authKind: 'login',
    loginConfig: {
      adapter: 'browser_session',
      email: 'alice@lab.test',
      loginUrl: `${origin}/login`,
    },
    secret: 'lab-pass-1',
    canaryMarkers: [],
  })
  const listeners: Array<(value: unknown) => void> = []
  const loginResponse = {
    url: () => `${cookieOrigin}/login`,
    status: () => 303,
    headers: () => ({ 'set-cookie': line, location: '/home' }),
    allHeaders: async () => ({ 'set-cookie': line, location: '/home' }),
    request: () => ({
      method: () => 'POST',
      resourceType: () => 'document',
      isNavigationRequest: () => false,
      postData: () => 'username=alice@lab.test&password=lab-pass-1',
      headers: () => ({}),
    }),
  }
  const submit = async () => {
    for (const listener of listeners) listener(loginResponse)
  }
  const locator = (present: boolean) => {
    const self = {
      count: async () => (present ? 1 : 0),
      waitFor: settledWaitFor(async () => (present ? 1 : 0)),
      first: () => self,
      and: () => self,
      filter: () => self,
      isVisible: async () => present,
      ...inFormField,
      fill: async () => {},
      click: submit,
      press: submit,
    }
    return self
  }
  const page = {
    on(event: string, listener: (value: unknown) => void) {
      if (event === 'response') listeners.push(listener)
    },
    async goto() {
      return null
    },
    async waitForTimeout() {},
    async waitForLoadState() {},
    url: () => `${origin}/login`,
    locator: (selector: string) =>
      locator(
        selector === LOGIN_AFFORDANCES.identifier ||
          selector === LOGIN_AFFORDANCES.password ||
          selector === LOGIN_AFFORDANCES.submitControls[0],
      ),
    getByRole: fakeRoleButtons,
    frames: () => [],
    evaluate: async <T>() => [] as T,
    async close() {},
  } as unknown as AuthBrowserPage
  const browser = asAuthBrowserDriver({
    async newContext() {
      return {
        async route() {},
        async addInitScript() {},
        async routeWebSocket() {},
        newPage: async () => page,
        storageState: async () => ({ cookies: [], origins: [] }),
        cookies: async () => [],
        async close() {},
      }
    },
    async close() {},
  })
  const manager = new PersonaAuthManager({
    timeoutMs: 2_000,
    launchBrowser: async () => {
      if (opts.launches) opts.launches.count += 1
      return browser
    },
    resolveHost: async () => ['172.18.0.5'],
  })
  // The server's lab flag at sign-in time decides the plaintext grant (off = HTTPS-only for the same project).
  using _signInEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: opts.labEnabledAtSignIn ? '1' : undefined })
  return await manager.authenticatePersona(storage, projectId, persona.id)
}

test('a Secure cookie dropped outside the lab scope is the failure reason, never a wrong password', async t => {
  await assert.rejects(
    signInDroppingCookie(t, SESSION_LINE, NON_LAB_ORIGIN),
    (err: unknown) =>
      err instanceof PersonaAuthError &&
      err.code === 'AUTH_FAILED' &&
      /http:\/\/sso\.app-a\.example:3000 set a Secure cookie over plain HTTP/.test(err.message) &&
      /not evidence of a wrong password/.test(err.message) &&
      /use a local-lab project with a lab origin/.test(err.message),
  )
})

test('HTTPS-only sign-in (server lab flag off) refuses the plain-HTTP login before any browser launch', async t => {
  const launches = { count: 0 }
  await assert.rejects(
    signInDroppingCookie(t, SESSION_LINE, LAB_ORIGIN, { labEnabledAtSignIn: false, launches }),
    (err: unknown) =>
      err instanceof PersonaAuthError &&
      /credentials are never sent over plaintext HTTP/.test(err.message),
  )
  assert.equal(launches.count, 0, 'the credential never reached a browser over plain HTTP')
})

test('a __Host- cookie dropped on a lab origin names the lab setting for it of the prefix', async t => {
  await assert.rejects(
    signInDroppingCookie(t, HOST_PREFIXED_LINE),
    (err: unknown) =>
      err instanceof PersonaAuthError &&
      err.code === 'AUTH_FAILED' &&
      /__Secure- or __Host- cookie requires a secure address even in a local lab: set `"secureAddress": true`/.test(
        err.message,
      ),
  )
})

test('a rejected sign-in without any Secure cookie still reports rejected credentials', async t => {
  await assert.rejects(
    signInDroppingCookie(t, 'flash=retry; Path=/'),
    (err: unknown) => err instanceof PersonaAuthError && err.code === 'INVALID_CREDENTIALS',
  )
})

/**
 * A cookie test account on a plain-HTTP lab app (real `RequestBroker`, its lab alias resolved to the `127.0.0.1`
 * loopback listener) whose protected `/dashboard` 302s to `/sign-in` for every request; `/sign-in` serves the
 * password form.
 */
async function staleCookieProject(t: TestContext, withLoginPersona: boolean) {
  const app = await listenDisposable(t, (req, res) => {
    if ((req.url ?? '/').split('?')[0] === '/dashboard') {
      res.writeHead(302, { location: '/sign-in' })
      return void res.end()
    }
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end('<!doctype html><form><input type="password"></form>')
  })
  const origin = `http://app-a:${app.port}`
  const { storage, projectId } = labStore(t, origin)
  const persona = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'cookie_user',
    roleLabel: 'User B',
    originAllowlist: [origin],
    authKind: 'cookie',
    secret: 'sid=stale_cookie_0123456789abcdef',
    canaryMarkers: [],
  })
  if (withLoginPersona) {
    createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: 'login_user',
      roleLabel: 'User A',
      originAllowlist: [origin],
      authKind: 'login',
      loginConfig: {
        adapter: 'browser_session',
        email: 'alice@app-a.example',
        loginUrl: `${origin}/sign-in`,
      },
      secret: 'login-pass-1',
      canaryMarkers: [],
    })
  }
  const broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    transportConfig: { http2: false },
  })
  t.after(() => broker.closeTransport())
  return {
    storage,
    broker,
    input: { projectId, personaId: persona.id, origin, path: '/dashboard' },
  }
}

test('a stale cookie test account redirected to the recorded sign-in page reports expired', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const { storage, broker, input } = await staleCookieProject(t, true)
  const check = await testPersonaAuth(storage, broker, input)
  assert.equal(check.ok, false)
  assert.equal(check.outcome, 'expired')
  assert.equal(check.status, 302)
  assert.match(check.authHint, /Session expired \(redirected to login\)/)
})

test('without a recorded sign-in page on that origin the same redirect stays inconclusive', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const { storage, broker, input } = await staleCookieProject(t, false)
  const check = await testPersonaAuth(storage, broker, input)
  assert.equal(check.outcome, 'inconclusive')
})
