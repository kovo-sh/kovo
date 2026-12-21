/**
 * Login test accounts on Kovo's plain-HTTP local lab whose app sets its session cookie with `Secure` (common in
 * production builds):
 * - under the plaintext lab grant (local-lab project + exact lab origin), the form-login proxy strips `Secure` from
 *   that origin's `Set-Cookie` so the sign-in browser keeps the cookie and sends it back; `__Secure-` / `__Host-`
 *   cookies and every non-lab or trustworthy origin stay untouched;
 * - a sign-in whose `Secure` cookie the browser dropped reports that reason, never a rejected password;
 * - a cookie test account whose protected page redirects to the project's recorded sign-in page reports `expired`.
 */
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
import { browserLoginStrategy } from '../src/server/boundary/auth/persona-auth-login.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { keepLabSecureCookies } from '../src/server/boundary/auth/lab-secure-cookie.ts'
import { LOGIN_AFFORDANCES } from '../src/server/boundary/auth/login-affordances.ts'
import type {
  CredentialPlaintextGrant,
  PersonaAuthStrategyDeps,
  PlaywrightFormBrowserLike,
  PlaywrightFormPage,
} from '../src/server/boundary/auth/persona-auth-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import type { EgressLoopbackProxy } from '../src/server/boundary/egress/gateway.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { globalKillSwitch } from '../src/server/kill-switch.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

const SESSION_LINE = 'sid=lab_session_0123456789abcdef; Path=/; HttpOnly; Secure; SameSite=Lax'
const HOST_PREFIXED_LINE = '__Host-csrf=lab_csrf_0123456789; Path=/; Secure'

function labStore(t: TestContext, origin: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-secure-cookie-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Lab secure cookie',
    seeds: [origin],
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
  const browser: PlaywrightFormBrowserLike = {
    async newContext(options) {
      const proxy = (options as { proxy: { server: string; username: string; password: string } })
        .proxy
      lines = await setCookieViaProxy(proxy, `${origin}/login`)
      throw new PersonaAuthError('AUTH_FAILED', 'probe-complete')
    },
    async close() {},
  }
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

/**
 * A form login whose submit returns a `Set-Cookie` line from `origin` the browser never kept (`context.cookies()`
 * stays empty), so the page stays on the password form.
 */
async function signInDroppingCookie(
  origin: string,
  line: string,
  plaintext: CredentialPlaintextGrant,
) {
  const listeners: Array<(value: unknown) => void> = []
  const loginResponse = {
    url: () => `${origin}/login`,
    status: () => 303,
    headers: () => ({ 'set-cookie': line, location: '/home' }),
    allHeaders: async () => ({ 'set-cookie': line, location: '/home' }),
    request: () => ({
      method: () => 'POST',
      resourceType: () => 'document',
      isNavigationRequest: () => false,
      postData: () => null,
      headers: () => ({}),
    }),
  }
  const submit = async () => {
    for (const listener of listeners) listener(loginResponse)
  }
  const locator = (present: boolean) => {
    const self = {
      count: async () => (present ? 1 : 0),
      first: () => self,
      isVisible: async () => present,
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
    frames: () => [],
    evaluate: async <T>() => [] as T,
    async close() {},
  } as unknown as PlaywrightFormPage
  const browser: PlaywrightFormBrowserLike = {
    async newContext() {
      return {
        async route() {},
        async addInitScript() {},
        async routeWebSocket() {},
        newPage: async () => page,
        cookies: async () => [],
        async close() {},
      }
    },
    async close() {},
  }
  const deps = {
    killSwitch: { assertAllowed() {} } as unknown as GlobalKillSwitch,
    timeoutMs: 2_000,
    resolveHost: async () => ['10.0.0.5'],
    launchBrowser: async () => browser,
    mfaAbortMessage: (email: string) => `MFA required for ${email}`,
    async assertCredentialTarget(rawUrl: string) {
      return {
        url: new URL(rawUrl),
        addresses: ['10.0.0.5'],
        exactAllowlisted: true,
        labOrigin: true,
      }
    },
    finishSession: (_path: string | undefined, session: unknown) => session,
    browserHostSafety: async () => ({ safe: true, addresses: ['10.0.0.5'] }),
    createFormLoopbackProxy: async () =>
      ({
        proxyConfig: { server: 'http://127.0.0.1:9' },
        close: async () => {},
      }) as unknown as EgressLoopbackProxy,
  } as unknown as PersonaAuthStrategyDeps
  const persona = {
    id: 'persona-a',
    handle: 'alice',
    roleLabel: 'User A',
    originAllowlist: [origin],
    authKind: 'login',
    headerName: null,
    secret: '',
    canaryMarkers: [],
  } as unknown as ResolvedPersona
  return await browserLoginStrategy(
    deps,
    persona,
    { adapter: 'browser_session', email: 'alice@lab.test', loginUrl: `${origin}/login` },
    'alice@lab.test',
    'lab-pass-1',
    origin,
    plaintext,
    undefined,
    null,
    false,
  )
}

test('a Secure cookie dropped outside the lab scope is the failure reason, never a wrong password', async () => {
  await assert.rejects(
    signInDroppingCookie('http://10.0.0.5:3000', SESSION_LINE, 'https_only'),
    (err: unknown) =>
      err instanceof PersonaAuthError &&
      err.code === 'AUTH_FAILED' &&
      /http:\/\/10\.0\.0\.5:3000 set a Secure cookie over plain HTTP/.test(err.message) &&
      /not evidence of a wrong password/.test(err.message) &&
      /use a local-lab project with a lab origin/.test(err.message),
  )
})

test('a __Host- cookie dropped on a lab origin names the HTTPS requirement of the prefix', async () => {
  await assert.rejects(
    signInDroppingCookie('http://10.0.0.5:3000', HOST_PREFIXED_LINE, 'local_lab'),
    (err: unknown) =>
      err instanceof PersonaAuthError &&
      err.code === 'AUTH_FAILED' &&
      /__Secure- or __Host- cookie requires HTTPS even in a local lab/.test(err.message),
  )
})

test('a rejected sign-in without any Secure cookie still reports rejected credentials', async () => {
  await assert.rejects(
    signInDroppingCookie('http://10.0.0.5:3000', 'flash=retry; Path=/', 'local_lab'),
    (err: unknown) => err instanceof PersonaAuthError && err.code === 'INVALID_CREDENTIALS',
  )
})

/** A cookie test account on `origin` whose protected page redirects to `/sign-in` for every request. */
function staleCookieProject(t: TestContext, withLoginPersona: boolean) {
  const origin = 'https://app-a.example'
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
  const exchange = (status: number, headers: Record<string, string>, body: string) => ({
    status,
    respHeaders: headers,
    body,
    bodyTruncated: false,
    bodySha256: body,
    mediaType: 'text/html',
    durationMs: 1,
  })
  const broker = {
    getKillSwitch: () => globalKillSwitch,
    async executeHttp(req: { pathAndQuery: string }) {
      return req.pathAndQuery === '/dashboard'
        ? exchange(302, { location: '/sign-in' }, '')
        : exchange(
            200,
            { 'content-type': 'text/html' },
            '<!doctype html><form><input type="password"></form>',
          )
    },
  } as unknown as RequestBroker
  return {
    storage,
    broker,
    input: { projectId, personaId: persona.id, origin, path: '/dashboard' },
  }
}

test('a stale cookie test account redirected to the recorded sign-in page reports expired', async t => {
  const { storage, broker, input } = staleCookieProject(t, true)
  const check = await testPersonaAuth(storage, broker, input)
  assert.equal(check.ok, false)
  assert.equal(check.outcome, 'expired')
  assert.equal(check.status, 302)
  assert.match(check.authHint, /Session expired \(redirected to login\)/)
})

test('without a recorded sign-in page on that origin the same redirect stays inconclusive', async t => {
  const { storage, broker, input } = staleCookieProject(t, false)
  const check = await testPersonaAuth(storage, broker, input)
  assert.equal(check.outcome, 'inconclusive')
})
