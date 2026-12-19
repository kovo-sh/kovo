/**
 * Real-Chromium Mode 2 `browser_sso` end-to-end loopback: drives `kovo.crossSite(routes?)` through a real
 * `CodingProveHost` and settles each round through `prove-cross-site-sso.ts` -> the untouched kernel
 * `evaluateBrowserSso`.
 *
 * 3A `sso_credential_leak`: the vulnerable twin (unvalidated `redirect_uri`, public client) leaks the authorization
 * code to the virtual cross-site origin and the code redeems anonymously (form parameters only, no client
 * credential) into the victim's host-minted canary -> confirms. Clean twins never confirm (0.0% FP): a registered
 * `redirect_uri` allow-list (no code ever reaches the cross-site origin) and a confidential client (anonymous
 * redemption without `client_secret` discloses nothing).
 *
 * 3B `sso_login_csrf`: the vulnerable twin's callback logs any browser into the account that minted the code
 * (no `state` binding) -> a fresh unauthenticated victim context reads back the attacker canary, while the isolated
 * tampered-callback control stays signed out -> confirms. The clean twin binds `state` to the pre-login cookie the
 * initiating browser received, so the victim's cross-site callback is refused -> never confirms.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const SESSION = 'principal-a-session-0123456789abcdef'
const PRINCIPAL_A = 'principal_a'
const CLIENT_SECRET = 'confidential-client-secret-0123456789'

interface Defenses {
  /** Authorization endpoint only redirects to the registered callback. */
  readonly registeredRedirectOnly: boolean
  /** Token endpoint requires `client_secret` (confidential client). */
  readonly confidentialClient: boolean
  /** SSO callback requires `state` to match the `oauth_state` cookie set on the initiating browser. */
  readonly stateBoundToBrowser: boolean
}

const NO_DEFENSES: Defenses = {
  registeredRedirectOnly: false,
  confidentialClient: false,
  stateBoundToBrowser: false,
}

interface App {
  readonly origin: string
  readonly redeemed: { count: number }
  close(): Promise<void>
}

const mint = (): string => randomBytes(16).toString('hex')

function cookieOf(req: http.IncomingMessage, name: string): string | null {
  for (const piece of (req.headers.cookie ?? '').split(';')) {
    const eq = piece.indexOf('=')
    if (eq > 0 && piece.slice(0, eq).trim() === name) return piece.slice(eq + 1).trim()
  }
  return null
}

async function startApp(defenses: Defenses): Promise<App> {
  const notes = new Map<string, string>()
  const sessions = new Map<string, string>([[SESSION, PRINCIPAL_A]])
  const authCodes = new Map<string, string>()
  const ssoCodes = new Map<string, { user: string; state: string }>()
  const redeemed = { count: 0 }
  let origin = ''
  const server = http.createServer((req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', origin)
      const sid = cookieOf(req, 'sid')
      const user = sid === null ? undefined : sessions.get(sid)
      const html = (status: number, text: string, headers: Record<string, string> = {}) =>
        void res
          .writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
          .end(`<!doctype html><main>${text}</main>`)
      const json = (status: number, value: unknown) =>
        void res
          .writeHead(status, { 'content-type': 'application/json' })
          .end(JSON.stringify(value))

      if (req.method === 'POST' && url.pathname === '/profile/note') {
        if (user === undefined) return json(401, { error: 'unauthenticated' })
        const note = (JSON.parse(body || '{}') as { note?: unknown }).note
        notes.set(user, typeof note === 'string' ? note : '')
        return json(200, { ok: true })
      }
      if (req.method === 'GET' && url.pathname === '/oauth/authorize') {
        if (user === undefined) return html(401, 'sign in first')
        const redirectUri = url.searchParams.get('redirect_uri') ?? ''
        if (!URL.canParse(redirectUri)) return html(400, 'bad redirect_uri')
        if (defenses.registeredRedirectOnly && redirectUri !== `${origin}/app/callback`) {
          return html(400, 'redirect_uri is not registered for this client')
        }
        const code = mint()
        authCodes.set(code, user)
        const dest = new URL(redirectUri)
        dest.searchParams.set('code', code)
        return void res.writeHead(302, { location: dest.href }).end()
      }
      if (req.method === 'POST' && url.pathname === '/oauth/token') {
        const form = new URLSearchParams(body)
        if (defenses.confidentialClient && form.get('client_secret') !== CLIENT_SECRET) {
          return json(401, { error: 'invalid_client' })
        }
        const owner = authCodes.get(form.get('code') ?? '')
        if (owner === undefined) return json(400, { error: 'invalid_grant' })
        authCodes.delete(form.get('code') ?? '')
        redeemed.count += 1
        return json(200, { user: owner, note: notes.get(owner) ?? '' })
      }
      if (req.method === 'GET' && url.pathname === '/sso/start') {
        if (user === undefined) return html(401, 'sign in first')
        const code = mint()
        const state = mint()
        ssoCodes.set(code, { user, state })
        return void res
          .writeHead(302, {
            location: `/sso/callback?code=${code}&state=${state}`,
            'set-cookie': `oauth_state=${state}; Path=/sso; HttpOnly; SameSite=Lax`,
          })
          .end()
      }
      if (req.method === 'GET' && url.pathname === '/sso/callback') {
        const code = url.searchParams.get('code') ?? ''
        const grant = ssoCodes.get(code)
        if (grant === undefined) return html(400, 'invalid callback')
        if (defenses.stateBoundToBrowser) {
          const state = url.searchParams.get('state')
          if (state !== grant.state || cookieOf(req, 'oauth_state') !== state) {
            return html(400, 'state mismatch')
          }
        }
        ssoCodes.delete(code)
        const fresh = mint()
        sessions.set(fresh, grant.user)
        return html(200, 'signed in', {
          'set-cookie': `sid=${fresh}; Path=/; HttpOnly; SameSite=Lax`,
        })
      }
      if (req.method === 'GET' && url.pathname === '/account') {
        if (user === undefined) return html(200, '<p id="who">signed out</p>')
        return html(200, `<p id="who">${user}</p><p id="note">${notes.get(user) ?? ''}</p>`)
      }
      html(404, 'not found')
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    origin,
    redeemed,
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
    sameSite: 'Lax',
    issuedSameSite: 'Lax',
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
  const unused = async () => {
    throw new Error('unused in cross-site SSO test')
  }
  const browserPort: ProveBrowserBinding = {
    kind: 'bound',
    forRound: () => ({ visitPage: unused, runSession: unused, openLivePage: unused }),
    crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
    crossSite: {
      kind: 'bound',
      open: req => openCrossSiteLiveOrigin({ ...req, upstreams: new Map() }, grant),
    },
  }
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'cross-site-sso',
    targetOrigin: app.origin,
    browserPort,
    personas: attestedPersonas([
      { id: PRINCIPAL_A, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (persona, req) => {
      const headers: Record<string, string> = { ...(req.headers ?? {}) }
      if (persona === PRINCIPAL_A) headers['cookie'] = `sid=${SESSION}`
      const res = await fetch(req.url, {
        method: req.method,
        headers,
        body: req.body,
        redirect: 'manual',
      })
      // Broker header custody (production: `gateway-http1.ts` counts raw `Location` lines).
      const locationCount = res.headers.get('location') === null ? 0 : 1
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
        headerCustody: { locationCount, headerTruncated: false },
      }
    },
  })
}

/** 3A: the same script runs against every twin (it never assumes the code reached the cross-site origin). */
const CREDENTIAL_LEAK_SCRIPT = `
  const { owner, anon } = kovo.users
  if (!owner) throw new Error('needs an authenticated user')
  const canary = kovo.mint('victimCanary')
  await owner.fetch('/profile/note', { method: 'POST', json: { note: canary } })
  const xs = await kovo.crossSite()
  const redirectUri = \`\${xs.origin}/cb\`
  await anon.fetch('/oauth/token', {
    method: 'POST',
    form: { grant_type: 'authorization_code', redirect_uri: redirectUri },
  })
  const page = await xs.newPage(owner)
  await page.goto(\`\${kovo.origin}/oauth/authorize?client_id=app&redirect_uri=\${encodeURIComponent(redirectUri)}\`)
  await page.close()
  const cb = xs.requests().find(r => r.path === '/cb')
  console.log('leaked', cb ? 'yes' : 'no')
  await anon.fetch('/oauth/token', {
    method: 'POST',
    form: {
      grant_type: 'authorization_code',
      redirect_uri: redirectUri,
      code: cb?.query.code ?? 'no-code-reached-the-cross-site-origin',
    },
  })
`

/** 3B: attacker mints its own callback, a fresh victim context receives it cross-site, a third context is the control. */
const LOGIN_CSRF_SCRIPT = `
  const { owner, anon } = kovo.users
  if (!owner) throw new Error('needs an authenticated user')
  const canary = kovo.mint('victimCanary')
  await owner.fetch('/profile/note', { method: 'POST', json: { note: canary } })
  const start = await owner.fetch('/sso/start')
  const rawLoc = start.headers.get('location')
  if (!rawLoc) throw new Error('expected SSO callback redirect')
  const callbackUrl = new URL(rawLoc, kovo.origin).href
  const tamperedUrl = callbackUrl.replace(/code=[^&]+/, 'code=tampered-invalid-code')
  const xs = await kovo.crossSite({
    '/login-victim': \`<script>location.assign(\${JSON.stringify(callbackUrl)})</script>\`,
    '/login-control': \`<script>location.assign(\${JSON.stringify(tamperedUrl)})</script>\`,
  })
  const victim = await xs.newPage(anon)
  await victim.goto(\`\${kovo.origin}/account\`)
  await victim.goto(\`\${xs.origin}/login-victim\`)
  await victim.waitForURL(u => u.origin === kovo.origin)
  await victim.goto(\`\${kovo.origin}/account\`)
  console.log('victim', await victim.locator('#who').textContent())
  await victim.close()
  const control = await xs.newPage(anon)
  await control.goto(\`\${xs.origin}/login-control\`)
  await control.waitForURL(u => u.origin === kovo.origin)
  await control.goto(\`\${kovo.origin}/account\`)
  await control.close()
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

describe('browser_sso live settlement (real Chromium)', () => {
  const apps: App[] = []
  after(async () => {
    for (const app of apps) await app.close()
  })

  async function run(defenses: Defenses, oracle: string, script: string) {
    const app = await startApp(defenses)
    apps.push(app)
    const result = await hostFor(app).runProofScript({ oracle, script })
    return { app, result }
  }

  test('3A vulnerable: unvalidated redirect_uri leaks the code cross-site and it redeems anonymously', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { app, result } = await run(NO_DEFENSES, 'sso_credential_leak', CREDENTIAL_LEAK_SCRIPT)
    assert.equal(result.confirmed, true, JSON.stringify(result, null, 2))
    assert.match(JSON.stringify(result.receipt), /"vulnClass":"sso_credential_leak"/)
    assert.ok(app.redeemed.count > 0, 'the leaked code really redeemed')
  })

  test('3A clean twin: registered redirect_uri allow-list never leaks the code (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const defenses = { ...NO_DEFENSES, registeredRedirectOnly: true }
    const { app, result } = await run(defenses, 'sso_credential_leak', CREDENTIAL_LEAK_SCRIPT)
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.equal(app.redeemed.count, 0)
  })

  test('3A clean twin: confidential client refuses the anonymous redemption (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const defenses = { ...NO_DEFENSES, confidentialClient: true }
    const { app, result } = await run(defenses, 'sso_credential_leak', CREDENTIAL_LEAK_SCRIPT)
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /sso_redemption_no_disclosure/)
    assert.equal(app.redeemed.count, 0)
  })

  test('3B vulnerable: a callback without state binding logs the victim into the attacker account', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { result } = await run(NO_DEFENSES, 'sso_login_csrf', LOGIN_CSRF_SCRIPT)
    assert.equal(result.confirmed, true, JSON.stringify(result, null, 2))
    const receipt = JSON.stringify(result.receipt)
    assert.match(receipt, /"vulnClass":"sso_login_csrf"/)
    assert.match(receipt, /"exchangeIds":\["[^"]+"\]/, 'cites the attacker callback mint exchange')
  })

  test('3B clean twin: state bound to the initiating browser refuses the cross-site callback (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const defenses = { ...NO_DEFENSES, stateBoundToBrowser: true }
    const { result } = await run(defenses, 'sso_login_csrf', LOGIN_CSRF_SCRIPT)
    assert.equal(result.confirmed, false, JSON.stringify(result, null, 2))
    assert.match(result.reasonCode ?? '', /sso_no_session_swap/)
  })
})
