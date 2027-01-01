/**
 * UI tier (real Chromium): an app whose one sign-in page has a password form and a script-driven button to its OpenID
 * Connect provider, the shape of a single-page app. The production sign-in browser takes the button for an account of the
 * provider, says so when the password form refused one, and never falls back to that form when no control leads there.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { registerLabVendorRoutesSchema } from '../../src/domain.ts'
import { LAB_OIDC_ISSUER } from '../../src/domain/lab-vendor-routes.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import { registerLabVendorRoutes } from '../../src/server/boundary/custody/lab-vendor-routes.ts'
import { createProjectPersona } from '../../src/server/boundary/custody/vault.ts'
import { Store } from '../../src/server/store.ts'
import { postForm, startIdpLab } from '../helpers/lab-idp-lab.ts'
import type { IdpLab } from '../helpers/lab-idp-lab.ts'
import { withEnv } from '../helpers/with-env.ts'
import { SignInFailed, succeeded } from '../helpers/sign-in-result.ts'

const ADA = { email: 'ada@app-a.test', password: 'real-sso-pass-ada-4e1', roles: ['admin'] }
const chromiumGap = existsSync(chromium.executablePath())
  ? null
  : `no Playwright Chromium at ${chromium.executablePath()}`

const FORM = `<form id="f"><input name="username"><input name="password" type="password">
  <button type="submit">Anmelden</button></form>
  <script>f.onsubmit = async e => { e.preventDefault(); await fetch('/api/login', { method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: f.username.value, password: f.password.value }) }) }</script>`
/** Rendered after the app's settings answered, with no address on any control and a label that says nothing. */
const SSO = `<div id="more"></div><script>fetch('/api/settings').then(r => r.json()).then(() => {
  const add = (text, run) => { const b = document.createElement('button'); b.type = 'button'
    b.textContent = text; b.onclick = run; more.append(b) }
  add('Dunkel', () => document.body.classList.toggle('dark'))
  add('Weiter', async () => { location.href = (await (await fetch('/api/settings')).json()).go })
})</script>`
const PAGES: Record<string, string> = {
  '/login': `<a href="/forgot">?</a><a href="https://docs.app-a.test/">Hilfe</a>${FORM}${SSO}`,
  '/form-only': `<a href="/forgot">SSO</a>${FORM}<button type="button">Sign in with SSO</button>`,
  '/forgot': '<p>reset</p>',
}

async function startApp(t: TestContext) {
  let lab: IdpLab | null = null
  const passwordPosts: string[] = []
  const signedIn: unknown[] = []
  const answer = async (req: http.IncomingMessage, res: http.ServerResponse) => {
    const url = new URL(req.url ?? '/', origin)
    const send = (status: number, type: string, body: string, headers = {}) =>
      res.writeHead(status, { 'content-type': type, ...headers }).end(body)
    const page = PAGES[url.pathname]
    if (page !== undefined) return send(200, 'text/html', `<!doctype html><body>${page}`)
    const { client } = lab!.config.providers[0]!
    const redirectUri = `${origin}/callback`
    switch (url.pathname) {
      case '/api/settings':
        return send(200, 'application/json', JSON.stringify({ go: '/start' }))
      case '/api/login': {
        let body = ''
        for await (const chunk of req) body += String(chunk)
        passwordPosts.push(body)
        return send(401, 'application/json', '{"error":"Invalid credentials"}')
      }
      case '/start': {
        const query = new URLSearchParams({
          ...{ client_id: client.clientId, redirect_uri: redirectUri, response_type: 'code' },
          ...{ scope: 'openid email', state: 'st-1' },
        })
        return res.writeHead(302, { location: `${LAB_OIDC_ISSUER}/authorize?${query}` }).end()
      }
      case '/callback': {
        const tokens = await postForm(lab!, `${LAB_OIDC_ISSUER}/token`, {
          ...{ grant_type: 'authorization_code', code: url.searchParams.get('code') ?? '' },
          ...{ redirect_uri: redirectUri, client_id: client.clientId },
          client_secret: client.clientSecret,
        })
        const { access_token: bearer } = JSON.parse(tokens.body) as { access_token: string }
        const headers = { authorization: `Bearer ${bearer}` }
        const info = await lab!.ask(`${LAB_OIDC_ISSUER}/userinfo`, { headers })
        const { email, roles } = JSON.parse(info.body) as Record<string, unknown>
        signedIn.push({ email, roles })
        const cookie = 'sid=sso_choice_session_0123456789abcdef; Path=/; HttpOnly'
        return res.writeHead(302, { location: '/home', 'set-cookie': cookie }).end()
      }
      default:
        return send(url.pathname === '/home' ? 200 : 404, 'text/html', '<p>app</p>')
    }
  }
  const server = http.createServer((req, res) => {
    answer(req, res).catch((error: unknown) => res.writeHead(500).end(String(error)))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { origin, passwordPosts, signedIn, serve: (started: IdpLab) => (lab = started) }
}

async function world(t: TestContext) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sso-choice-ui-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const app = await startApp(t)
  const signIn = { oidc: { redirectUris: ['/callback'] }, accounts: [ADA] }
  const lab = await startIdpLab(t, signIn, [app.origin])
  app.serve(lab)
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'SSO choice', seeds: [app.origin] },
    environment: 'local-lab',
  })
  const routes = { requestId: randomUUID(), projectId, routes: lab.routes }
  registerLabVendorRoutes(store, registerLabVendorRoutesSchema.parse(routes))
  const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'] })
  const attempt = (handle: string, path: string, via: { signInVia?: 'sso' }) => {
    const { id: personaId } = createProjectPersona(store, {
      ...{ requestId: randomUUID(), projectId, handle, roleLabel: handle, canaryMarkers: [] },
      ...{ originAllowlist: [app.origin], authKind: 'login', secret: ADA.password },
      loginConfig: {
        ...{ adapter: 'browser_session', email: ADA.email, loginUrl: `${app.origin}${path}` },
        ...via,
      },
    })
    return manager.authenticatePersona(store, projectId, personaId).then(succeeded)
  }
  const failure = async (...args: Parameters<typeof attempt>): Promise<SignInFailed> => {
    const error = await attempt(...args).then(
      () => assert.fail('must not sign in'),
      (e: unknown) => e,
    )
    assert.ok(error instanceof SignInFailed && error.observation !== null, String(error))
    return error
  }
  return { app, attempt, failure }
}

test('an account of the provider signs in by the button beside the password form, with its role claim', async t => {
  if (chromiumGap !== null) return t.skip(chromiumGap)
  const { app, attempt } = await world(t)
  const { session } = await attempt('ada', '/login', { signInVia: 'sso' })
  assert.match(session?.value ?? '', /sid=sso_choice_session/)
  assert.deepEqual(app.signedIn, [{ email: ADA.email, roles: ['admin'] }])
  assert.deepEqual(app.passwordPosts, [], 'the password form was never sent')
})

test('a refused password form names the provider another control of the page leads to', async t => {
  if (chromiumGap !== null) return t.skip(chromiumGap)
  const { app, failure } = await world(t)
  const error = await failure('ada-form', '/login', {})
  assert.equal(error.kind, 'credentials_refused')
  assert.equal(error.observation?.providerControl, LAB_OIDC_ISSUER)
  assert.equal(error.observation?.errorResponses[0]?.status, 401)
  assert.equal(app.passwordPosts.length, 1)
  assert.deepEqual(app.signedIn, [], 'looking for the control signs nobody in')
})

test('a page with no control to the provider fails as that, whatever its labels say', async t => {
  if (chromiumGap !== null) return t.skip(chromiumGap)
  const { app, failure } = await world(t)
  const error = await failure('ada', '/form-only', { signInVia: 'sso' })
  assert.equal(error.kind, 'not_completed')
  assert.equal(error.observation?.step, 'provider_control')
  assert.match(
    error.message,
    /^No control on .*\/form-only leads to the lab's sign-in provider \(OpenID Connect sign-in\)/,
  )
  assert.deepEqual(app.passwordPosts, [], 'no fall back to the password form')
  const refused = await failure('ada-form', '/form-only', {})
  assert.equal(refused.observation?.providerControl, null)
})
