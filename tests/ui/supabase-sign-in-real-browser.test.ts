/**
 * UI tier (real Chromium): the production sign-in driver on a page that signs in as `supabase-js` does, against a gateway on
 * an origin of its own. Every request carries `apikey` and `Authorization: Bearer <anon key>` until the account is signed in,
 * and its own access token after. The decisions themselves are in `tests/supabase-persona-sign-in.test.ts`.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { before, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { PersonaAuthError } from '../../src/server/boundary/auth/persona-auth-types.ts'
import { listenDisposable } from '../helpers/disposable.ts'
import { ACCOUNT, FORM, signInAt } from '../helpers/form-login-driver.ts'

// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

const jwt = (claims: object) =>
  [{ alg: 'HS256', typ: 'JWT' }, claims, 'lab signature, never verified here']
    .map(part => Buffer.from(JSON.stringify(part)).toString('base64url'))
    .join('.')
const ANON = jwt({ iss: 'supabase', role: 'anon' })
const SERVICE_ROLE = jwt({ iss: 'supabase', role: 'service_role' })
const ACCESS = jwt({ role: 'authenticated', email: ACCOUNT.email })

/** What `supabase-js` does on the sign-in page, with `key` as the key the app was built with. */
const page = (gateway: string, key: string, then = '') => `${FORM}<script type="module">
  const key = ${JSON.stringify(key)}
  const form = document.getElementById('login')
  const call = (path, token, init = {}) => fetch('${gateway}/auth/v1' + path, {
    ...init,
    headers: { apikey: key, authorization: 'Bearer ' + token, 'content-type': 'application/json;charset=UTF-8' },
  })
  form.addEventListener('submit', async event => {
    event.preventDefault()
    const { username: email, password } = Object.fromEntries(new FormData(form))
    const body = JSON.stringify({ email, password, gotrue_meta_security: {} })
    const res = await call('/token?grant_type=password', key, { method: 'POST', body })
    if (!res.ok) return
    const session = await res.json()
    localStorage.setItem('sb-app-a-auth-token', JSON.stringify(session))
    await call('/user', session.access_token)
    await call('/settings', key)
    ${then}
    location.href = '/home'
  })
</script>`

/** The access token the gateway gives, and what the page does with it before it opens the signed-in page. */
interface AfterSignIn {
  readonly access: string
  readonly then: string
}

async function supabaseApp(
  t: TestContext,
  key: string,
  { access, then }: AfterSignIn = { access: ACCESS, then: '' },
) {
  const seen: string[] = []
  const gateway = await listenDisposable(t, async (req, res) => {
    const { pathname } = new URL(req.url ?? '/', 'http://gateway')
    res.setHeader('access-control-allow-origin', '*')
    res.setHeader('access-control-allow-headers', 'apikey, authorization, content-type')
    if (req.method === 'OPTIONS') return void res.end()
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    seen.push(`${req.method} ${pathname}`)
    const known = pathname.endsWith('/token') && JSON.parse(raw).password === ACCOUNT.password
    res.setHeader('content-type', 'application/json')
    res.end(JSON.stringify(known ? { access_token: access, token_type: 'bearer' } : {}))
  })
  const origin = `http://127.0.0.1:${gateway.port}`
  const app = await listenDisposable(t, (req, res) => {
    if (req.url === '/api/me') {
      res.writeHead(403, { 'content-type': 'application/json' })
      return void res.end(JSON.stringify({ error: 'no_member', message: 'You are in no team' }))
    }
    res.setHeader('content-type', 'text/html; charset=utf-8')
    res.end(req.url === '/login' ? page(origin, key, then) : '<!doctype html><p>signed in</p>')
  })
  const publicHeaders = [
    { origin, name: 'authorization', value: `Bearer ${ANON}` },
    { origin, name: 'apikey', value: ANON },
  ]
  return { seen, app: `http://127.0.0.1:${app.port}`, gateway: { origin, publicHeaders } }
}

test('the password sign-in leaves with the anon key, and the session is the access token', async t => {
  const { app, gateway, seen } = await supabaseApp(t, ANON)
  const session = await signInAt(app, { gateway })
  assert.ok(!(session instanceof Error), String(session))
  assert.equal(seen[0], 'POST /auth/v1/token')
  assert.equal(session.value, ACCESS)
  assert.ok(!JSON.stringify(session).includes(ANON), 'the public key is no session')
})

test('an app that refuses the token of an accepted password is told as that, not as a wrong password', async t => {
  const access = jwt({ role: 'authenticated', email: ACCOUNT.email, sub: 'user-1' })
  const then = `const me = await fetch('/api/me', { headers: { authorization: 'Bearer ' + session.access_token } })
    if (!me.ok) return void localStorage.clear()`
  const { app, gateway } = await supabaseApp(t, ANON, { access, then })
  const refused = await signInAt(app, { gateway, timeoutMs: 1_500 })
  assert.ok(refused instanceof PersonaAuthError, String(refused))
  assert.equal(refused.code, 'AUTH_FAILED', refused.message)
  const { host } = new URL(gateway.origin)
  assert.ok(refused.message.startsWith(`${host} accepted the password, and the app did not finish`))
  assert.match(refused.message, /To GET http:\S+\/api\/me, .* the app answered HTTP 403\./)
  assert.doesNotMatch(refused.message, /rejected|CAPTCHA|eyJ/)
  const { cause, errorResponses } = refused.observation ?? assert.fail()
  assert.equal(cause.kind, 'app_did_not_finish')
  const [answer] = errorResponses
  assert.ok(answer?.responder === 'app')
  assert.deepEqual([answer.codes, answer.message], [['no_member'], 'You are in no team'])
})

test('a page built with the service_role key does not sign in', async t => {
  const { app, gateway, seen } = await supabaseApp(t, SERVICE_ROLE)
  const refused = await signInAt(app, { gateway, timeoutMs: 1_500 })
  assert.ok(refused instanceof PersonaAuthError, String(refused))
  assert.match(refused.message, /^Kovo blocked a request .*\/auth\/v1\/token \(it was signed with/)
  assert.deepEqual(seen, [])
})

test('an account without the gateway among its origins is told so, and never that its password is wrong', async t => {
  const { app, gateway, seen } = await supabaseApp(t, ANON)
  const refused = await signInAt(app, { timeoutMs: 1_500 })
  assert.ok(refused instanceof PersonaAuthError, String(refused))
  assert.equal(refused.code, 'AUTH_FAILED')
  assert.match(refused.message, /^Kovo did not let the sign-in page send the credentials to http/)
  assert.doesNotMatch(refused.message, /rejected|CAPTCHA|Kovo problem/)
  const [blocked] = refused.observation?.blockedRequests ?? []
  assert.deepEqual(
    [blocked?.url, blocked?.needed, blocked?.refusedBy],
    [`${gateway.origin}/auth/v1/token`, true, 'origin_limit'],
  )
  assert.deepEqual(seen, [])
})
