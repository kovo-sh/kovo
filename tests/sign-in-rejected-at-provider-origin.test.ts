/**
 * A sign-in page that leads to the account's provider, another allowlisted origin: a provider that refuses the password shows its
 * form again there, and the cookies it gives to every visitor are no session. A sign-in it accepts still counts.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { loginFieldSelector } from '../src/server/boundary/auth/sign-in-fields.ts'
import { asksToSignInAgain } from '../src/server/boundary/auth/sign-in-page-steps.ts'
import { signInAt } from './helpers/form-login-driver.ts'
import { chromiumGap, SESSION_COOKIE } from './helpers/real-sign-in-browser.ts'
import { pageStandIn } from './helpers/sign-in-browser-stand-in.ts'
import { signInFlowApp, type FlowAnswer } from './helpers/sign-in-flow-app.ts'
import { withEnv } from './helpers/with-env.ts'

const SKIP = await chromiumGap()
const VISITOR = { 'set-cookie': 'visitor=anonymous_visitor_0123456789abcdef; Path=/' }
const FORM = `<form method="post" action="/enter"><input name="email" type="email" autocomplete="username">
  <input name="password" type="password"><button type="submit">Sign in</button></form>`

async function signInThrough(t: TestContext, answer: (app: string) => FlowAnswer) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  let appOrigin = ''
  const provider = await signInFlowApp(t, {
    'GET /authorize': { headers: VISITOR, body: FORM },
    'POST /enter': () => answer(appOrigin),
    'GET /account': { body: '<h1>Your account</h1>' },
  })
  const app = await signInFlowApp(t, {
    'GET /login': { status: 303, headers: { location: `${provider.origin}/authorize` } },
    'GET /home': { body: '<h1>Your orders</h1>' },
  })
  appOrigin = app.origin
  const gateway = { origin: provider.origin, publicHeaders: [] }
  const ended = await signInAt(app.origin, { timeoutMs: 3_000, gateway })
  assert.deepEqual(provider.writes, ['POST /enter'])
  return ended
}

test("a password refused on the provider's origin is no sign-in, whatever cookies the provider set", async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const ended = await signInThrough(t, () => ({ status: 401, headers: VISITOR, body: FORM }))
  assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
  assert.equal(ended.code, 'INVALID_CREDENTIALS')
  assert.match(ended.message, /did not complete \(credentials rejected/)
})

for (const [name, leadsTo] of [
  ['back to the app', (app: string) => `${app}/home`],
  ['to a page of the provider without a sign-in form', () => '/account'],
] as const)
  test(`a password the provider accepts signs in when it leads ${name}`, async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const ended = await signInThrough(t, app => ({
      status: 303,
      headers: { ...SESSION_COOKIE, location: leadsTo(app) },
    }))
    assert.ok(!(ended instanceof Error), String(ended))
    assert.ok(JSON.stringify(ended).includes('real_browser_session'))
  })

test('only the login origin and the origins Kovo typed into can ask again', async () => {
  const asks = async (at: string, rendered: boolean) =>
    await asksToSignInAgain(
      pageStandIn({ url: () => at }),
      { kind: 'password' },
      {
        loginUrl: new URL('http://app-a-web:3000/login'),
        typedAt: new Set(['http://login-a:4000']),
        emailField: loginFieldSelector(undefined, '#email'),
        forms: { rendered: async () => rendered },
      },
    )
  assert.equal(await asks('http://app-a-web:3000/login', true), true)
  assert.equal(await asks('http://login-a:4000/authorize', true), true)
  assert.equal(await asks('http://login-a:4000/account', false), false)
  assert.equal(await asks('http://portal-a:5000/settings', true), false)
})
