/**
 * Real Chromium: the lab's sign-in provider accepted the account, and the app's page then showed no session in time. Nobody
 * refused the account, so Kovo must not say that its credentials are invalid.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { FORM, signInAt, signInResultAt } from './helpers/form-login-driver.ts'
import { chromiumGap, SESSION_COOKIE, signedInAs } from './helpers/real-sign-in-browser.ts'
import {
  formPostIdp,
  routedProvider,
  signInFlowApp,
  type FlowAnswer,
} from './helpers/sign-in-flow-app.ts'
import { withEnv } from './helpers/with-env.ts'

const SKIP = await chromiumGap()
const CODE = 'c0de-9f3c1a7be0d2445f'
/** What a lab app sets for every visitor: no session. */
const VISITOR = 'visitor=v-0123456789abcdef; Path=/'
const LAB_HOST = 'shop-0123abcd-web'
const SETTING = /set `"secureAddress": true` in \.kovo\/lab\.json and boot the lab again/
const cli: any = await import(
  pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src/persona-sign-in-observed.mjs'))
    .href
)

/** The provider hands the account back with a code in the address, or by a form that its page posts itself. */
const BY_ADDRESS = (origin: string): FlowAnswer => ({
  ...{ status: 302, headers: { location: `${origin}/callback?code=${CODE}` } },
})
const BY_FORM = (origin: string): FlowAnswer => ({
  body: `<form method="post" action="${origin}/callback"><input name="code" value="${CODE}"></form>
    <script>document.forms[0].submit()</script>`,
})

interface HandedBack {
  readonly routes: Readonly<Record<string, FlowAnswer>>
  readonly handBack?: typeof BY_ADDRESS
  /** What `/login` sets before the provider is asked. */
  readonly cookie?: string
  readonly host?: string
}

/** The end of a sign-in whose provider accepts the account and hands it back to the app. */
async function endOf(t: TestContext, { routes, handBack, cookie, host }: HandedBack) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const idp = await formPostIdp(t, handBack ?? BY_ADDRESS)
  const app = await signInFlowApp(t, {
    'GET /login': {
      body: '<form method="post" action="/start"><button type="submit">Go</button></form>',
      ...(cookie === undefined ? {} : { headers: { 'set-cookie': cookie } }),
    },
    'POST /start': { status: 303, headers: { location: idp.signInUrl } },
    ...routes,
  })
  const at = new URL(app.origin)
  if (host !== undefined) at.hostname = host
  idp.returnTo(at.origin)
  const ended = await signInAt(at.origin, { vendorRoutes: idp.routes })
  assert.equal(idp.signIns.length, 1, String(ended))
  return ended
}

/** The end of a sign-in whose provider accepts the account and hands it back to `callback` of the app. */
async function handedBackTo(t: TestContext, callback: FlowAnswer): Promise<PersonaAuthError> {
  const handBack = (origin: string): FlowAnswer => ({
    ...{ status: 302, headers: { location: `${origin}/callback#code=c-1` } },
  })
  const ended = await endOf(t, { routes: { 'GET /callback': callback }, handBack })
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  return ended
}

/** Nobody refused the account, in the server's words and in the advice of `kovo persona test`. */
function assertAccepted(ended: PersonaAuthError, lab?: object): string {
  assert.equal(ended.code, 'AUTH_FAILED', ended.message)
  assert.equal(ended.observation?.cause.kind, 'no_session_after_provider')
  assert.doesNotMatch(ended.message, /credentials rejected/)
  const seen = cli.parseSignInObservation(JSON.parse(JSON.stringify(ended.observation)))
  const [fix] = cli.signInObservationFix(seen, ['ada'], 'project-1', null, undefined, lab)
  assert.match(fix.text, /provider accepted the account.*the app kept no session/)
  assert.equal(fix.command, 'kovo persona test ada --project project-1')
  return fix.text
}

test('a page that shows no session after its provider accepted the account refused nobody', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const ended = await handedBackTo(t, { body: '<p>One moment</p>' })
  assertAccepted(ended)
  assert.match(ended.message, /produced no session cookies/)
})

test('nor did an app that shows its password form after that', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const ended = await handedBackTo(t, { body: FORM })
  assertAccepted(ended)
  assert.match(
    ended.message,
    /provider signed the account in, but the app came back to its sign-in/,
  )
})

test('an app that answers its return address with a server error has signed nobody in', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const json = { error: 'token_exchange', message: `No session for the code ${CODE}` }
  const failed = { status: 500, json, headers: { 'set-cookie': VISITOR } }
  const ended = await endOf(t, { routes: { 'GET /callback': failed }, cookie: VISITOR })
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  const lab = { ...cli.NO_LAB, project: 'kovo-lab-shop-0123abcd', service: 'web' }
  const advice = assertAccepted(ended, lab)
  assert.match(
    advice,
    /callback address, GET \/callback, with HTTP 500: look at `kovo lab logs web --json`/,
  )
  assert.doesNotMatch(ended.message + advice, /expired|--login-url/i)
  assert.match(
    ended.message,
    /signed the account in, but the app signed nobody in\. The app answered GET http:\S+\/callback, .* with HTTP 500 and said "token_exchange: No session for the code \[redacted\]"\.$/,
  )
  assert.doesNotMatch(ended.message, SETTING)
})

test('the setting is named when the form of the provider came without a cookie that needs a secure address', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const page = '<h1>Error</h1><p>Cookie: correlation=held-by-the-app</p>'
  const routes = { 'POST /callback': { status: 500, body: page } }
  const at = { routes, handBack: BY_FORM, host: LAB_HOST }
  const lost = await endOf(t, { ...at, cookie: 'corr=held-0123456789; Secure; SameSite=None' })
  assert.ok(lost instanceof PersonaAuthError, String(lost))
  assertAccepted(lost)
  assert.match(
    lost.message,
    /answered POST http:\S+\/callback, .* with HTTP 500\. That request was/,
  )
  assert.match(lost.message, /came without a `SameSite=None` cookie that the app had set/)
  assert.match(lost.message, SETTING)
  // Neither the page for developers nor a cookie or a code is repeated.
  assert.doesNotMatch(lost.message, /held-|corr=|c0de/)

  // The same error of an app that has its cookies, or never set such a one, is another fault.
  const other = await endOf(t, { ...at, cookie: VISITOR })
  assert.ok(other instanceof PersonaAuthError, String(other))
  assert.match(other.message, /with HTTP 500\.$/)
})

test('an app that took the account at its return address is signed in, whatever its next page answers', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const taken = { status: 302, headers: { ...SESSION_COOKIE, location: '/home' } }
  const routes = { 'GET /callback': taken, 'GET /home': { status: 500, body: 'Broken' } }
  signedInAs(await endOf(t, { routes }))
})

test('so has one whose own form took the password and then went through a provider, unless that one refused', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  let handedOver = `code=${CODE}`
  const provider = await routedProvider(t, 'mock-idp', () => ({
    ...{ status: 302, headers: { location: `${app.origin}/callback?${handedOver}` } },
  }))
  const app = await signInFlowApp(t, {
    'GET /login': { body: FORM },
    'POST /login': {
      ...{ status: 303, headers: { 'set-cookie': VISITOR, location: `${provider.origin}/in` } },
    },
    'GET /callback': { status: 500, body: 'Broken' },
  })
  const signIn = () => signInAt(app.origin, { vendorRoutes: provider.routes })
  const ended = await signIn()
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  assertAccepted(ended)
  assert.match(ended.message, /answered GET http:\S+\/callback, .* with HTTP 500\.$/)
  handedOver = 'error=access_denied'
  const refused = await signIn()
  assert.doesNotMatch(String(refused), /signed the account in/)
})

test('a sign-in whose last page does not open is good and names it, and one that opens names nothing', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  let landing = 'http://0.0.0.0:3000/router?s=q-1'
  const idp = await formPostIdp(t, BY_ADDRESS)
  // As the provider component of a page does: it asks the page's own address who is signed in. The other one is a write.
  const asks = `<script>
    fetch(location.pathname, { method: 'POST', body: '[]' }).catch(() => {})
    fetch('/api/records', { method: 'POST', body: '{}' }).catch(() => {})
  </script>`
  const app = await signInFlowApp(t, {
    'GET /login': { status: 302, headers: { location: idp.signInUrl } },
    'GET /callback': () => ({
      ...{ status: 302, headers: { ...SESSION_COOKIE, location: landing } },
    }),
    'GET /home': { body: asks },
  })
  idp.returnTo(app.origin)
  const signIn = () => signInResultAt(app.origin, { vendorRoutes: idp.routes })
  for (const address of ['0.0.0.0:3000/router', 'localhost:3000/']) {
    landing = `http://${address}?s=q-1`
    const { session, unopenedPage } = await signIn()
    signedInAs(session ?? new Error('no session'))
    assert.equal(unopenedPage?.address, address)
    assert.match(unopenedPage.reason, /^Kovo did not allow it \(/)
    assert.doesNotMatch(unopenedPage.reason, /q-1/)
  }
  landing = '/home'
  const good = await signIn()
  signedInAs(good.session ?? new Error('no session'))
  assert.equal(good.unopenedPage, null)
  assert.deepEqual(
    good.heldBack.map(({ url, toOwnPage }) => [new URL(url).pathname, toOwnPage]).sort(),
    [
      ['/api/records', false],
      ['/home', true],
    ],
  )
  assert.deepEqual(app.writes, [], 'neither was sent')
})
