/**
 * Real Chromium: the lab's sign-in provider accepted the account, and the app's page then showed no session in time. Nobody
 * refused the account, so Kovo must not say that its credentials are invalid.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { FORM, signInAt } from './helpers/form-login-driver.ts'
import { chromiumGap } from './helpers/real-sign-in-browser.ts'
import { formPostIdp, signInFlowApp, type FlowAnswer } from './helpers/sign-in-flow-app.ts'
import { withEnv } from './helpers/with-env.ts'

const SKIP = await chromiumGap()
const cli: any = await import(
  pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src/persona-sign-in-observed.mjs'))
    .href
)

/** The end of a sign-in whose provider accepts the account and hands it back to `callback` of the app. */
async function handedBackTo(t: TestContext, callback: FlowAnswer): Promise<PersonaAuthError> {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const idp = await formPostIdp(t, origin => ({
    ...{ status: 302, headers: { location: `${origin}/callback#code=c-1` } },
  }))
  const app = await signInFlowApp(t, {
    'GET /login': {
      body: '<form method="post" action="/start"><button type="submit">Go</button></form>',
    },
    'POST /start': { status: 303, headers: { location: idp.signInUrl } },
    'GET /callback': callback,
  })
  idp.returnTo(app.origin)
  const ended = await signInAt(app.origin, { vendorRoutes: idp.routes })
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  assert.equal(idp.signIns.length, 1)
  return ended
}

/** Nobody refused the account, in the server's words and in the advice of `kovo persona test`. */
function assertAccepted(ended: PersonaAuthError): void {
  assert.equal(ended.code, 'AUTH_FAILED', ended.message)
  assert.equal(ended.observation?.cause.kind, 'no_session_after_provider')
  assert.doesNotMatch(ended.message, /credentials rejected/)
  const seen = cli.parseSignInObservation(JSON.parse(JSON.stringify(ended.observation)))
  const [fix] = cli.signInObservationFix(seen, ['ada'], 'project-1', null)
  assert.match(fix.text, /provider accepted the account.*the app kept no session/)
  assert.equal(fix.command, 'kovo persona test ada --project project-1')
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
