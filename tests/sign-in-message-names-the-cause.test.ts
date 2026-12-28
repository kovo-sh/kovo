/**
 * Failed sign-ins whose message or advice once named another cause than the one Kovo saw. Each case goes through the
 * production sign-in, or the production reader of what the app answered, to the words of `kovo persona test`.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import { signInErrorResponses } from '../src/server/boundary/auth/login-observation.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { signInRateLimit } from '../src/server/boundary/auth/sign-in-rate-limit.ts'
import { signInAt } from './helpers/form-login-driver.ts'
import { chromiumGap } from './helpers/real-sign-in-browser.ts'
import { formPostIdp, signInFlowApp } from './helpers/sign-in-flow-app.ts'
import { withEnv } from './helpers/with-env.ts'

const SKIP = await chromiumGap()
const cli: any = await import(
  pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src/persona-sign-in-observed.mjs'))
    .href
)

const APP = 'http://app-a-web:3000'
const EMAIL = 'ada@app-a.test'
const CODE = '731942'

/** An app's answer to a request that carried the typed address and the mailed code. */
function answered(status: number, body: unknown) {
  const exchange: CapturedExchange = {
    ...{ method: 'POST', url: `${APP}/api/login`, status, responseHeaders: {} },
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: { kind: 'text', text: JSON.stringify({ email: EMAIL, code: CODE }) },
    responseBody: JSON.stringify(body),
  }
  const responderOf = () => 'app' as const
  return { exchanges: [exchange], typed: [EMAIL, CODE], responderOf, secrets: [] }
}

describe('what the app says is shown without what Kovo typed', () => {
  for (const [what, body] of [
    ['the typed address in a sentence under `error`', { error: `No account for ${EMAIL}` }],
    ['the mailed code in a sentence under `error`', { error: `The code ${CODE} is wrong` }],
    ['the typed address in a nested code', { error: { code: `unknown:${EMAIL}` } }],
  ] as const)
    test(what, () => {
      const shown = JSON.stringify(signInErrorResponses(answered(401, body)))
      assert.ok(!shown.includes(EMAIL) && !shown.includes(CODE), shown)
      assert.match(shown, /\[redacted\]/)
    })
})

test('a rate limit quotes the text of the app, whatever the name of its field, without what Kovo typed', () => {
  const body = {
    ...{ code: 429, error_code: 'over_request_limit' },
    msg: `Too many sign-ins for ${EMAIL}, try again in 5 minutes`,
  }
  const limited = signInRateLimit(answered(429, body))
  assert.match(
    limited?.message ?? '',
    /and said "Too many sign-ins for \[redacted\], try again in 5 minutes"/,
  )
})

test('a redirect of a control to https of the lab stays named after Kovo went back to the page', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const button = `<button type="button" onclick="location.href='/start'">Sign in</button>`
  const app = await signInFlowApp(t, {
    'GET /login': { body: `${button}<button type="button">Help</button>` },
    'GET /start': () => ({
      status: 302,
      headers: { location: `${app.origin.replace('http:', 'https:')}/login` },
    }),
  })
  const failed = await signInAt(app.origin, { timeoutMs: 8_000 })
  assert.ok(failed instanceof PersonaAuthError, String(failed))
  assert.match(failed.message, /Kovo pressed 2 of its controls/)
  assert.ok(
    failed.message.includes(`the lab's address ${app.origin} answers only http`),
    failed.message,
  )
})

test('an app that drops the second opening of its page is no wrong sign-in address', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const idp = await formPostIdp(t, () => ({}))
  let openings = 0
  const app = await signInFlowApp(t, {
    'GET /login': req => {
      if (++openings > 1) req.socket.destroy()
      return { body: '<button type="button">Nothing</button>' }
    },
  })
  const failed = await signInAt(app.origin, { vendorRoutes: idp.routes, provider: 'sso' })
  assert.ok(failed instanceof PersonaAuthError, String(failed))
  assert.match(failed.message, /^The app closed the connection before it answered GET /)
  assert.equal(failed.observation?.step, 'provider_control')
  const seen = cli.parseSignInObservation(JSON.parse(JSON.stringify(failed.observation)))
  const [fix, ...more] = cli.signInObservationFix(seen, ['ada'], 'project-1', null)
  assert.deepEqual([fix.command, more], ['kovo persona test ada --project project-1', []])
  assert.doesNotMatch(fix.text, /--login-url|remove the persona/)
})
