import assert from 'node:assert/strict'
import { test } from 'node:test'
import { assertBrowserSessionLive } from '../src/server/boundary/auth/browser-session-auth-document.ts'
import {
  describeSessionLivenessRefusal,
  sessionLivenessRefusalError,
} from '../src/server/boundary/auth/session-liveness-refusal.ts'
import { SessionLivenessError } from '../src/server/boundary/auth/session-liveness.ts'

const APP = 'https://app.example.test'
const IDP_SIGN_IN = 'https://accounts.example.test/sign-in'
const VERIFY_PATH = '/dashboard'
const TICKET = 'secret123'
const COOKIE = 'sess_cookie_fixture_value_7f3a'
const TOKEN = 'bearer_token_fixture_value_91cc'

interface ProbeFixture {
  pageUrl: string
  responseUrl?: string
  status: number
  headers?: Record<string, string>
  loginUrl?: string
  isNavigationCurrent?: () => boolean
}

async function refusal(fixture: ProbeFixture): Promise<SessionLivenessError> {
  try {
    await assertBrowserSessionLive({
      page: { url: () => fixture.pageUrl },
      navResponse: {
        url: () => fixture.responseUrl ?? fixture.pageUrl,
        status: () => fixture.status,
        headers: () => fixture.headers ?? {},
        text: async () => '<html><main>page</main></html>',
        request: () => ({
          method: () => 'GET',
          headers: () => ({ cookie: `session=${COOKIE}`, authorization: `Bearer ${TOKEN}` }),
        }),
      },
      verifyPath: VERIFY_PATH,
      ...(fixture.isNavigationCurrent ? { isNavigationCurrent: fixture.isNavigationCurrent } : {}),
      signature: {
        requestOrigin: APP,
        ...(fixture.loginUrl ? { loginUrl: fixture.loginUrl } : {}),
      },
    })
  } catch (err) {
    assert.ok(
      err instanceof SessionLivenessError,
      `expected SessionLivenessError, got ${String(err)}`,
    )
    return err
  }
  assert.fail('expected the liveness probe to refuse')
}

test('off-origin landing without login URL names the sanitized origin/path and never the query', async () => {
  const err = await refusal({ pageUrl: `${IDP_SIGN_IN}?ticket=${TICKET}#frag`, status: 200 })
  assert.equal(err.code, 'SESSION_INCONCLUSIVE')
  assert.deepEqual(err.verdict, { status: 'inconclusive', reason: 'unexpected_status' })
  assert.equal(err.evidence?.landingOriginPath, IDP_SIGN_IN)
  const message = describeSessionLivenessRefusal(err)
  assert.match(
    message,
    /Verify page landed on https:\/\/accounts\.example\.test\/sign-in \(HTTP 200\)/,
  )
  assert.match(message, /Set the persona's login URL or re-capture this browser session\./)
  assert.ok(
    !message.includes(TICKET) && !message.includes('?') && !message.includes('#frag'),
    message,
  )
})

test('same landing with the login URL configured stays dead and asks for re-capture', async () => {
  const err = await refusal({
    pageUrl: `${IDP_SIGN_IN}?ticket=${TICKET}`,
    status: 200,
    loginUrl: IDP_SIGN_IN,
  })
  assert.equal(err.code, 'SESSION_DEAD')
  assert.deepEqual(err.verdict, { status: 'dead', reason: 'redirect_login' })
  const message = describeSessionLivenessRefusal(err)
  assert.match(message, /^Session expired — re-capture this browser session\./)
  assert.ok(!message.includes(TICKET), message)
})

test('HTTP 404 on the verify route reports the status', async () => {
  const err = await refusal({ pageUrl: `${APP}${VERIFY_PATH}`, status: 404 })
  assert.deepEqual(err.verdict, { status: 'inconclusive', reason: 'unexpected_status' })
  assert.equal(err.evidence?.httpStatus, 404)
  const message = describeSessionLivenessRefusal(err)
  assert.match(message, /HTTP 404/)
  assert.match(message, /https:\/\/app\.example\.test\/dashboard/)
})

test('unstable navigation reports no matched status instead of a bare reason code', async () => {
  const err = await refusal({
    pageUrl: `${APP}${VERIFY_PATH}`,
    status: 200,
    isNavigationCurrent: () => false,
  })
  assert.equal(err.code, 'SESSION_INCONCLUSIVE')
  assert.equal(err.evidence?.httpStatus, null)
  const message = describeSessionLivenessRefusal(err)
  assert.match(message, /navigation was unstable during settle/)
  assert.match(message, /no HTTP status matched the page/)
  assert.ok(!message.includes('unexpected_status'), message)
})

test('refusals with no bound probe still explain the unstable settle', () => {
  const err = new SessionLivenessError({ status: 'inconclusive', reason: 'unexpected_status' })
  assert.match(describeSessionLivenessRefusal(err), /navigation was unstable during settle/)
})

test('formatted refusal never leaks header, cookie, token, or query fixtures and keeps its typed code', async () => {
  const err = await refusal({
    pageUrl: `${IDP_SIGN_IN}?ticket=${TICKET}&access_token=${TOKEN}`,
    responseUrl: `${IDP_SIGN_IN}?ticket=${TICKET}&access_token=${TOKEN}`,
    status: 200,
    headers: { 'set-cookie': `session=${COOKIE}`, authorization: `Bearer ${TOKEN}` },
  })
  const rethrown = sessionLivenessRefusalError(err, message =>
    message.replaceAll('accounts', '[redacted]'),
  )
  assert.ok(rethrown instanceof SessionLivenessError)
  assert.equal(rethrown.code, err.code)
  assert.deepEqual(rethrown.verdict, err.verdict)
  assert.match(rethrown.message, /\[redacted\]\.example\.test\/sign-in/)
  for (const message of [
    describeSessionLivenessRefusal(err),
    rethrown.message,
    JSON.stringify(err.evidence),
  ]) {
    for (const secret of [TICKET, COOKIE, TOKEN, 'access_token', 'Bearer']) {
      assert.ok(!message.includes(secret), `${secret} leaked into ${message}`)
    }
  }
})
