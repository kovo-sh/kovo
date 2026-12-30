import { asAuthBrowserDriver, idleBrowserCdp } from './helpers/auth-browser-driver-fake.ts'
import type { AuthBrowserDriver } from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { assertBrowserSessionLive } from '../src/server/boundary/auth/browser-session-auth-document.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  PlaywrightStorageState,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import {
  describeSessionLivenessRefusal,
  personaSignInFailureError,
  sessionLivenessRefusalError,
} from '../src/server/boundary/auth/session-liveness-refusal.ts'
import {
  fingerprintLoginShell,
  SessionLivenessError,
} from '../src/server/boundary/auth/session-liveness.ts'
import { refreshBrowserSessionForTest } from './helpers/browser-session-test-factory.ts'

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

const AUTHED_HTML =
  '<html><body><nav>Projects <a href="/logout">Log out</a></nav><main>Dashboard</main></body></html>'
const LOGIN_SHELL_HTML =
  '<html><body><h1>Sign in</h1><form><input type="email"><input type="password"><button>Log in</button></form></body></html>'
const STATE: PlaywrightStorageState = {
  cookies: [
    {
      name: 'sid',
      value: COOKIE,
      domain: 'app.example.test',
      path: '/',
      expires: -1,
      httpOnly: true,
      secure: true,
      sameSite: 'Lax',
    },
  ],
  origins: [],
}

interface PostLivenessNavigation {
  url: string
  /** `true` = a new main-frame document (redirect/reload); `false` = same-document history update. */
  newDocument: boolean
}

/** Live 2xx verify document; `afterLiveness` fires once liveness passed (while the refresher reads storage). */
function browserWithPostLivenessNavigation(afterLiveness: PostLivenessNavigation) {
  return async (_opts: BrowserSessionChromiumLaunchOptions): Promise<AuthBrowserDriver> =>
    asAuthBrowserDriver({
      async newContext() {
        const listeners = new Map<string, (value: unknown) => void>()
        const frame = {}
        let currentUrl = ''
        const document = (url: string, status = 200) => ({
          url: () => url,
          status: () => status,
          headers: () => ({ 'content-type': 'text/html' }),
          text: async () => AUTHED_HTML,
          request: () => ({
            isNavigationRequest: () => true,
            frame: () => frame,
            method: () => 'GET',
          }),
        })
        const page = {
          async goto() {
            currentUrl = `${APP}${VERIFY_PATH}`
            const response = document(currentUrl)
            listeners.get('response')?.(response)
            return response
          },
          async waitForLoadState() {},
          async waitForTimeout() {},
          url: () => currentUrl,
          mainFrame: () => frame,
          async content() {
            return AUTHED_HTML
          },
          on(event: string, fn: (value: unknown) => void) {
            listeners.set(event, fn)
          },
          async close() {},
        }
        return {
          async newPage() {
            return page
          },
          browser: idleBrowserCdp,
          async addInitScript() {},
          async route() {},
          async routeWebSocket() {},
          async storageState() {
            currentUrl = afterLiveness.url
            if (afterLiveness.newDocument) listeners.get('response')?.(document(afterLiveness.url))
            listeners.get('framenavigated')?.(frame)
            return STATE
          },
          async close() {},
        }
      },
      async close() {},
    })
}

const refreshWith = (afterLiveness: PostLivenessNavigation) =>
  refreshBrowserSessionForTest({
    storageState: STATE,
    targetOrigin: APP,
    originAllowlist: [APP],
    verifyPath: VERIFY_PATH,
    livenessCalibration: {
      url: `${APP}${VERIFY_PATH}`,
      bodySource: 'response',
      expectedStatus: 200,
      anonymousStatus: 200,
      authenticatedBodyFp: fingerprintLoginShell(AUTHED_HTML)!,
      loginShellFp: fingerprintLoginShell(LOGIN_SHELL_HTML)!,
    },
    settleMs: 200,
    launchBrowser: browserWithPostLivenessNavigation(afterLiveness),
    resolveHost: async () => ['93.184.216.34'],
  })

test('post-liveness same-origin same-pathname replaceState (query/hash update) keeps the verified refresh', async () => {
  for (const url of [`${APP}${VERIFY_PATH}?__sync=${TICKET}`, `${APP}${VERIFY_PATH}#tab`]) {
    const refreshed = await refreshWith({ url, newDocument: false })
    assert.equal(refreshed.cookiesCount, 1, url)
  }
})

test('post-liveness route or origin change still refuses with sanitized landing evidence', async () => {
  const cases: Array<[PostLivenessNavigation, string, number | null]> = [
    [{ url: `${APP}/sign-in?redirect_url=${TICKET}`, newDocument: false }, `${APP}/sign-in`, null],
    [{ url: `${IDP_SIGN_IN}?token=${TOKEN}`, newDocument: true }, IDP_SIGN_IN, 200],
    // A new document on the same path was never liveness-checked: still refused.
    [{ url: `${APP}${VERIFY_PATH}`, newDocument: true }, `${APP}${VERIFY_PATH}`, 200],
  ]
  for (const [navigation, landing, httpStatus] of cases) {
    await assert.rejects(refreshWith(navigation), (err: unknown) => {
      assert.ok(err instanceof SessionLivenessError, String(err))
      assert.equal(err.code, 'SESSION_INCONCLUSIVE')
      assert.equal(err.evidence?.landingOriginPath, landing)
      assert.equal(err.evidence?.httpStatus, httpStatus)
      const evidence = JSON.stringify(err.evidence)
      for (const secret of [TICKET, TOKEN, '?']) assert.ok(!evidence.includes(secret), evidence)
      return true
    })
  }
})

test('Verify-all formatting turns a refresher refusal into the actionable message with landing and status', async () => {
  const thrown = await refreshWith({
    url: `${IDP_SIGN_IN}?token=${TOKEN}`,
    newDocument: true,
  }).then(
    () => assert.fail('expected refusal'),
    (err: unknown) => err,
  )
  const scrub = (message: string) => message.replaceAll(COOKIE, '[redacted]')
  for (const err of [thrown, { ...(thrown as object), name: 'SessionLivenessError' }]) {
    const formatted = personaSignInFailureError(err, scrub)
    assert.ok(formatted instanceof SessionLivenessError)
    assert.equal(formatted.code, 'SESSION_INCONCLUSIVE')
    assert.match(
      formatted.message,
      /Verify page landed on https:\/\/accounts\.example\.test\/sign-in \(HTTP 200\)/,
    )
    assert.ok(!formatted.message.includes('Browser session refresh refused'), formatted.message)
    assert.ok(!formatted.message.includes(TOKEN), formatted.message)
  }
  const bare = personaSignInFailureError(
    new SessionLivenessError({ status: 'inconclusive', reason: 'unexpected_status' }),
    scrub,
  )
  assert.match(bare.message, /navigation was unstable during settle/)
  const other = personaSignInFailureError(new Error(`login failed for ${COOKIE}`), scrub)
  assert.ok(!(other instanceof SessionLivenessError))
  assert.equal(other.message, 'login failed for [redacted]')
})
