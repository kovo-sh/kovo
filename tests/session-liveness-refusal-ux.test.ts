import { asAuthBrowserDriver, idleBrowserCdp } from './helpers/auth-browser-driver-fake.ts'
import type { AuthBrowserDriver } from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { checkBrowserSessionLive } from '../src/server/boundary/auth/browser-session-auth-document.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  PlaywrightStorageState,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import {
  describeSessionLivenessRefusal,
  personaSignInFailureError,
  sessionLivenessEvidence,
  unprovenSession,
  type FailedSessionCheck,
  type UnprovenSession,
} from '../src/server/boundary/auth/session-liveness-refusal.ts'
import { fingerprintLoginShell } from '../src/server/boundary/auth/session-liveness.ts'
import { checkedSignInOf } from '../src/server/boundary/auth/sign-in-failure-outcome.ts'
import { isErr } from '../src/server/core/fx/result.ts'
import { refreshBrowserSessionForTest } from './helpers/browser-session-test-factory.ts'
import { SignInFailed } from './helpers/sign-in-result.ts'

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

async function refusal(fixture: ProbeFixture): Promise<UnprovenSession> {
  const checked = await checkBrowserSessionLive({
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
  assert.ok(isErr(checked), 'expected the liveness probe to refuse')
  return checked.error
}

/** The words of a sign-in check (`kovo persona test`) that ended with `failure`. */
function checkWords(failure: FailedSessionCheck, scrub: (message: string) => string): string {
  try {
    checkedSignInOf(failure, scrub)
  } catch (err) {
    return personaSignInFailureError(err, scrub).message
  }
  assert.fail('a captured session has no sign-in to judge')
}

test('off-origin landing without login URL names the sanitized origin/path and never the query', async () => {
  const err = await refusal({ pageUrl: `${IDP_SIGN_IN}?ticket=${TICKET}#frag`, status: 200 })
  assert.ok(err.kind === 'session_undecided', err.kind)
  assert.equal(err.reason, 'unexpected_status')
  assert.equal(err.evidence.landingOriginPath, IDP_SIGN_IN)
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
  assert.ok(err.kind === 'session_ended', err.kind)
  assert.equal(err.reason, 'redirect_login')
  const message = describeSessionLivenessRefusal(err)
  assert.match(message, /^Session expired — re-capture this browser session\./)
  assert.ok(!message.includes(TICKET), message)
})

test('HTTP 404 on the verify route reports the status', async () => {
  const err = await refusal({ pageUrl: `${APP}${VERIFY_PATH}`, status: 404 })
  assert.ok(err.kind === 'session_undecided', err.kind)
  assert.equal(err.reason, 'unexpected_status')
  assert.equal(err.evidence.httpStatus, 404)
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
  assert.equal(err.kind, 'session_undecided')
  assert.equal(err.evidence.httpStatus, null)
  const message = describeSessionLivenessRefusal(err)
  assert.match(message, /navigation was unstable during settle/)
  assert.match(message, /no HTTP status matched the page/)
  assert.ok(!message.includes('unexpected_status'), message)
})

/** A refusal whose page had no address and no status. */
const UNBOUND = unprovenSession(
  { status: 'inconclusive', reason: 'unexpected_status' },
  sessionLivenessEvidence({
    ...{ status: undefined, finalUrl: undefined, verifyPath: VERIFY_PATH, requestOrigin: APP },
    loginUrl: undefined,
  }),
)

test('refusals with no bound probe still explain the unstable settle', () => {
  assert.match(describeSessionLivenessRefusal(UNBOUND), /navigation was unstable during settle/)
})

test('formatted refusal never leaks header, cookie, token, or query fixtures', async () => {
  const err = await refusal({
    pageUrl: `${IDP_SIGN_IN}?ticket=${TICKET}&access_token=${TOKEN}`,
    responseUrl: `${IDP_SIGN_IN}?ticket=${TICKET}&access_token=${TOKEN}`,
    status: 200,
    headers: { 'set-cookie': `session=${COOKIE}`, authorization: `Bearer ${TOKEN}` },
  })
  const words = checkWords(err, message => message.replaceAll('accounts', '[redacted]'))
  assert.match(words, /\[redacted\]\.example\.test\/sign-in/)
  for (const message of [
    describeSessionLivenessRefusal(err),
    words,
    err.message,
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
      assert.ok(err instanceof SignInFailed, String(err))
      assert.ok(err.failure.kind === 'session_undecided', err.failure.kind)
      assert.equal(err.failure.evidence.landingOriginPath, landing)
      assert.equal(err.failure.evidence.httpStatus, httpStatus)
      const evidence = JSON.stringify(err.failure.evidence)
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
  assert.ok(thrown instanceof SignInFailed && thrown.failure.kind === 'session_undecided')
  const said = checkWords(thrown.failure, scrub)
  assert.match(
    said,
    /Verify page landed on https:\/\/accounts\.example\.test\/sign-in \(HTTP 200\)/,
  )
  assert.ok(!said.includes('Browser session refresh refused'), said)
  assert.ok(!said.includes(TOKEN), said)
  assert.match(checkWords(UNBOUND, scrub), /navigation was unstable during settle/)
  const other = personaSignInFailureError(new Error(`login failed for ${COOKIE}`), scrub)
  assert.equal(other.message, 'login failed for [redacted]')
})
