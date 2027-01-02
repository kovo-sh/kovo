/**
 * Browser-session liveness oracle, wire-truth credential precedence and vault revocation epochs.
 *
 * - A refresh whose verify probe lands on a login route, renders a 200 login shell, answers 401, or
 *   returns a GraphQL UNAUTHENTICATED envelope is a typed `dead` verdict (never `refreshed`).
 * - MFA / CAPTCHA / lockout codes classify credential responses only; they never gate a live probe verdict.
 * - Wire-observed bearers (opaque or JWT) beat storage tokens; access tokens beat `id_token`; a
 *   credential observed on one origin never binds to a sibling origin.
 * - `revokePersona` fails closed synchronously.
 */
import { custodyHeaderMap } from '../src/server/boundary/custody/vault-bundle.ts'
import { asAuthBrowserDriver, idleBrowserCdp } from './helpers/auth-browser-driver-fake.ts'
import type { AuthBrowserDriver } from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { performance } from 'node:perf_hooks'
import { test } from 'node:test'
import {
  bindWireTruthBearers,
  classifyStorageToken,
  collectStorageTokenCandidates,
  fingerprintLoginShell,
  loginInterstitialOf,
  observeWireBearer,
  selectLoginWireTruthBearers,
  selectWireTruthCredential,
  verifySessionLiveness,
  wireTruthStorageBearer,
  type AuthLivenessSignature,
  type LivenessProbeResult,
} from '../src/server/boundary/auth/session-liveness.ts'
import { isPersonaRevoked, personaRevocationEpoch, revokePersona } from '../src/server/boundary/custody/vault.ts'
import type {
  BrowserSessionChromiumLaunchOptions,
  PlaywrightStorageState,
} from '../src/server/boundary/auth/browser-session-auth.ts'
import { startInteractiveLoginCapture } from '../src/server/boundary/auth/browser-session-auth.ts'
import { calibrationForRequest, detectSessionExpiry } from '../src/server/boundary/auth/session-liveness.ts'
import { refreshBrowserSessionForTest } from './helpers/browser-session-test-factory.ts'
import { SignInFailed } from './helpers/sign-in-result.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const APP = 'https://app.lab.example'
const API = 'https://api.lab.example'
const SIGNATURE: AuthLivenessSignature = {
  verifyMethod: 'GET', verifyPath: '/dashboard', expectedStatus: 200, requestOrigin: APP, loginUrl: `${APP}/login`,
}

const b64url = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const fakeJwt = (claims: Record<string, unknown>) => `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url({ sub: 'canary-user', ...claims })}.c2lnbmF0dXJlLWNhbmFyeQ`
const ACCESS_JWT = fakeJwt({ token_use: 'access', scope: 'read' })
const ID_JWT = fakeJwt({ token_use: 'id', nonce: 'n-canary' })
const OPAQUE = 'opaque_canary_bearer_0123456789abcdef'

const AUTHED_HTML = '<html><body><nav>Projects <a href="/logout">Log out</a></nav><main>Dashboard</main></body></html>'
const LOGIN_SHELL_HTML = '<html><body><h1>Sign in</h1><form><input type="email" name="email"><input type="password" name="pw"><button>Log in</button></form></body></html>'

function probe(result: LivenessProbeResult) {
  return async () => result
}

test('liveness: login redirect, 200 login shell, 401 and GraphQL UNAUTHENTICATED are typed dead verdicts', async () => {
  const cases: Array<[LivenessProbeResult, string]> = [
    [
      { status: 200, finalUrl: `${APP}/login?next=%2Fdashboard`, body: LOGIN_SHELL_HTML },
      'redirect_login',
    ],
    [{ status: 302, location: '/login', finalUrl: `${APP}/dashboard` }, 'redirect_login'],
    [{ status: 200, finalUrl: `${APP}/dashboard`, body: LOGIN_SHELL_HTML }, 'login_shell'],
    [{ status: 401, finalUrl: `${APP}/dashboard`, body: '{"error":"unauthorized"}' }, 'unauthorized_status'],
    [{ status: 200, finalUrl: `${APP}/dashboard`, body: '{"data":null,"errors":[{"message":"denied","extensions":{"code":"UNAUTHENTICATED"}}]}' }, 'graphql_unauthenticated'],
    [{ status: 401, finalUrl: `${APP}/dashboard`, headers: { 'WWW-Authenticate': 'Bearer error="token_revoked"' } }, 'unauthorized_status'],
  ]
  for (const [result, reason] of cases) {
    const signature = { ...SIGNATURE, loginShellFp: fingerprintLoginShell(LOGIN_SHELL_HTML)! }
    assert.deepEqual(await verifySessionLiveness(probe(result), signature), {
      status: 'dead', reason,
    }, reason)
  }
  // Calibrated login-shell fingerprint matches even without heuristics (SPA shell with no password field rendered yet).
  const shell = '<html><body><div id="root" data-route="login">Welcome back</div></body></html>'
  const calibrated = { ...SIGNATURE, loginShellFp: fingerprintLoginShell(shell)! }
  assert.deepEqual(
    await verifySessionLiveness(probe({ status: 200, finalUrl: `${APP}/dashboard`, body: shell }), calibrated),
    { status: 'dead', reason: 'login_shell' },
  )
  // A shell fingerprint equal to the SPA catch-all cannot discriminate and is ignored.
  const catchall = { ...calibrated, spaCatchallFp: calibrated.loginShellFp }
  assert.deepEqual(
    await verifySessionLiveness(probe({ status: 200, finalUrl: `${APP}/dashboard`, body: shell }), catchall),
    { status: 'alive' },
  )
})

test('MFA / CAPTCHA / lockout answers block a credential response but never decide a live probe', async () => {
  const cases = [
    [200, '{"ok":false,"error":"mfa_required"}', 'mfa', 'alive'],
    [403, '{"code":"captcha_required"}', 'captcha', 'inconclusive'],
    [403, '{"error":"account_locked"}', 'lockout', 'inconclusive'],
    [423, '', 'lockout', 'inconclusive'],
    [200, '{"error":"mfa_required"}', null, 'alive'],
    [403, '{"code":"mfa_required","error":"captcha_required"}', null, 'inconclusive'],
    [403, '{"error":"invalid_token"}', null, 'inconclusive'],
  ] as const
  for (const [status, body, interstitial, live] of cases) {
    const label = `${status} ${body}`
    assert.equal(loginInterstitialOf(status, body), interstitial, label)
    const verdict = await verifySessionLiveness(probe({ status, finalUrl: `${APP}/dashboard`, body }), SIGNATURE)
    assert.equal(verdict.status, live, label)
  }
})

test('liveness: authenticated page is alive; settings pages with MFA copy and a sign-out link stay alive', async () => {
  assert.deepEqual(
    await verifySessionLiveness(probe({ status: 200, finalUrl: `${APP}/dashboard`, body: AUTHED_HTML }), SIGNATURE),
    { status: 'alive' },
  )
  const settings = `${AUTHED_HTML}<section>Two-factor authentication: enter the 6-digit code from your app to enable</section>`
  assert.deepEqual(
    await verifySessionLiveness(probe({ status: 200, finalUrl: `${APP}/dashboard`, body: settings }), SIGNATURE),
    { status: 'alive' },
  )
  assert.deepEqual(await verifySessionLiveness(probe({ status: 502, finalUrl: `${APP}/dashboard` }), SIGNATURE), { status: 'inconclusive', reason: 'server_error' })
  let revoked = false
  const flip = async () => { revoked = true; return { status: 200, finalUrl: `${APP}/dashboard`, body: AUTHED_HTML } }
  assert.deepEqual(await verifySessionLiveness(flip, SIGNATURE, () => revoked), { status: 'dead', reason: 'revoked' }, 'mid-probe revocation fails closed')
})

function mockBrowser(nav: {
  status: number
  finalUrl: string
  html: string
  onSettle?: (navigate: (url: string) => void) => void
}, onGoto?: (fire: (url: string, headers: Record<string, string>) => void) => void, returnedState?: PlaywrightStorageState) {
  return async (_opts: BrowserSessionChromiumLaunchOptions): Promise<AuthBrowserDriver> => asAuthBrowserDriver({
    async newContext(ctxOpts) {
      let listener: ((req: unknown) => void) | undefined
      let frameListener: ((frame: unknown) => void) | undefined
      let responseListener: ((response: unknown) => void) | undefined
      let currentUrl = ''
      const frame = {}
      const responseFor = (url: string) => ({
        url: () => url, status: () => nav.status, headers: () => ({ 'content-type': 'text/html' }),
        text: async () => nav.html,
        request: () => ({ isNavigationRequest: () => true, frame: () => frame, method: () => 'GET' }),
      })
      const page = {
        async goto(url: string) {
          currentUrl = nav.finalUrl
          onGoto?.((reqUrl, headers) => listener?.({ url: () => reqUrl, headers: () => headers }))
          void url
          const response = responseFor(currentUrl)
          responseListener?.(response)
          // While the refresh waits for the page to fall silent.
          setTimeout(() => nav.onSettle?.(url => {
            currentUrl = url
            responseListener?.(responseFor(url))
            frameListener?.(frame)
          }), 20)
          return response
        },
        async waitForTimeout() {},
        url: () => currentUrl,
        mainFrame: () => frame,
        async content() { return nav.html },
        on(event: string, fn: (...args: unknown[]) => void) {
          if (event === 'request') listener = fn
          if (event === 'framenavigated') frameListener = fn
          if (event === 'response') responseListener = fn
        },
        async close() {},
      }
      return {
        async newPage() { return page },
        browser: idleBrowserCdp,
        async addInitScript() {},
        async route() {},
        async routeWebSocket() {},
        async storageState() { return returnedState ?? (ctxOpts?.storageState as PlaywrightStorageState) ?? { cookies: [], origins: [] } },
        async close() {},
      }
    },
    async close() {},
  })
}

const STATE: PlaywrightStorageState = {
  cookies: [{ name: 'sid', value: 'canary_session_cookie_value_0001', domain: 'app.lab.example', path: '/', expires: -1, httpOnly: true, secure: true, sameSite: 'Lax' }],
  origins: [],
}

const refresh = (launchBrowser: ReturnType<typeof mockBrowser>, extra: Partial<Parameters<typeof refreshBrowserSessionForTest>[0]> = {}) =>
  refreshBrowserSessionForTest({
    storageState: STATE,
    targetOrigin: APP,
    originAllowlist: [APP, API],
    verifyPath: '/dashboard',
    loginUrl: `${APP}/login`,
    livenessCalibration: {
      url: `${APP}/dashboard`, bodySource: 'response', expectedStatus: 200, anonymousStatus: 200,
      authenticatedBodyFp: fingerprintLoginShell(AUTHED_HTML)!, loginShellFp: fingerprintLoginShell(LOGIN_SHELL_HTML)!,
    },
    settleMs: 200,
    launchBrowser,
    resolveHost: async () => ['93.184.216.34'],
    ...extra,
  })

test('refreshBrowserSession never returns refreshed for login redirect / login shell / 401 and surfaces typed verdicts', async () => {
  const dead: Array<[{ status: number; finalUrl: string; html: string }, string]> = [
    [{ status: 200, finalUrl: `${APP}/login`, html: LOGIN_SHELL_HTML }, 'redirect_login'],
    [{ status: 200, finalUrl: `${APP}/dashboard`, html: LOGIN_SHELL_HTML }, 'login_shell'],
    [{ status: 401, finalUrl: `${APP}/dashboard`, html: '{"error":"unauthorized"}' }, 'unauthorized_status'],
  ]
  for (const [nav, reason] of dead) {
    await assert.rejects(refresh(mockBrowser(nav)), (err: unknown) => {
      assert.ok(err instanceof SignInFailed && err.failure.kind === 'session_ended', reason)
      assert.equal(err.failure.reason, reason)
      return true
    })
  }
  await assert.rejects(
    refresh(mockBrowser({ status: 200, finalUrl: `${APP}/account/mfa`, html: '{"ok":false,"code":"mfa_required"}' })),
    (err: unknown) => err instanceof SignInFailed &&
      err.failure.kind === 'session_undecided' && err.failure.reason === 'unexpected_status',
  )
  await assert.rejects(refresh(mockBrowser({ status: 200, finalUrl: `${APP}/dashboard`, html: AUTHED_HTML }), { isRevoked: () => true }), (err: unknown) =>
    err instanceof SignInFailed && err.failure.kind === 'session_ended' && err.failure.reason === 'revoked')
  const alive = await refresh(mockBrowser({ status: 200, finalUrl: `${APP}/dashboard`, html: AUTHED_HTML }))
  assert.equal(alive.cookiesCount, 1)
})

test('scoped refresh consumes the paired status and body evidence only for the calibrated route', async () => {
  const compared = {
    bodySource: 'response' as const,
    url: `${APP}/dashboard`, expectedStatus: 200, anonymousStatus: 403,
    authenticatedBodyFp: fingerprintLoginShell(AUTHED_HTML)!,
  }
  await assert.rejects(
    refresh(mockBrowser({ status: 403, finalUrl: `${APP}/dashboard`, html: '' }), { livenessCalibration: compared }),
    (err: unknown) => err instanceof SignInFailed && err.failure.kind === 'session_ended',
  )
  await assert.rejects(
    refresh(mockBrowser({ status: 403, finalUrl: `${APP}/settings`, html: '' }), {
      verifyPath: '/settings', livenessCalibration: compared,
    }),
    (err: unknown) => err instanceof SignInFailed && err.failure.kind === 'session_undecided',
  )
  const refreshed = await refresh(mockBrowser({ status: 200, finalUrl: `${APP}/dashboard`, html: AUTHED_HTML }), {
    livenessCalibration: { ...compared, loginShellFp: compared.authenticatedBodyFp },
  })
  assert.equal(refreshed.capture.livenessCalibration?.authenticatedBodyFp, compared.authenticatedBodyFp)
})

test('uncalibrated refresh refuses a different route or a replaced document during settling', async () => {
  const options = { loginUrl: undefined, livenessCalibration: undefined }
  const verifyUrl = `${APP}/dashboard`
  const nonVerifyUrl = `${APP}/account`
  const cases = [
    { status: 200, finalUrl: nonVerifyUrl, html: LOGIN_SHELL_HTML },
    { status: 200, finalUrl: verifyUrl, html: AUTHED_HTML, onSettle: (navigate: (url: string) => void) => navigate(nonVerifyUrl) },
    {
      status: 200, finalUrl: verifyUrl, html: AUTHED_HTML,
      onSettle: (navigate: (url: string) => void) => { navigate(nonVerifyUrl); navigate(verifyUrl) },
    },
  ]
  for (const nav of cases) {
    await assert.rejects(refresh(mockBrowser(nav), options), (err: unknown) =>
      err instanceof SignInFailed && err.failure.kind === 'session_undecided')
  }
})

test('interactive capture produces an exact-route calibration used by scoped refresh', async () => {
  let signedIn = false
  const frame = {}
  const capture = await startInteractiveLoginCapture({
    projectId: 'calibration-capture',
    targetOrigin: APP,
    resolveHost: async () => ['93.184.216.34'],
    launchBrowser: async () => asAuthBrowserDriver({
      async newContext() {
        let current = ''
        let onResponse: ((value: unknown) => void) | undefined
        return {
          async newPage() {
            return {
              async goto(url) {
                current = url
                const wireBody = signedIn ? AUTHED_HTML : LOGIN_SHELL_HTML
                const response = {
                  url: () => url,
                  status: () => 200,
                  text: async () => wireBody,
                  headers: () => ({ 'content-type': 'text/html' }),
                  request: () => ({ isNavigationRequest: () => true, frame: () => frame, method: () => 'GET' }),
                }
                onResponse?.(response)
                return response
              },
              url: () => current,
              mainFrame: () => frame,
              on(event, callback) {
                if (event === 'response') onResponse = callback
              },
              async waitForTimeout() {},
              async close() {},
            }
          },
          async storageState() { return STATE },
          async close() {},
        }
      },
      async close() {},
    }),
  })
  try {
    signedIn = true
    await capture.navigate(`${APP}/`)
    const bundle = await capture.completeCapture()
    assert.deepEqual(bundle.livenessCalibration, {
      url: `${APP}/`, bodySource: 'response', expectedStatus: 200, anonymousStatus: 200,
      authenticatedBodyFp: fingerprintLoginShell(AUTHED_HTML), loginShellFp: fingerprintLoginShell(LOGIN_SHELL_HTML),
    })
    await assert.rejects(
      refresh(mockBrowser({ status: 200, finalUrl: `${APP}/`, html: LOGIN_SHELL_HTML }), {
        verifyPath: '/', livenessCalibration: bundle.livenessCalibration!,
      }),
      (err: unknown) => err instanceof SignInFailed && err.failure.kind === 'session_ended',
    )
    const http = detectSessionExpiry({
      status: 200, body: LOGIN_SHELL_HTML, requestOrigin: APP, request: { pathAndQuery: '/' },
      ...calibrationForRequest(bundle.livenessCalibration, 'GET', new URL(APP)),
    })
    assert.equal(http.reason, 'spa_login_shell')
  } finally {
    await capture.dispose()
  }
})

test('refresh keeps a prior wire-observed opaque bearer over a storage id_token; storage-derived bearers still rotate', async () => {
  const withIdToken: PlaywrightStorageState = { ...STATE, origins: [{ origin: APP, localStorage: [{ name: 'oidc.user', value: JSON.stringify({ id_token: ID_JWT }) }] }] }
  const kept = await refresh(mockBrowser({ status: 200, finalUrl: `${APP}/dashboard`, html: AUTHED_HTML }, undefined, withIdToken), {
    priorObservedHeaders: custodyHeaderMap({ Authorization: `Bearer ${OPAQUE}` }),
  })
  assert.equal(kept.observedHeaders.Authorization, `Bearer ${OPAQUE}`, 'wire opaque bearer is never overwritten by a storage id_token')

  // Opaque bearer captured fresh on the wire for app origin.
  const captured = await refresh(mockBrowser({ status: 200, finalUrl: `${APP}/dashboard`, html: AUTHED_HTML }, fire => fire(`${APP}/api/me`, { authorization: `Bearer ${OPAQUE}` })))
  assert.equal(captured.observedHeaders.Authorization, `Bearer ${OPAQUE}`)

  // Prior bearer that came from storage rotates to the fresh storage access token (access beats id_token).
  const rotatedAccess = fakeJwt({ token_use: 'access', scope: 'read', v: 2 })
  const priorStorage: PlaywrightStorageState = { ...STATE, origins: [{ origin: APP, localStorage: [{ name: 'access_token', value: ACCESS_JWT }] }] }
  const freshStorage: PlaywrightStorageState = { ...STATE, origins: [{ origin: APP, localStorage: [{ name: 'id_token', value: ID_JWT }, { name: 'access_token', value: rotatedAccess }] }] }
  const rotated = await refresh(mockBrowser({ status: 200, finalUrl: `${APP}/dashboard`, html: AUTHED_HTML }, undefined, freshStorage), {
    storageState: priorStorage,
    priorObservedHeaders: custodyHeaderMap({ Authorization: `Bearer ${ACCESS_JWT}` }),
  })
  assert.equal(rotated.observedHeaders.Authorization, `Bearer ${rotatedAccess}`)
})

test('wire-truth precedence: wire bearer (opaque or JWT) > wire CSRF/cookies > storage access > storage id_token, per origin', () => {
  const storage = [
    ...collectStorageTokenCandidates(APP, [['auth', JSON.stringify({ idToken: ID_JWT, accessToken: ACCESS_JWT })]]),
    ...collectStorageTokenCandidates(API, [['session', JSON.stringify({ id_token: ID_JWT })]]),
  ]
  assert.equal(classifyStorageToken('auth.idToken', ID_JWT), 'id')
  assert.equal(classifyStorageToken('auth.accessToken', ACCESS_JWT), 'access')
  assert.equal(classifyStorageToken('valid_token', fakeJwt({})), 'unknown')

  const storageOnly = selectWireTruthCredential({}, storage)
  const appPick = storageOnly.get(APP)
  assert.ok(appPick?.source === 'storage_token' && appPick.token === ACCESS_JWT && appPick.kind === 'access', 'access token beats id_token')

  const picks = selectWireTruthCredential({ [API]: { Authorization: `Bearer ${OPAQUE}` }, [APP]: { 'X-CSRF-Token': 'csrf-canary' } }, storage)
  const api = picks.get(API)
  assert.ok(api?.source === 'wire_bearer' && api.token === OPAQUE && api.tokenShape === 'opaque', 'opaque wire bearer captured')
  assert.equal(picks.get(APP)?.source, 'wire_session', 'wire CSRF beats storage tokens')
  assert.ok(!JSON.stringify(picks.get(APP)).includes(OPAQUE), 'api origin bearer never leaks to app origin')

  assert.equal(wireTruthStorageBearer({
    targetOrigin: APP, priorHeaders: { Authorization: `Bearer ${OPAQUE}` }, freshHeaders: {},
    priorStorage: { cookies: [], origins: [] }, freshStorage: { cookies: [], origins: [{ origin: APP, localStorage: [{ name: 'id_token', value: ID_JWT }] }] },
    origins: new Set([APP, API]),
  }), null)
})

test('login harvesting binds each origin its own wire bearer; api token never leaks to app origin', () => {
  const sink = new Map<string, Record<string, string>>()
  const inScope = (origin: string) => origin === APP || origin === API
  assert.equal(observeWireBearer(sink, `${API}/v1/me`, { authorization: `Bearer ${OPAQUE}` }, inScope), OPAQUE)
  assert.equal(observeWireBearer(sink, 'https://idp.other.example/userinfo', { authorization: `Bearer ${ACCESS_JWT}` }, inScope), ACCESS_JWT, 'scrubbed')
  assert.deepEqual([...sink.keys()], [API], 'out-of-scope origins never contribute credentials')

  const storage = collectStorageTokenCandidates(APP, [['id_token', ID_JWT]])
  const picks = selectLoginWireTruthBearers(API, sink, storage)
  assert.equal(picks.primary, OPAQUE, 'wire bearer for target beats storage')
  const bound = bindWireTruthBearers(new Map(), picks.byOrigin, inScope)
  assert.equal(bound.get(API)?.Authorization, `Bearer ${OPAQUE}`)
  assert.equal(bound.get(APP)?.Authorization, `Bearer ${ID_JWT}`, 'app origin keeps only its own storage credential')
  assert.equal(selectLoginWireTruthBearers(APP, new Map(), storage).primary, ID_JWT)
})

test('vault revokePersona fails closed synchronously in <1ms', () => {
  const runId = `run-${process.pid}-${Date.now()}`
  const epoch = personaRevocationEpoch(runId, 'persona-a')
  assert.equal(isPersonaRevoked(runId, 'persona-a', epoch), false)
  const started = performance.now()
  revokePersona(runId, 'persona-a')
  const revoked = isPersonaRevoked(runId, 'persona-a', epoch)
  const elapsed = performance.now() - started
  assert.equal(revoked, true)
  checkPerfBudget({ file: import.meta.filename, name: 'persona-revocation', ms: elapsed, budgetMs: 1 })
  assert.equal(isPersonaRevoked(runId, 'persona-b', personaRevocationEpoch(runId, 'persona-b')), false, 'other personas unaffected')
  assert.equal(isPersonaRevoked(`${runId}-other`, 'persona-a', 0), false, 'other runs unaffected')
  assert.equal(isPersonaRevoked(runId, 'persona-a', personaRevocationEpoch(runId, 'persona-a')), false, 'fresh epoch after revocation is valid')
  runAllRunDisposers(runId)
  assert.equal(personaRevocationEpoch(runId, 'persona-a'), 0, 'run cleanup drops the run epochs')
})
