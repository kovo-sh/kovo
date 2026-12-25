import assert from 'node:assert/strict'
import { test } from 'node:test'
import { assertBrowserSessionLive } from '../src/server/boundary/auth/browser-session-auth-document.ts'
import {
  PERSONA_SESSION_KEEPER_LIMITS,
  SESSION_LIVENESS_BUDGET,
} from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import {
  classifyLivenessProbe,
  detectSessionExpiry,
  fingerprintLoginShell,
  PersonaSessionKeeper,
  SessionLivenessError,
  type AuthLivenessSignature,
  type LivenessProbeResult,
  type SessionExpiryReason,
} from '../src/server/boundary/auth/session-liveness.ts'

const APP = 'https://app.example.test'
const IDP = 'https://identity.example.test'
const CDN = 'https://assets.example.test'
const VERIFY_PATH = '/dashboard'
const AUTHENTICATED = '<html><main data-view="dashboard">Welcome</main></html>'
const ANONYMOUS = '<html><main data-view="signin">Welcome</main></html>'
const anonymousFp = fingerprintLoginShell(ANONYMOUS)!
const SIGNATURE: AuthLivenessSignature = {
  verifyMethod: 'GET',
  verifyPath: VERIFY_PATH,
  requestOrigin: APP,
  expectedStatus: 200,
  anonymousStatus: 302,
  authenticatedBodyFp: fingerprintLoginShell(AUTHENTICATED)!,
  loginShellFp: anonymousFp,
}

type Observation = LivenessProbeResult & { status: number }

function checkParity(
  observation: Observation,
  expected: SessionExpiryReason | null,
  calibration: Partial<AuthLivenessSignature> = {},
): void {
  const signature = { ...SIGNATURE, ...calibration }
  const expiry = detectSessionExpiry({
    ...observation,
    ...signature,
    request: { method: signature.verifyMethod, pathAndQuery: signature.verifyPath },
  })
  const liveness = classifyLivenessProbe(observation, signature)
  assert.equal(expiry.reason, expected)
  assert.equal(expiry.expired, expected !== null)
  assert.equal(liveness.status === 'dead', expiry.expired)
  assert.equal(liveness.status === 'inconclusive', expiry.inconclusive !== undefined)
}

test('login redirects require the configured origin, exact path and configured query values', () => {
  const loginUrl = `${IDP}/resume?flow=login`
  checkParity({ status: 302, location: `${loginUrl}&return=%2Fdashboard` }, 'login_redirect', {
    loginUrl,
  })
  checkParity({ status: 302, location: `${CDN}/resume?flow=login` }, null, { loginUrl })
  checkParity({ status: 302, location: `${IDP}/resume/extra?flow=login` }, null, { loginUrl })
  checkParity({ status: 302, location: `${IDP}/resume?flow=other` }, null, { loginUrl })
  checkParity({ status: 200, finalUrl: loginUrl }, 'login_redirect', { loginUrl })
  checkParity({ status: 200, finalUrl: `${CDN}${VERIFY_PATH}`, body: ANONYMOUS }, null, {
    loginUrl,
  })

  for (const location of [
    '/authorize',
    '/auth',
    '/xwapp/bin/login/Xwapp/XwappLogin',
    '/exports?expired=true',
    'javascript:/login',
  ]) {
    checkParity({ status: 302, headers: { Location: [location] } }, null, { loginUrl })
  }
  checkParity({ status: 200, finalUrl: `${APP}${VERIFY_PATH}?reauth=1` }, null)
  checkParity({ status: 200, finalUrl: `${APP}/#/settings` }, null, { loginUrl: `${APP}/#/login` })
})

test('browser navigation does not attribute a cross-origin HTTP status to the verification origin', async () => {
  const cdnUrl = `${CDN}${VERIFY_PATH}`
  for (const status of [200, 401]) {
    await assert.rejects(
      assertBrowserSessionLive({
        page: { url: () => cdnUrl },
        navResponse: { url: () => cdnUrl, status: () => status },
        verifyPath: VERIFY_PATH,
        signature: { requestOrigin: APP },
      }),
      (error: unknown) =>
        error instanceof SessionLivenessError && error.code === 'SESSION_INCONCLUSIVE',
    )
    checkParity({ status, finalUrl: cdnUrl }, null)
  }
})

test('broker preserves the RPC login target and browser reports a typed refusal', async () => {
  const headers = { 'x-action-redirect': '../resume;push' }
  const path = '/account/dashboard'
  const loginUrl = `${APP}/resume`
  const request = { method: 'GET', pathAndQuery: path }
  const verdict = detectSessionExpiry({
    status: 200,
    headers,
    request,
    requestOrigin: APP,
    loginUrl,
  })
  assert.deepEqual(verdict, {
    expired: true,
    reason: 'rpc_login_redirect',
    redirectTarget: loginUrl,
  })
  await assert.rejects(
    assertBrowserSessionLive({
      page: { url: () => `${APP}${path}` },
      navResponse: { url: () => `${APP}${path}`, status: () => 200, headers: () => headers },
      verifyPath: path,
      signature: { requestOrigin: APP, loginUrl },
    }),
    (error: unknown) =>
      error instanceof SessionLivenessError &&
      error.verdict.status === 'dead' &&
      error.verdict.reason === 'redirect_login',
  )
})

test('session parity for explicit statuses and a calibrated 403 differential', () => {
  for (const [status, reason] of [
    [401, 'http_401'],
    [419, 'http_419'],
    [440, 'http_440'],
  ] as const) {
    checkParity({ status }, reason)
  }
  for (const status of [403, 407, 423]) checkParity({ status }, null)
  checkParity({ status: 403 }, 'http_403_session_expired', { anonymousStatus: 403 })
  checkParity({ status: 403 }, null, { expectedStatus: 403, anonymousStatus: 403 })
  checkParity({ status: 403, body: '{"message":"session expired"}' }, null)
})

test('only a Bearer invalid_token challenge can establish 403 token expiry', () => {
  const classify = (header: string | string[]) =>
    detectSessionExpiry({ status: 403, headers: { 'WWW-Authenticate': header } })
  assert.equal(classify('Basic realm="resource, error=invalid_token"').expired, false)
  assert.equal(
    classify('Basic realm="a \\"quoted\\" realm", error="invalid_token", Bearer realm="api"')
      .expired,
    false,
  )
  assert.equal(classify('Bearer error_description="token revoked"').expired, false)
  assert.equal(classify('Bearer error="invalid_token", error="insufficient_scope"').expired, false)
  assert.equal(
    classify(['Basic realm="api, public"', 'Bearer realm="api", error="invalid_token"']).reason,
    'http_403_session_expired',
  )
  for (const error of ['session_revoked', 'token_revoked', 'insufficient_scope'])
    assert.equal(classify(`Bearer error="${error}"`).expired, false, error)
  for (const error of ['invalid_token', 'session_expired', 'token_expired', 'jwt_expired'])
    checkParity({ status: 403, body: JSON.stringify({ error }) }, null)
})

test('route words and uncalibrated password forms provide no auth verdict', () => {
  checkParity({ status: 401, finalUrl: `${APP}/challenge` }, 'http_401')
  const settings = '<html><main>Sign in help<form><input type="password"></form></main></html>'
  checkParity({ status: 200, body: settings }, null, {
    verifyPath: '/v2/settings',
    loginShellFp: undefined,
  })
  checkParity({ status: 200, body: settings }, null, { loginShellFp: undefined })
})

test('anonymous shells must differ from authenticated and catch-all responses', () => {
  checkParity({ status: 200, body: AUTHENTICATED }, null)
  checkParity({ status: 200, body: ANONYMOUS }, 'spa_login_shell')
  checkParity({ status: 200, body: ANONYMOUS }, null, { authenticatedBodyFp: anonymousFp })
  checkParity({ status: 200, body: ANONYMOUS }, null, { spaCatchallFp: anonymousFp })
  // A verify path that IS the login page can never establish liveness (it renders 2xx for a dead session).
  assert.deepEqual(
    classifyLivenessProbe(
      { status: 200, body: ANONYMOUS },
      { ...SIGNATURE, verifyPath: '/resume', loginUrl: `${APP}/resume` },
    ),
    { status: 'inconclusive', reason: 'incomplete_evidence' },
  )
})

test('successful application payloads do not supply typed auth denials', () => {
  for (const body of [
    JSON.stringify({ code: 'mfa_required' }),
    JSON.stringify({ ok: false, code: 'captcha_required', data: { count: 1 } }),
    JSON.stringify({ error: { code: 'UNAUTHORIZED' } }),
    JSON.stringify({
      errors: [{ message: 'Missing session', extensions: { code: 'UNAUTHENTICATED' } }],
    }),
  ]) {
    const request = { method: 'GET', pathAndQuery: VERIFY_PATH }
    const probe = { status: 200, body, request }
    assert.deepEqual(classifyLivenessProbe(probe, SIGNATURE), { status: 'alive' })
    assert.deepEqual(detectSessionExpiry({ ...probe, ...SIGNATURE }), {
      expired: false,
      reason: null,
    })
  }
})

test('browser and broker reject incomplete evidence and a changed calibrated status', () => {
  for (const [observation, reason] of [
    [{ status: 204 }, 'unexpected_status'],
    [{ status: 200, body: ANONYMOUS, bodyIncomplete: true }, 'incomplete_evidence'],
    [
      { status: 200, body: ANONYMOUS.padEnd(SESSION_LIVENESS_BUDGET.maxBodyChars + 1) },
      'incomplete_evidence',
    ],
  ] as const) {
    assert.deepEqual(classifyLivenessProbe(observation, SIGNATURE), {
      status: 'inconclusive',
      reason,
    })
    assert.equal(detectSessionExpiry({ ...observation, ...SIGNATURE }).inconclusive, reason)
  }
})

test('template budget pressure keeps previously admitted refresh evidence', () => {
  const keeper = new PersonaSessionKeeper()
  assert.equal(keeper.noteSuccess('run\0member', '/known'), true)
  for (let i = 1; i < PERSONA_SESSION_KEEPER_LIMITS.maxTemplates; i += 1) {
    assert.equal(keeper.noteSuccess('run\0member', `/route-${i}`), true)
  }
  assert.equal(keeper.noteSuccess('run\0member', '/overflow'), false)
  assert.equal(keeper.stats().omittedTemplates, 1)
  assert.equal(keeper.gate('run\0member', '/known', 'soft200').reason, 'known_good_template')
  keeper.disposeRun('run')
  assert.equal(keeper.noteSuccess('next\0member', '/overflow'), true)
})
