import assert from 'node:assert/strict'
import { test } from 'node:test'
import { detectSessionExpiry } from '../src/server/boundary/auth/persona-auth.ts'
import {
  AUTH_DEAD_STATUSES,
  assertBrowserSessionLive,
  classifyLivenessProbe,
  fingerprintLivenessBody,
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
const anonymousFp = fingerprintLivenessBody(ANONYMOUS)
const SIGNATURE: AuthLivenessSignature = {
  verifyMethod: 'GET',
  verifyPath: VERIFY_PATH,
  requestOrigin: APP,
  expectedStatus: 200,
  anonymousStatus: 302,
  authenticatedBodyFp: fingerprintLivenessBody(AUTHENTICATED),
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
}

const redirections = [
  ['Devise', '/users/sign_in', true],
  ['Rails', '/session/new', true],
  ['Keycloak', `${IDP}/realms/demo/protocol/openid-connect/auth?client_id=qa`, true],
  ['XWiki', '/xwiki/bin/login/XWiki/XWikiLogin', true],
  ['NextAuth', '/api/auth/signin?callbackUrl=%2Fdashboard', true],
  ['Okta', `${IDP}/oauth2/default/v1/authorize?client_id=qa`, true],
  ['CDN', `${CDN}/exports/download`, false],
  ['CDN with login query', `${CDN}/exports/download?session_expired=true&next=/login`, false],
  ['CDN login assets', `${CDN}/assets/login/logo.svg`, false],
  ['S3', 'https://bucket.s3.amazonaws.com/archive?reauth=1', false],
  ['OAuth metadata', `${IDP}/oauth2/default/v1/keys`, false],
  ['non-HTTP location', 'javascript:/login', false],
] as const

for (const [name, location, dead] of redirections) {
  test(`session parity for ${name} redirect`, () => {
    checkParity({ status: 302, headers: { Location: [location] } }, dead ? 'login_redirect' : null)
  })
}

test('calibrated redirect requires the login origin and path', () => {
  const loginUrl = `${IDP}/resume`
  checkParity({ status: 302, location: `${loginUrl}?return=%2Fdashboard` }, 'login_redirect', {
    loginUrl,
  })
  checkParity({ status: 302, location: `${CDN}/resume` }, null, { loginUrl })
  checkParity({ status: 302, location: `${IDP}/resume-backup` }, null, { loginUrl })
  checkParity({ status: 302, location: `${CDN}/exports/file` }, null, { loginUrl: CDN })
  checkParity({ status: 200, finalUrl: `${IDP}${VERIFY_PATH}` }, 'login_redirect', {
    loginUrl: `${IDP}${VERIFY_PATH}`,
  })
  checkParity({ status: 200, finalUrl: `${CDN}${VERIFY_PATH}`, renderedBody: ANONYMOUS }, null, {
    loginUrl,
  })
  checkParity({ status: 200, finalUrl: `${APP}${VERIFY_PATH}?reauth=1` }, 'login_redirect')
  checkParity({ status: 200, finalUrl: `${APP}${VERIFY_PATH}?reauth=1` }, null, {
    verifyPath: `${VERIFY_PATH}?reauth=1`,
  })
})

test('browser navigation attributes the final status to the redirect destination', async () => {
  const initialRequest = { url: () => `${APP}${VERIFY_PATH}` }
  const cdnUrl = `${CDN}${VERIFY_PATH}?reauth=1`
  await assert.rejects(
    assertBrowserSessionLive({
      page: { url: () => cdnUrl },
      navResponse: {
        status: () => 401,
        request: () => ({ url: () => cdnUrl, redirectedFrom: () => initialRequest }),
      },
      verifyPath: VERIFY_PATH,
    }),
    (error: unknown) =>
      error instanceof SessionLivenessError && error.code === 'SESSION_INCONCLUSIVE',
  )
  checkParity({ status: 401, finalUrl: cdnUrl }, null)
})

test('session parity for explicit HTTP challenges and a calibrated 403 differential', () => {
  assert.deepEqual([...AUTH_DEAD_STATUSES], [401, 407, 419, 440])
  for (const [status, reason] of [
    [401, 'http_401'],
    [407, 'http_407'],
    [419, 'http_419'],
    [440, 'http_440'],
  ] as const) {
    checkParity({ status }, reason)
  }
  checkParity({ status: 403 }, null)
  checkParity({ status: 403 }, 'http_403_session_expired', { anonymousStatus: 403 })
  checkParity({ status: 403 }, null, { expectedStatus: 403, anonymousStatus: 403 })
  checkParity(
    { status: 403, headers: { 'WWW-Authenticate': 'Bearer error="invalid_token"' } },
    'http_403_session_expired',
  )
  checkParity({ status: 403, body: '{"message":"session expired"}' }, null)
})

test('session parity for anonymous shells distinct from authenticated and catch-all responses', () => {
  checkParity({ status: 200, body: AUTHENTICATED }, null)
  checkParity({ status: 200, body: ANONYMOUS }, 'spa_login_shell')
  checkParity({ status: 200, body: ANONYMOUS }, null, { authenticatedBodyFp: anonymousFp })
  checkParity({ status: 200, body: ANONYMOUS }, null, { spaCatchallFp: anonymousFp })
  checkParity({ status: 200, body: ANONYMOUS }, null, { verifyPath: '/users/sign_in' })
})
