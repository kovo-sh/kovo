/**
 * Browser session liveness across a same-document history update: an auth-provider handshake lands the verify
 * route as `/?handshake=…` (HTTP 200) and the app's JS strips the query with `history.replaceState`. The landing
 * document's status stays bound only on the same origin + pathname of an attested same document; a route change,
 * a new document, or a 401/403 landing still fails closed. Real-Chromium refresher legs live in
 * tests/ui/browser-liveness-history-update.test.ts.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { assertBrowserSessionLive } from '../src/server/boundary/auth/browser-session-auth-document.ts'
import { SessionLivenessError } from '../src/server/boundary/auth/session-liveness.ts'

const APP = 'https://app.example.test'
const AUTHED_BODY = '<html><body><main>Signed-in workspace</main></body></html>'

interface ProbeCase {
  pageUrl: string
  responseUrl: string
  status?: number
  isSameDocument?: () => boolean
  loginUrl?: string
}

async function probe(input: ProbeCase): Promise<SessionLivenessError | null> {
  try {
    await assertBrowserSessionLive({
      page: { url: () => input.pageUrl },
      navResponse: {
        url: () => input.responseUrl,
        status: () => input.status ?? 200,
        headers: () => ({ 'content-type': 'text/html' }),
        text: async () => AUTHED_BODY,
        request: () => ({ method: () => 'GET' }),
      },
      verifyPath: '/',
      // A history update moved the main frame after `goto`: the exact-URL navigation is no longer current.
      isNavigationCurrent: () => false,
      ...(input.isSameDocument ? { isSameDocument: input.isSameDocument } : {}),
      signature: { requestOrigin: APP, ...(input.loginUrl ? { loginUrl: input.loginUrl } : {}) },
    })
    return null
  } catch (err) {
    assert.ok(err instanceof SessionLivenessError, String(err))
    return err
  }
}

test('attested same document with only its query stripped keeps the landing 200', async () => {
  for (const responseUrl of [`${APP}/?handshake=abc`, `${APP}/?handshake=abc&state=xyz`]) {
    const refused = await probe({ pageUrl: `${APP}/`, responseUrl, isSameDocument: () => true })
    assert.equal(refused, null, responseUrl)
  }
})

test('query-stripped page without same-document attestation stays unbound', async () => {
  for (const isSameDocument of [undefined, () => false]) {
    const err = await probe({
      pageUrl: `${APP}/`,
      responseUrl: `${APP}/?handshake=abc`,
      ...(isSameDocument ? { isSameDocument } : {}),
    })
    assert.equal(err?.code, 'SESSION_INCONCLUSIVE')
    assert.equal(err?.evidence?.httpStatus, null)
  }
})

test('history update to another pathname or origin never inherits the landing status', async () => {
  const toSignIn = await probe({
    pageUrl: `${APP}/sign-in`,
    responseUrl: `${APP}/?handshake=abc`,
    isSameDocument: () => true,
    loginUrl: `${APP}/sign-in`,
  })
  assert.equal(toSignIn?.code, 'SESSION_DEAD')
  assert.equal(toSignIn?.evidence?.httpStatus, null)
  const offOrigin = await probe({
    pageUrl: 'https://accounts.example.test/',
    responseUrl: `${APP}/?handshake=abc`,
    isSameDocument: () => true,
  })
  assert.equal(offOrigin?.code, 'SESSION_INCONCLUSIVE')
  assert.equal(offOrigin?.evidence?.httpStatus, null)
})

test('a 401 or 403 landing keeps its exact status across the query strip and fails closed', async () => {
  for (const status of [401, 403]) {
    const err = await probe({
      pageUrl: `${APP}/`,
      responseUrl: `${APP}/?handshake=abc`,
      status,
      isSameDocument: () => true,
    })
    assert.ok(err, String(status))
    assert.notEqual(err.verdict.status, 'alive')
    assert.equal(err.evidence?.httpStatus, status)
  }
})
