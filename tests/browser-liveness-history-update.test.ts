/**
 * Browser session liveness across a same-document history update: an auth-provider handshake lands the verify
 * route as `/?handshake=…` (HTTP 200) and the app's JS strips the query with `history.replaceState`. The landing
 * document's status stays bound only on the same origin + pathname of an attested same document; a route change,
 * a new document, or a 401/403 landing still fails closed.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { assertBrowserSessionLive } from '../src/server/boundary/auth/browser-session-auth-document.ts'
import type { PlaywrightStorageState } from '../src/server/boundary/auth/browser-session-auth.ts'
import { SessionLivenessError } from '../src/server/boundary/auth/session-liveness.ts'
import { readBrowserSessionCredentialFile } from '../src/server/boundary/custody/vault.ts'
import { refreshBrowserSessionForTest } from './helpers/browser-session-test-factory.ts'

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

// --- Real Chromium over a loopback app (the refresher's own document tracking + replaceState semantics) ---

type Mode = 'handshake_ok' | 'redirect_sign_in' | 'replace_to_sign_in' | 'handshake_401'
const STALE = 'stale_session_fixture_value_0001'
const FRESH = 'fresh_session_fixture_value_0002'
const stripScript = (target: string) =>
  `<script>setTimeout(() => history.replaceState({}, '', ${JSON.stringify(target)}), 50)</script>`

async function loopbackApp(t: { after(fn: () => unknown): void }) {
  const state = { mode: 'handshake_ok' as Mode }
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://loopback.invalid')
    if (url.pathname === '/' && !url.searchParams.has('handshake')) {
      const location = state.mode === 'redirect_sign_in' ? '/sign-in' : '/idp-handshake'
      res.writeHead(307, { location }).end()
      return
    }
    if (url.pathname === '/idp-handshake') {
      res.writeHead(307, { location: '/?handshake=abc' }).end()
      return
    }
    if (url.pathname === '/sign-in') {
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end('<html><body><form><input type="password" name="password"></form></body></html>')
      return
    }
    const status = state.mode === 'handshake_401' ? 401 : 200
    const target = state.mode === 'replace_to_sign_in' ? '/sign-in' : '/'
    res.writeHead(status, {
      'content-type': 'text/html',
      'set-cookie': `app_session=${FRESH}; Path=/; HttpOnly; SameSite=Lax`,
    })
    res.end(`<html><body><main>Signed-in workspace</main>${stripScript(target)}</body></html>`)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => new Promise<void>(done => server.close(() => done())))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const dir = mkdtempSync(join(tmpdir(), 'kovo-liveness-history-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storageState: PlaywrightStorageState = {
    cookies: [
      {
        name: 'app_session',
        value: STALE,
        domain: '127.0.0.1',
        path: '/',
        expires: -1,
        httpOnly: true,
        secure: false,
        sameSite: 'Lax',
      },
    ],
    origins: [],
  }
  const refresh = (mode: Mode, bundlePath: string) => {
    state.mode = mode
    return refreshBrowserSessionForTest({
      storageState,
      targetOrigin: origin,
      verifyPath: '/',
      loginUrl: `${origin}/sign-in`,
      allowLocalLab: true,
      settleMs: 400,
      persistBundlePath: bundlePath,
    })
  }
  return { refresh, dir }
}

test('Chromium: handshake landing whose query is stripped by replaceState refreshes and persists the fresh cookie', async t => {
  const { refresh, dir } = await loopbackApp(t)
  const bundlePath = join(dir, 'handshake-ok.json')
  const refreshed = await refresh('handshake_ok', bundlePath)
  const fresh = refreshed.bundle.storageState.cookies.find(cookie => cookie.name === 'app_session')
  assert.equal(fresh?.value, FRESH)
  const persisted = readBrowserSessionCredentialFile(bundlePath)
  assert.ok(persisted.bundle.storageState.cookies.some(cookie => cookie.value === FRESH))
  assert.ok(!persisted.bundle.storageState.cookies.some(cookie => cookie.value === STALE))
})

test('Chromium: sign-in landings (redirect or replaceState) and a 401 handshake still fail closed', async t => {
  const { refresh, dir } = await loopbackApp(t)
  const cases: Array<[Mode, number | null]> = [
    ['redirect_sign_in', 200],
    ['replace_to_sign_in', null],
    ['handshake_401', 401],
  ]
  for (const [mode, httpStatus] of cases) {
    const bundlePath = join(dir, `${mode}.json`)
    await assert.rejects(refresh(mode, bundlePath), (err: unknown) => {
      assert.ok(err instanceof SessionLivenessError, `${mode}: ${String(err)}`)
      assert.equal(err.code, 'SESSION_DEAD', mode)
      assert.equal(err.evidence?.httpStatus, httpStatus, mode)
      return true
    })
    assert.equal(existsSync(bundlePath), false, mode)
  }
})
