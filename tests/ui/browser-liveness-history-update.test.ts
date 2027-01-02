/**
 * UI tier (real Chromium): the unattended browser-session refresher over a loopback app whose auth handshake lands
 * the verify route as `/?handshake=…` (307 IdP hop -> HTTP 200) and strips the query with `history.replaceState`.
 * The refresh must succeed and persist the fresh cookie; a `/sign-in` redirect, a `replaceState` to `/sign-in`, or
 * a 401 handshake landing must still fail closed without persisting. Probe-level pins live in
 * tests/browser-liveness-history-update.test.ts.
 */
import assert from 'node:assert/strict'
import { playwrightStorageStateOf } from '../../src/server/boundary/custody/session-snapshot-codec.ts'
import {
  assertCaptureNotRefreshed,
  writeCaptureCredential,
} from '../helpers/persona-capture-file.ts'
import { once } from 'node:events'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { PlaywrightStorageState } from '../../src/server/boundary/auth/browser-session-auth.ts'
import { readPersonaCapture } from '../../src/server/boundary/custody/vault.ts'
import { refreshBrowserSessionForTest } from '../helpers/browser-session-test-factory.ts'
import { SignInFailed } from '../helpers/sign-in-result.ts'
import { assertLayoutGates } from './_gates.ts'

async function chromiumMissing(): Promise<string | null> {
  const executable = (await import('playwright-core')).chromium.executablePath()
  return existsSync(executable) ? null : `Playwright chromium not installed at ${executable}`
}

type Mode = 'handshake_ok' | 'redirect_sign_in' | 'replace_to_sign_in' | 'handshake_401'
const STALE = 'stale_session_fixture_value_0001'
const FRESH = 'fresh_session_fixture_value_0002'
const stripScript = (target: string) =>
  `<script>setTimeout(() => history.replaceState({}, '', ${JSON.stringify(target)}), 50)</script>`

async function loopbackApp(t: { after(fn: () => unknown): void }) {
  const state = { mode: 'handshake_ok' as Mode }
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://loopback.invalid')
    if (url.pathname === '/' && (req.headers.cookie ?? '').includes(`app_session=${FRESH}`)) {
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end('<html><body><main>Signed-in workspace</main></body></html>')
      return
    }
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
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(done => server.close(() => done()))
  })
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
    writeCaptureCredential(bundlePath, storageState, origin)
    return refreshBrowserSessionForTest({
      storageState,
      targetOrigin: origin,
      verifyPath: '/',
      loginUrl: `${origin}/sign-in`,
      allowLocalLab: true,
      settleMs: 400,
      persistCredentialPath: bundlePath,
    })
  }
  return { refresh, dir, origin, storageState }
}

test('Chromium: handshake landing whose query is stripped by replaceState refreshes and persists the fresh cookie', async t => {
  const missing = await chromiumMissing()
  if (missing) return t.skip(missing)
  const { refresh, dir, origin } = await loopbackApp(t)
  const bundlePath = join(dir, 'handshake-ok.json')
  const refreshed = await refresh('handshake_ok', bundlePath)
  const fresh = refreshed.capture.cookies.find(cookie => cookie.name === 'app_session')
  assert.equal(fresh?.value, FRESH)
  const persisted = readPersonaCapture(bundlePath)
  assert.ok(persisted.capture.cookies.some(cookie => cookie.value === FRESH))
  assert.ok(!persisted.capture.cookies.some(cookie => cookie.value === STALE))

  // Page checkpoint: the persisted fresh session opens the signed-in workspace directly.
  const browser = await (await import('playwright-core')).chromium.launch()
  t.after(() => browser.close())
  const context = await browser.newContext({
    storageState: playwrightStorageStateOf(persisted.capture),
  })
  const page = await context.newPage()
  const landing = await page.goto(`${origin}/`)
  assert.equal(landing?.status(), 200)
  assert.equal(new URL(page.url()).pathname, '/')
  assert.equal(await page.locator('main').textContent(), 'Signed-in workspace')
  await assertLayoutGates(page, { label: 'refreshed session landing' })
})

test('Chromium: sign-in landings (redirect or replaceState) and a 401 handshake still fail closed', async t => {
  const missing = await chromiumMissing()
  if (missing) return t.skip(missing)
  const { refresh, dir, origin, storageState } = await loopbackApp(t)
  const cases: Array<[Mode, number | null]> = [
    ['redirect_sign_in', 200],
    ['replace_to_sign_in', null],
    ['handshake_401', 401],
  ]
  for (const [mode, httpStatus] of cases) {
    const bundlePath = join(dir, `${mode}.json`)
    await assert.rejects(refresh(mode, bundlePath), (err: unknown) => {
      assert.ok(err instanceof SignInFailed, `${mode}: ${String(err)}`)
      assert.ok(err.failure.kind === 'session_ended', `${mode}: ${err.failure.kind}`)
      assert.equal(err.failure.evidence.httpStatus, httpStatus, mode)
      return true
    })
    assertCaptureNotRefreshed(bundlePath, storageState, origin, mode)
  }
})
