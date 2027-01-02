/**
 * UI tier (real Chromium): the unattended browser-session refresher (`refreshBrowserSession` -> session liveness)
 * against synthetic loopback replicas of four production auth-provider session patterns, plus fail-closed
 * negative controls. Every replica is a generic HTTP flow on 127.0.0.1 (no provider SDK, no network):
 *
 *  1. Short-TTL handshake: stale `__session` -> 307 cross-origin IdP handshake -> 307 `/?__handshake=…` (200, fresh
 *     cookie) whose page strips the query with `history.replaceState`.
 *  2. OIDC PKCE silent auth: `/dashboard` -> 302 IdP `/authorize?prompt=none` -> 302 `/callback?code&state` (rotated
 *     session cookie) -> 302 `/dashboard` (200).
 *  3. JWT refresh-token rotation: `/app` shell POSTs `/auth/v1/token?grant_type=refresh_token`, rotating the access
 *     cookie + localStorage token, then calls the API with the rotated bearer.
 *  4. Cookie + CSRF SPA route: `/workspace` (CSRF cookie) whose hydration rewrites query/hash via the History API and
 *     replays the CSRF header on a server-action POST.
 *  5. Negative controls: `/sign-in` landings (302, `location.assign`, `replaceState`), same-document rewrites onto a
 *     query/hash login URL, 401/403 handshake landings rewritten to `/`, and cross-origin redirects to an external login
 *     host (allowlisted IdP or off-scope) all refuse and never persist a bundle.
 * Probe-level history-update pins live in tests/browser-liveness-history-update.test.ts.
 */
import assert from 'node:assert/strict'
import { playwrightStorageStateOf } from '../../src/server/boundary/custody/session-snapshot-codec.ts'
import {
  assertCaptureNotRefreshed,
  writeCaptureCredential,
} from '../helpers/persona-capture-file.ts'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { PlaywrightStorageState } from '../../src/server/boundary/auth/browser-session-auth.ts'
import type { RefreshedBrowserSession } from '../../src/server/boundary/auth/browser-session-auth-types.ts'
import { readPersonaCapture } from '../../src/server/boundary/custody/vault.ts'
import {
  refreshBrowserSessionForTest,
  type TestRefreshBrowserSessionOptions,
} from '../helpers/browser-session-test-factory.ts'
import { listenDisposable } from '../helpers/disposable.ts'
import { SignInFailed } from '../helpers/sign-in-result.ts'
import { assertLayoutGates } from './_gates.ts'

const chromiumPath = (await import('playwright-core')).chromium.executablePath()
const SKIP = existsSync(chromiumPath)
  ? false
  : `Playwright chromium not installed at ${chromiumPath}`

type Handler = (req: IncomingMessage, res: ServerResponse, url: URL) => unknown
const SETTLE_MS = 400

async function serve(t: TestContext, handler: Handler): Promise<string> {
  const listener = await listenDisposable(t, (req, res) => {
    void Promise.resolve(
      handler(req, res, new URL(req.url ?? '/', 'http://loopback.invalid')),
    ).catch((err: unknown) => res.writeHead(500).end(String(err)))
  })
  return listener.origin
}

function workdir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-idp-matrix-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function cookieValue(req: IncomingMessage, name: string): string | undefined {
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const [key, ...rest] = part.trim().split('=')
    if (key === name) return rest.join('=')
  }
  return undefined
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(chunk as Buffer)
  return Buffer.concat(chunks).toString('utf8')
}

function html(
  res: ServerResponse,
  status: number,
  body: string,
  headers: Record<string, string> = {},
): void {
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
  res.end(`<!doctype html><html><head><title>app</title></head><body>${body}</body></html>`)
}

const SIGN_IN_FORM =
  '<main><h1>Sign in</h1><form method="post"><input name="email"><input type="password" name="password">' +
  '<button>Continue</button></form></main>'
const signInPage = (res: ServerResponse) => html(res, 200, SIGN_IN_FORM)
const redirect = (res: ServerResponse, status: number, location: string) =>
  res.writeHead(status, { location }).end()

function jwt(claims: Record<string, unknown>): string {
  const part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${part({ alg: 'HS256', typ: 'JWT' })}.${part(claims)}.${Buffer.from('loopback-signature').toString('base64url')}`
}

function cookie(
  name: string,
  value: string,
  httpOnly = true,
): PlaywrightStorageState['cookies'][number] {
  return {
    name,
    value,
    domain: '127.0.0.1',
    path: '/',
    expires: -1,
    httpOnly,
    secure: false,
    sameSite: 'Lax',
  }
}

function refresh(
  origin: string,
  verifyPath: string,
  storageState: PlaywrightStorageState,
  persistCredentialPath: string,
  extra: Partial<TestRefreshBrowserSessionOptions> = {},
): Promise<RefreshedBrowserSession> {
  writeCaptureCredential(persistCredentialPath, storageState, origin)
  return refreshBrowserSessionForTest({
    storageState,
    targetOrigin: origin,
    verifyPath,
    loginUrl: `${origin}/sign-in`,
    allowLocalLab: true,
    settleMs: SETTLE_MS,
    persistCredentialPath,
    ...extra,
  })
}

const cookieOf = (refreshed: RefreshedBrowserSession, name: string) =>
  refreshed.capture.cookies.find(entry => entry.name === name)?.value

/** Page checkpoint: the persisted refreshed bundle alone opens the signed-in route in a fresh Chromium context. */
async function assertPersistedSessionOpens(
  t: TestContext,
  bundlePath: string,
  url: string,
  expectedMain: string,
): Promise<void> {
  const persisted = readPersonaCapture(bundlePath)
  const browser = await (await import('playwright-core')).chromium.launch()
  t.after(() => browser.close())
  const context = await browser.newContext({
    storageState: playwrightStorageStateOf(persisted.capture),
  })
  const page = await context.newPage()
  const landing = await page.goto(url)
  assert.equal(landing?.status(), 200)
  assert.equal(new URL(page.url()).pathname, new URL(url).pathname)
  await page.locator('main', { hasText: expectedMain }).waitFor({ timeout: 5_000 })
  await assertLayoutGates(page, { label: `persisted session ${new URL(url).pathname}` })
}

describe(
  'auth-provider loopback matrix (real Chromium refresher)',
  { concurrency: 4, skip: SKIP },
  () => {
    it('short-TTL cross-origin handshake whose landing strips `__handshake` via replaceState refreshes and persists', async t => {
      const STALE = 'sess_stale_handshake_0001'
      const FRESH = 'sess_fresh_handshake_0002'
      const seen = { handshakes: 0, landings: 0 }
      let appOrigin = ''
      const idpOrigin = await serve(t, (req, res, url) => {
        if (url.pathname !== '/v1/client/handshake') return void res.writeHead(404).end()
        const back = url.searchParams.get('redirect_url') ?? ''
        if (
          cookieValue(req, '__client') !== 'client_live_0003' ||
          !back.startsWith(`${appOrigin}/`)
        ) {
          return redirect(res, 307, `${appOrigin}/sign-in`)
        }
        seen.handshakes += 1
        redirect(res, 307, `${appOrigin}/?__handshake=hs_token_0004`)
      })
      appOrigin = await serve(t, (req, res, url) => {
        if (url.pathname === '/sign-in') return signInPage(res)
        if (url.pathname !== '/') return void res.writeHead(404).end()
        if (url.searchParams.get('__handshake') === 'hs_token_0004') {
          seen.landings += 1
          return html(
            res,
            200,
            "<main>Signed-in workspace</main><script>window.history.replaceState({}, '', '/')</script>",
            { 'set-cookie': `__session=${FRESH}; Path=/; HttpOnly; SameSite=Lax` },
          )
        }
        if (cookieValue(req, '__session') === FRESH)
          return html(res, 200, '<main>Signed-in workspace</main>')
        redirect(
          res,
          307,
          `${idpOrigin}/v1/client/handshake?redirect_url=${encodeURIComponent(`${appOrigin}/`)}`,
        )
      })
      const bundlePath = join(workdir(t), 'handshake.json')
      const storageState = {
        cookies: [cookie('__session', STALE), cookie('__client', 'client_live_0003')],
        origins: [],
      }
      const refreshed = await refresh(appOrigin, '/', storageState, bundlePath, {
        idpOrigins: [idpOrigin],
      })
      assert.deepEqual(seen, { handshakes: 1, landings: 1 })
      assert.equal(cookieOf(refreshed, '__session'), FRESH)
      const persisted = readPersonaCapture(bundlePath).capture.cookies
      assert.ok(persisted.some(entry => entry.name === '__session' && entry.value === FRESH))
      assert.ok(!persisted.some(entry => entry.value === STALE))
      await assertPersistedSessionOpens(t, bundlePath, `${appOrigin}/`, 'Signed-in workspace')
    })

    it('OIDC PKCE silent authorize -> callback -> dashboard rotates and persists the session cookie', async t => {
      const STALE = 'app_session_stale_0011'
      const ROTATED = 'app_session_rotated_0012'
      const seen = { authorize: 0, callback: 0 }
      let appOrigin = ''
      const idpOrigin = await serve(t, (req, res, url) => {
        if (url.pathname !== '/authorize') return void res.writeHead(404).end()
        const redirectUri = url.searchParams.get('redirect_uri') ?? ''
        const pkce = url.searchParams.get('code_challenge_method') === 'S256'
        if (
          cookieValue(req, 'idp_sso') !== 'sso_live_0013' ||
          redirectUri !== `${appOrigin}/callback` ||
          !pkce
        ) {
          return redirect(
            res,
            302,
            `${redirectUri}?error=login_required&state=${url.searchParams.get('state')}`,
          )
        }
        seen.authorize += 1
        redirect(res, 302, `${redirectUri}?code=code_0014&state=${url.searchParams.get('state')}`)
      })
      appOrigin = await serve(t, (req, res, url) => {
        if (url.pathname === '/sign-in') return signInPage(res)
        if (url.pathname === '/callback') {
          if (
            url.searchParams.get('code') !== 'code_0014' ||
            url.searchParams.get('state') !== 'state_0015'
          ) {
            return redirect(res, 302, '/sign-in')
          }
          seen.callback += 1
          res.writeHead(302, {
            location: '/dashboard',
            'set-cookie': `app_session=${ROTATED}; Path=/; HttpOnly; SameSite=Lax`,
          })
          return void res.end()
        }
        if (url.pathname !== '/dashboard') return void res.writeHead(404).end()
        if (cookieValue(req, 'app_session') === ROTATED)
          return html(res, 200, '<main>Dashboard overview</main>')
        const query = new URLSearchParams({
          response_type: 'code',
          client_id: 'loopback-client',
          redirect_uri: `${appOrigin}/callback`,
          scope: 'openid profile',
          state: 'state_0015',
          code_challenge: 'pkce_challenge_0016',
          code_challenge_method: 'S256',
          prompt: 'none',
        })
        redirect(res, 302, `${idpOrigin}/authorize?${query}`)
      })
      const bundlePath = join(workdir(t), 'oidc.json')
      const storageState = {
        cookies: [cookie('app_session', STALE), cookie('idp_sso', 'sso_live_0013')],
        origins: [],
      }
      const refreshed = await refresh(appOrigin, '/dashboard', storageState, bundlePath, {
        idpOrigins: [idpOrigin],
      })
      assert.deepEqual(seen, { authorize: 1, callback: 1 })
      assert.equal(cookieOf(refreshed, 'app_session'), ROTATED)
      const persisted = readPersonaCapture(bundlePath).capture.cookies
      assert.ok(persisted.some(entry => entry.name === 'app_session' && entry.value === ROTATED))
      assert.ok(!persisted.some(entry => entry.value === STALE))
      await assertPersistedSessionOpens(
        t,
        bundlePath,
        `${appOrigin}/dashboard`,
        'Dashboard overview',
      )
    })

    it('JWT refresh-token rotation in the app shell captures the rotated bearer, cookie, and storage token', async t => {
      const nowSec = Math.floor(Date.now() / 1000)
      const expiredAccess = jwt({ sub: 'user-1', iat: nowSec - 7200, exp: nowSec - 3600 })
      const rotatedAccess = jwt({ sub: 'user-1', iat: nowSec, exp: nowSec + 3600 })
      const STORAGE_KEY = 'sb-loopback-auth-token'
      const tokens = { refresh: 'rt_live_0021', rotations: 0, apiBearer: '' }
      const origin = await serve(t, async (req, res, url) => {
        if (url.pathname === '/sign-in') return signInPage(res)
        if (url.pathname === '/auth/v1/token' && req.method === 'POST') {
          const body = JSON.parse(await readBody(req)) as { refresh_token?: string }
          if (
            url.searchParams.get('grant_type') !== 'refresh_token' ||
            body.refresh_token !== tokens.refresh
          ) {
            res.writeHead(400, { 'content-type': 'application/json' })
            return void res.end(JSON.stringify({ error: 'invalid_grant' }))
          }
          tokens.rotations += 1
          tokens.refresh = `rt_rotated_${String(tokens.rotations).padStart(4, '0')}`
          res.writeHead(200, {
            'content-type': 'application/json',
            'set-cookie': `sb-access-token=${rotatedAccess}; Path=/; SameSite=Lax`,
          })
          return void res.end(
            JSON.stringify({
              access_token: rotatedAccess,
              refresh_token: tokens.refresh,
              expires_in: 3600,
            }),
          )
        }
        if (url.pathname === '/rest/v1/projects') {
          tokens.apiBearer = req.headers.authorization ?? ''
          res.writeHead(200, { 'content-type': 'application/json' })
          return void res.end('[]')
        }
        if (url.pathname !== '/app') return void res.writeHead(404).end()
        html(
          res,
          200,
          `<main>Project console</main><script>
          const stored = JSON.parse(localStorage.getItem(${JSON.stringify(STORAGE_KEY)}) || '{}')
          fetch('/auth/v1/token?grant_type=refresh_token', {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ refresh_token: stored.refresh_token }),
          })
            .then(r => r.json())
            .then(session => {
              localStorage.setItem(${JSON.stringify(STORAGE_KEY)}, JSON.stringify(session))
              return fetch('/rest/v1/projects', { headers: { Authorization: 'Bearer ' + session.access_token } })
            })
        </script>`,
        )
      })
      const bundlePath = join(workdir(t), 'jwt-rotation.json')
      const storageState: PlaywrightStorageState = {
        cookies: [cookie('sb-access-token', expiredAccess, false)],
        origins: [
          {
            origin,
            localStorage: [
              {
                name: STORAGE_KEY,
                value: JSON.stringify({
                  access_token: expiredAccess,
                  refresh_token: 'rt_live_0021',
                }),
              },
            ],
          },
        ],
      }
      // The operator's login capture attested the token endpoint as the credential minter: the unattended refresher
      // replays exactly that mutation tuple (an unattested POST is blocked; see the CSRF SPA case).
      const custodyManifest = {
        v: 1 as const,
        capturedAt: Date.now(),
        refreshTuples: [{ origin, method: 'POST', path: '/auth/v1/token' }],
        loginEntryRoutes: [],
        sessionEndRoutes: [],
        truncated: false,
      }
      const refreshed = await refresh(origin, '/app', storageState, bundlePath, { custodyManifest })
      assert.equal(tokens.rotations, 1)
      assert.equal(tokens.apiBearer, `Bearer ${rotatedAccess}`)
      assert.equal(refreshed.observedHeaders.Authorization, `Bearer ${rotatedAccess}`)
      assert.equal(cookieOf(refreshed, 'sb-access-token'), rotatedAccess)
      const stored = refreshed.capture.origins[origin]?.localStorage[STORAGE_KEY]
      assert.deepEqual(JSON.parse(stored ?? '{}'), {
        access_token: rotatedAccess,
        refresh_token: 'rt_rotated_0001',
        expires_in: 3600,
      })
      assert.equal(
        refreshed.capture.custodyManifest?.expRefresh?.expiresAtMs,
        (nowSec + 3600) * 1000,
      )
      const persisted = readPersonaCapture(bundlePath).capture
      assert.ok(!JSON.stringify(persisted).includes(expiredAccess))
      await assertPersistedSessionOpens(t, bundlePath, `${origin}/app`, 'Project console')
    })

    it('cookie + CSRF SPA route whose hydration rewrites query and hash stays alive (no false navigation refusal)', async t => {
      const SESSION = 'next_session_live_0031'
      const CSRF = 'csrf_token_0032'
      const seen = { actions: 0, csrfReads: 0 }
      const origin = await serve(t, async (req, res, url) => {
        if (url.pathname === '/sign-in') return signInPage(res)
        if (url.pathname !== '/workspace') return void res.writeHead(404).end()
        if (cookieValue(req, 'session-token') !== SESSION) return redirect(res, 307, '/sign-in')
        if (url.searchParams.get('_rsc') === 'prefetch') {
          if (req.headers['x-csrf-token'] === CSRF) seen.csrfReads += 1
          res.writeHead(200, { 'content-type': 'text/x-component' })
          return void res.end('0:{}')
        }
        if (req.method === 'POST') {
          await readBody(req)
          const ok =
            req.headers['next-action'] === 'action_0033' && req.headers['x-csrf-token'] === CSRF
          if (ok) seen.actions += 1
          res.writeHead(ok ? 200 : 403, { 'content-type': 'text/x-component' })
          return void res.end(ok ? '0:{"ok":true}' : '')
        }
        html(
          res,
          200,
          `<main><h1>Workspace</h1><section id="section">Overview</section></main><script>
          history.replaceState(null, '', '/workspace?tab=overview')
          location.hash = 'section'
          history.replaceState(null, '', '/workspace#section')
          history.replaceState(null, '', '/workspace?tab=overview#section')
          const csrf = document.cookie.split('; ').find(c => c.startsWith('csrf_token=')).split('=')[1]
          fetch('/workspace?_rsc=prefetch', { headers: { 'x-csrf-token': csrf } })
          fetch('/workspace', { method: 'POST', headers: { 'Next-Action': 'action_0033', 'x-csrf-token': csrf }, body: '[]' })
        </script>`,
          { 'set-cookie': `csrf_token=${CSRF}; Path=/; SameSite=Strict` },
        )
      })
      const bundlePath = join(workdir(t), 'csrf-spa.json')
      const storageState = { cookies: [cookie('session-token', SESSION)], origins: [] }
      const refreshed = await refresh(origin, '/workspace', storageState, bundlePath)
      assert.equal(seen.csrfReads, 1)
      // The unattested server-action mutation is never replayed by the unattended refresher.
      assert.equal(seen.actions, 0)
      assert.equal(refreshed.observedHeaders['x-csrf-token'], CSRF)
      assert.equal(cookieOf(refreshed, 'csrf_token'), CSRF)
      assert.equal(cookieOf(refreshed, 'session-token'), SESSION)
      await assertPersistedSessionOpens(t, bundlePath, `${origin}/workspace`, 'Workspace')
    })

    it('expired sessions landing on /sign-in (302, location.assign, replaceState) fail closed', async t => {
      type Mode = 'redirect_302' | 'location_assign' | 'replace_state'
      const state = { mode: 'redirect_302' as Mode }
      const origin = await serve(t, (_req, res, url) => {
        if (url.pathname === '/sign-in') return signInPage(res)
        if (url.pathname !== '/workspace') return void res.writeHead(404).end()
        if (state.mode === 'redirect_302') return redirect(res, 302, '/sign-in')
        const move =
          state.mode === 'location_assign'
            ? "location.assign('/sign-in')"
            : "history.replaceState({}, '', '/sign-in')"
        html(res, 200, `<main>Loading workspace</main><script>${move}</script>`)
      })
      const dir = workdir(t)
      const storageState = {
        cookies: [cookie('session-token', 'expired_session_0041')],
        origins: [],
      }
      const cases: Array<[Mode, number | null]> = [
        ['redirect_302', 200],
        ['location_assign', null],
        ['replace_state', null],
      ]
      for (const [mode, httpStatus] of cases) {
        state.mode = mode
        const bundlePath = join(dir, `${mode}.json`)
        await assert.rejects(
          refresh(origin, '/workspace', storageState, bundlePath),
          (err: unknown) => {
            assert.ok(err instanceof SignInFailed, `${mode}: ${String(err)}`)
            assert.ok(err.failure.kind === 'session_ended', `${mode}: ${err.failure.kind}`)
            assert.equal(err.failure.reason, 'redirect_login', mode)
            assert.equal(err.failure.evidence.httpStatus, httpStatus, mode)
            return true
          },
        )
        assertCaptureNotRefreshed(bundlePath, storageState, origin, mode)
      }
    })

    it('a same-document rewrite of the verify route onto a query/hash login URL still fails closed', async t => {
      const state = { move: '' }
      const origin = await serve(t, (_req, res, url) => {
        if (url.pathname !== '/') return void res.writeHead(404).end()
        html(res, 200, `<main>Loading</main><script>${state.move}</script>`)
      })
      const dir = workdir(t)
      const storageState = {
        cookies: [cookie('session-token', 'expired_session_0071')],
        origins: [],
      }
      const cases: Array<[string, string, string]> = [
        ['query_login', "history.replaceState({}, '', '/?view=sign-in')", '/?view=sign-in'],
        ['hash_login', "location.hash = '/login'", '/#/login'],
      ]
      for (const [label, move, loginPath] of cases) {
        state.move = move
        const bundlePath = join(dir, `${label}.json`)
        const extra = { loginUrl: `${origin}${loginPath}` }
        await assert.rejects(
          refresh(origin, '/', storageState, bundlePath, extra),
          (err: unknown) => {
            assert.ok(err instanceof SignInFailed, `${label}: ${String(err)}`)
            assert.ok(err.failure.kind === 'session_ended', `${label}: ${err.failure.kind}`)
            assert.equal(err.failure.reason, 'redirect_login', label)
            return true
          },
        )
        assertCaptureNotRefreshed(bundlePath, storageState, origin, label)
      }
    })

    it('401/403 handshake landings rewritten to / by replaceState fail closed', async t => {
      const state = { status: 401 }
      const origin = await serve(t, (_req, res, url) => {
        if (url.pathname === '/sign-in') return signInPage(res)
        if (url.pathname !== '/') return void res.writeHead(404).end()
        if (!url.searchParams.has('__handshake'))
          return redirect(res, 307, '/?__handshake=expired_0051')
        html(
          res,
          state.status,
          "<main>Signed-in workspace</main><script>history.replaceState({}, '', '/')</script>",
          { 'set-cookie': '__session=revoked_0052; Path=/; HttpOnly; SameSite=Lax' },
        )
      })
      const dir = workdir(t)
      const storageState = { cookies: [cookie('__session', 'stale_0053')], origins: [] }
      for (const status of [401, 403]) {
        state.status = status
        const bundlePath = join(dir, `status-${status}.json`)
        await assert.rejects(refresh(origin, '/', storageState, bundlePath), (err: unknown) => {
          assert.ok(err instanceof SignInFailed, `${status}: ${String(err)}`)
          assert.ok('evidence' in err.failure, `${status}: ${err.failure.kind}`)
          assert.equal(err.failure.evidence.httpStatus, status)
          return true
        })
        assertCaptureNotRefreshed(bundlePath, storageState, origin, String(status))
      }
    })

    it('cross-origin redirects to an external login host (allowlisted IdP or off-scope) fail closed', async t => {
      const idpOrigin = await serve(t, (_req, res, url) =>
        url.pathname === '/u/login' ? signInPage(res) : void res.writeHead(404).end(),
      )
      const offScopeOrigin = await serve(t, (_req, res) => signInPage(res))
      const state = { target: '' }
      const origin = await serve(t, (_req, res, url) => {
        if (url.pathname === '/sign-in') return signInPage(res)
        if (url.pathname !== '/dashboard') return void res.writeHead(404).end()
        redirect(res, 302, state.target)
      })
      const dir = workdir(t)
      const storageState = { cookies: [cookie('app_session', 'expired_0061')], origins: [] }
      const cases: Array<[string, string, Partial<TestRefreshBrowserSessionOptions>]> = [
        [
          'allowlisted_idp',
          `${idpOrigin}/u/login?state=s1`,
          { idpOrigins: [idpOrigin], loginUrl: `${idpOrigin}/u/login` },
        ],
        [
          'allowlisted_idp_unmatched_login_url',
          `${idpOrigin}/u/login?state=s2`,
          { idpOrigins: [idpOrigin] },
        ],
        ['off_scope_host', `${offScopeOrigin}/login`, {}],
      ]
      for (const [label, target, extra] of cases) {
        state.target = target
        const bundlePath = join(dir, `${label}.json`)
        await assert.rejects(
          refresh(origin, '/dashboard', storageState, bundlePath, extra),
          (err: unknown) => {
            assert.ok(err instanceof Error, `${label}: ${String(err)}`)
            if (err instanceof SignInFailed)
              assert.match(err.failure.kind, /^session_(?:ended|undecided)$/, label)
            return true
          },
        )
        assertCaptureNotRefreshed(bundlePath, storageState, origin, label)
      }
    })
  },
)
