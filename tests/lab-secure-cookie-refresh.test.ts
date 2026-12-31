/**
 * A lab app in production mode sets its session cookie `Secure` over plain HTTP. Beyond the form sign-in
 * (`lab-secure-origins.test.ts`), the browser a person signs in with by hand, the unattended session refresh and a
 * run's re-login must keep that cookie too: on exactly the lab's registered origins, through the one transform of
 * `lab-secure-cookie.ts`. A `__Host-` cookie cannot be kept over plain HTTP, so losing the session to one is reported.
 *
 * Real headless Chromium behind the production egress proxy, on a loopback app; the Chromium cases skip (with the launch
 * error) when this node has no Playwright Chromium.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { startInteractiveLoginCapture } from '../src/server/boundary/auth/browser-session-auth.ts'
import type { PlaywrightStorageState } from '../src/server/boundary/auth/browser-session-auth.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { describeSessionLivenessRefusal } from '../src/server/boundary/auth/session-liveness-refusal.ts'
import { SessionLivenessError } from '../src/server/boundary/auth/session-liveness.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { refreshBrowserSessionForTest } from './helpers/browser-session-test-factory.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FORM } from './helpers/form-login-driver.ts'
import { withEnv } from './helpers/with-env.ts'
import { expiredAt } from './helpers/refresh-trigger.ts'

const LAB_HOST = 'shop-0123abcd-web'
/** A dotted public name: never lab-shaped, so outside the plaintext lab grant even when allowlisted. */
const PUBLIC_HOST = 'sso.app-a.example'
const FIRST = 'lab_session_first_0123456789abcdef'
const ROTATED = 'lab_session_rotated_0123456789abcdef'
const resolveHost = async () => ['127.0.0.1']

type Answer = (req: IncomingMessage, res: ServerResponse) => void

/** A loopback app; `cookies` holds the `Cookie` header of every `/home` it answered. */
async function app(t: TestContext, answer: Answer) {
  const cookies: string[] = []
  const { port } = await listenDisposable(t, (req, res) => {
    req.resume()
    if (req.url === '/home') cookies.push(req.headers.cookie ?? '')
    answer(req, res)
  })
  return { cookies, at: (host: string) => `http://${host}:${port}` }
}

const page = (res: ServerResponse, body: string, setCookie: string[] = []) =>
  void res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': setCookie }).end(body)
const signsIn =
  (cookie: string): Answer =>
  (req, res) => {
    if (req.url === '/session')
      return void res.writeHead(303, { location: '/home', 'set-cookie': cookie }).end()
    page(res, '<p>Page</p>')
  }
/** `/home` rotates `cookieName` for a visitor who holds `sid`, and sends anyone else to the sign-in page. */
const rotates =
  (cookieName: string): Answer =>
  (req, res) => {
    const rotated = `${cookieName}=${ROTATED}; Path=/; HttpOnly; Secure; SameSite=Lax`
    if (req.url === '/home' && req.headers.cookie?.includes('sid='))
      return page(res, '<p>Signed in</p>', [rotated])
    if (req.url === '/home')
      return void res.writeHead(302, { location: '/login', 'set-cookie': rotated }).end()
    page(res, FORM)
  }

/** A person's sign-in at `origin`, driven through the capture's own address bar, and the bundle it completes with. */
async function signInByHand(t: TestContext, origin: string) {
  const capture = await startInteractiveLoginCapture({
    ...{ projectId: 'project', targetOrigin: origin, allowLocalLab: true, resolveHost },
  })
  t.after(() => capture.dispose())
  await capture.navigate(`${origin}/session`)
  return await capture.completeCapture()
}

/** The stored session: `sid` as the browser keeps it on a lab origin (no `Secure`), or no cookie at all. */
const stored = (origin: string, value: string | null): PlaywrightStorageState => ({
  cookies:
    value === null
      ? []
      : [
          {
            ...{ name: 'sid', value, domain: new URL(origin).hostname, path: '/', expires: -1 },
            ...{ httpOnly: true, secure: false, sameSite: 'Lax' as const },
          },
        ],
  origins: [],
})

const refresh = (origin: string, value: string | null) =>
  refreshBrowserSessionForTest({
    ...{ storageState: stored(origin, value), targetOrigin: origin, originAllowlist: [origin] },
    ...{ verifyPath: '/home', loginUrl: `${origin}/login`, allowLocalLab: true, settleMs: 200 },
    resolveHost,
  })

describe('a Secure session cookie on a plain-http lab origin', () => {
  let missing: string | null = null
  before(async () => {
    try {
      const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions(),
      )
      await browser.close()
    } catch (err) {
      missing = `no Playwright Chromium on this node: ${String(err)}`
    }
  })

  test('a sign-in by hand keeps it and sends it back', async t => {
    if (missing !== null) return t.skip(missing)
    const lab = await app(t, signsIn(`sid=${FIRST}; Path=/; HttpOnly; Secure; SameSite=Lax`))
    const bundle = await signInByHand(t, lab.at(LAB_HOST))
    assert.deepEqual(lab.cookies, [`sid=${FIRST}`], 'the page after the sign-in was sent it')
    assert.deepEqual(
      bundle.cookies.map(({ name, value }) => [name, value]),
      [['sid', FIRST]],
    )
  })

  test('a sign-in by hand outside the lab does not keep it, and says so', async t => {
    if (missing !== null) return t.skip(missing)
    const site = await app(t, signsIn(`sid=${FIRST}; Path=/; HttpOnly; Secure; SameSite=Lax`))
    await assert.rejects(
      signInByHand(t, site.at(PUBLIC_HOST)),
      /sso\.app-a\.example:\d+ set a Secure cookie over plain HTTP.*use a local-lab project/,
    )
    assert.deepEqual(site.cookies, [''], 'the Secure attribute was left for the browser to enforce')
  })

  test('a sign-in by hand whose only session cookie is __Host- names the lab setting for it', async t => {
    if (missing !== null) return t.skip(missing)
    const lab = await app(t, signsIn(`__Host-sid=${FIRST}; Path=/; HttpOnly; Secure; SameSite=Lax`))
    await assert.rejects(
      signInByHand(t, lab.at(LAB_HOST)),
      /__Secure- or __Host- cookie requires a secure address even in a local lab: set `"secureAddress": true`/,
    )
  })

  test('a session refresh stores the rotated cookie', async t => {
    if (missing !== null) return t.skip(missing)
    const lab = await app(t, rotates('sid'))
    const { capture: bundle } = await refresh(lab.at(LAB_HOST), FIRST)
    assert.deepEqual(
      bundle.cookies.map(({ name, value }) => [name, value]),
      [['sid', ROTATED]],
    )
  })

  test('a session refresh outside the lab leaves the Secure attribute to the browser', async t => {
    if (missing !== null) return t.skip(missing)
    const site = await app(t, rotates('sid'))
    const { capture: bundle } = await refresh(site.at(PUBLIC_HOST), FIRST)
    const values = bundle.cookies.map(({ value }) => value)
    assert.deepEqual(values, [FIRST], 'the browser dropped the rotated cookie')
  })

  test('a refresh that finds no session because a __Host- cookie was dropped names it', async t => {
    if (missing !== null) return t.skip(missing)
    const lab = await app(t, rotates('__Host-sid'))
    await assert.rejects(refresh(lab.at(LAB_HOST), null), (err: unknown) => {
      assert.ok(err instanceof SessionLivenessError, String(err))
      assert.equal(err.verdict.status, 'dead')
      assert.match(
        describeSessionLivenessRefusal(err),
        /__Host- cookie requires a secure address even in a local lab: set `"secureAddress": true`/,
      )
      assert.match(
        err.message,
        /Session refresh on http:\/\/shop-0123abcd-web:\d+\/home did not keep/,
      )
      return true
    })
  })

  test("a run's session refresh signs in again and keeps the new cookie", async t => {
    if (missing !== null) return t.skip(missing)
    using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    let signIns = 0
    const session = (n: number) => `sid=lab_session_${n}_0123456789abcdef`
    const lab = await app(t, (req, res) => {
      if (req.method !== 'POST') return page(res, req.url === '/home' ? '<p>Signed in</p>' : FORM)
      signIns += 1
      const setCookie = `${session(signIns)}; Path=/; HttpOnly; Secure; SameSite=Lax`
      res.writeHead(303, { location: '/home', 'set-cookie': setCookie }).end()
    })
    const origin = lab.at(LAB_HOST)
    const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-secure-refresh-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { id: projectId } = storage.createProject({
      ...{ requestId: randomUUID(), name: 'Lab', seeds: [origin], environment: 'local-lab' },
    })
    const persona = createProjectPersona(storage, {
      ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'User A' },
      ...{ originAllowlist: [origin], authKind: 'login', secret: 'lab-pass-1', canaryMarkers: [] },
      loginConfig: {
        ...{ adapter: 'browser_session', email: 'ada@lab.test', loginUrl: `${origin}/login` },
      },
    })
    const { id: runId } = storage.createRun({
      ...{ requestId: randomUUID(), projectId, goal: 'refresh', sourceMode: 'public' },
      ...{ capabilityTier: 2, approvedPersonaIds: [persona.id], budgetUsd: 5, budgetRequests: 0 },
      ...{ maxRpsPerOrigin: 5, workerConcurrency: 1, workerMaxTurns: 5 },
    })
    const manager = new PersonaAuthManager({
      ...{ resolveHost, timeoutMs: 5_000 },
      sessionPoolOptions: { minRefreshIntervalMs: 0, failureBackoffBaseMs: 0 },
    })
    t.after(() => manager.stopAll())
    await manager.startRunRefreshers(storage, runId, projectId, [persona.id])
    const before = signIns
    const outcome = await manager.requestReauthOutcome('ada', expiredAt(1), runId)
    assert.equal(outcome.kind, 'refreshed', JSON.stringify(outcome))
    assert.ok(signIns > before, 'the refresh signed in again')
    const held = manager.cloneSession('ada', undefined, runId)?.cookiesFor(origin)
    assert.deepEqual(
      held?.map(({ name, value }) => `${name}=${value}`),
      [session(signIns)],
    )
  })
})
