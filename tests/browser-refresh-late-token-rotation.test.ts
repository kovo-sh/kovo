/**
 * An app whose SDK keeps a one-time refresh token in `localStorage` and rotates it some time after the page loaded. The
 * unattended refresh must store the rotated pair: reading the page too early keeps an expired access token, and reading it
 * while the rotation is under way keeps a refresh token the server has already spent.
 *
 * Real headless Chromium behind the production egress proxy, on a synthetic loopback app; skips (with the launch error)
 * when this node has no Playwright Chromium.
 */
import assert from 'node:assert/strict'
import { before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import type { PlaywrightStorageState } from '../src/server/boundary/auth/browser-session-auth.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { refreshBrowserSessionForTest } from './helpers/browser-session-test-factory.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SignInFailed } from './helpers/sign-in-result.ts'

const ROTATE = '/api/auth/refresh'

function accessToken(serial: number, expiresInS: number): string {
  const seg = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  const exp = Math.floor(Date.now() / 1000) + expiresInS
  return `${seg({ alg: 'HS256', typ: 'JWT' })}.${seg({ sub: 'u1', serial, exp })}.c2ln`
}
const refreshToken = (serial: number): string => `refresh_${serial}_0123456789abcdef`

/** The SDK: rotates `sendAfterMs` after the load, and goes to the sign-in page when the server refuses. */
const sdkPage = (sendAfterMs: number): string => `<main>Signed-in workspace</main><script>
  addEventListener('load', () => setTimeout(async () => {
    const answer = await fetch('${ROTATE}', { method: 'POST', body: localStorage.getItem('refresh_token') })
    if (!answer.ok) return location.assign('/login')
    const pair = await answer.json()
    localStorage.setItem('access_token', pair.access)
    localStorage.setItem('refresh_token', pair.refresh)
  }, ${sendAfterMs}))
</script>`

interface Rotation {
  readonly sendAfterMs: number
  readonly answerAfterMs: number
  readonly revoked: boolean
}

/** Refresh a session whose access token has expired; `held` is what the server would accept now. */
async function refreshAgainst(t: TestContext, rotation: Rotation) {
  const held = { serial: 0, access: accessToken(0, -60) }
  const { port } = await listenDisposable(t, (req, res) => {
    if (req.url !== ROTATE) {
      req.resume()
      const body = req.url === '/home' ? sdkPage(rotation.sendAfterMs) : '<p>Sign in</p>'
      return void res.writeHead(200, { 'content-type': 'text/html' }).end(body)
    }
    let sent = ''
    req.setEncoding('utf8')
    req.on('data', chunk => (sent += chunk))
    req.on('end', () => {
      if (rotation.revoked || sent !== refreshToken(held.serial))
        return void res.writeHead(401).end()
      // Spent as soon as it arrives, however long the answer takes.
      held.serial += 1
      held.access = accessToken(held.serial, 600)
      const pair = JSON.stringify({ access: held.access, refresh: refreshToken(held.serial) })
      setTimeout(
        () => res.writeHead(200, { 'content-type': 'application/json' }).end(pair),
        rotation.answerAfterMs,
      )
    })
  })
  const origin = `http://127.0.0.1:${port}`
  const storageState: PlaywrightStorageState = {
    cookies: [],
    origins: [
      {
        origin,
        localStorage: [
          { name: 'access_token', value: held.access },
          { name: 'refresh_token', value: refreshToken(0) },
        ],
      },
    ],
  }
  const refreshed = refreshBrowserSessionForTest({
    ...{ storageState, targetOrigin: origin, verifyPath: '/home', allowLocalLab: true },
    loginUrl: `${origin}/login`,
    custodyManifest: {
      ...{ v: 1, capturedAt: Date.now(), truncated: false },
      refreshTuples: [{ origin, method: 'POST', path: ROTATE }],
      ...{ loginEntryRoutes: [], sessionEndRoutes: [] },
    },
  })
  return { origin, held, refreshed }
}

async function assertStoresRotatedPair(t: TestContext, rotation: Rotation): Promise<void> {
  const { origin, held, refreshed } = await refreshAgainst(t, rotation)
  const { capture, session } = await refreshed
  assert.equal(held.serial, 1, 'the page rotated once')
  const stored = capture.origins[origin]?.localStorage
  assert.equal(stored?.refresh_token, refreshToken(1), 'the stored refresh token is unspent')
  assert.equal(stored?.access_token, held.access)
  assert.equal(session.value, held.access)
}

describe('a refresh of an app that rotates its tokens late', () => {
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

  test('stores the pair of a rotation sent a second after the load', async t => {
    if (missing !== null) return t.skip(missing)
    await assertStoresRotatedPair(t, { sendAfterMs: 1_000, answerAfterMs: 0, revoked: false })
  })

  test('stores the pair of a rotation the server answers after three seconds', async t => {
    if (missing !== null) return t.skip(missing)
    await assertStoresRotatedPair(t, { sendAfterMs: 0, answerAfterMs: 3_000, revoked: false })
  })

  test('refuses a session whose late rotation the server rejects', async t => {
    if (missing !== null) return t.skip(missing)
    const { refreshed } = await refreshAgainst(t, {
      ...{ sendAfterMs: 1_000, answerAfterMs: 0, revoked: true },
    })
    await assert.rejects(
      refreshed,
      (err: unknown) => err instanceof SignInFailed && err.failure.kind === 'session_ended',
    )
  })
})
