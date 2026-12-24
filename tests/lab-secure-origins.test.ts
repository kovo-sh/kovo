/**
 * A lab app in production mode marks its session cookie `Secure`, and the lab serves it over plain HTTP
 * (`http://<lab>-web:3000`). The production sign-in driver, its egress proxy and a real headless Chromium must keep that
 * cookie and send it back, for the lab's registered origins only.
 *
 * Chromium's `--unsafely-treat-insecure-origin-as-secure` is not how: the headless shell Kovo ships never hands that flag
 * to its renderer and network processes, so there it changes neither cookies nor `isSecureContext`. The sign-in proxy
 * drops `Secure` from exactly these origins' `Set-Cookie` lines instead (`lab-secure-cookie.ts`).
 *
 * Loopback only; the Chromium cases skip (with the launch error) when this node has no Playwright Chromium.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { FORM, signInAt } from './helpers/form-login-driver.ts'

const SESSION = 'sid=lab_session_0123456789abcdef'

/** A production-mode app on loopback, and the `Cookie` header of every `/home` it answered. */
async function secureCookieApp(t: TestContext) {
  const homeCookies: string[] = []
  const server = http.createServer((req, res) => {
    req.resume()
    if (req.method === 'POST') {
      const setCookie = `${SESSION}; Path=/; HttpOnly; Secure; SameSite=Lax`
      return void res.writeHead(303, { location: '/home', 'set-cookie': setCookie }).end()
    }
    const home = req.url === '/home'
    if (home) homeCookies.push(req.headers.cookie ?? '')
    res.writeHead(200, { 'content-type': 'text/html' }).end(home ? '<p>Signed in</p>' : FORM)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(async () => {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  })
  return { port: (server.address() as AddressInfo).port, homeCookies }
}

describe("a Secure session cookie on the lab's plain-http origin", () => {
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

  test('the sign-in browser keeps it and sends it back to a lab origin', async t => {
    if (missing !== null) return t.skip(missing)
    const app = await secureCookieApp(t)
    const session = await signInAt(`http://shop-0123abcd-web:${app.port}`)
    assert.ok(!(session instanceof Error), String(session))
    assert.ok(session.value.includes(SESSION), 'the minted session holds the cookie')
    assert.deepEqual(app.homeCookies, [SESSION], 'the page after the sign-in was sent the cookie')
  })

  test('an origin outside the lab gets no such treatment', async t => {
    if (missing !== null) return t.skip(missing)
    const app = await secureCookieApp(t)
    const session = await signInAt(`http://sso.app-a.example:${app.port}`)
    assert.ok(session instanceof Error, 'no session from a public name over plain HTTP')
    assert.match(session.message, /credentials are never sent over plaintext HTTP/)
    assert.deepEqual(app.homeCookies, [])
  })
})
