/**
 * A cookie-only sign-in whose page fetches a per-session anti-forgery token afterwards and sends it in a header the app
 * named itself, while every `GET` is public (loopback, no Chromium). The token changes on every sign-in, as a session
 * header does, so only the `GET` that gave it tells the two apart: replayed, it gives the token to the session cookie
 * alone. The clean twins answer the page with the same statuses and body shapes, but their cookie is a visitor's.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage } from 'node:http'
import { test, type TestContext } from 'node:test'
import { listenDisposable } from './helpers/disposable.ts'
import { signInAt } from './helpers/form-login-driver.ts'
import { scriptedSignInBrowser } from './helpers/scripted-sign-in-browser.ts'

const SID = 'loopback_session_0123456789abcdef'
const WORKSPACE = 'proj-9f8e7d6c5b4a3210'
const minted = (n: number) => `Cf7Lm2Rz9Wb4YcQv${n}`

interface App {
  /** The token `GET /api/token` answers with, after `signIns` sign-ins; `reads` counts the answers so far. */
  readonly token: (headers: IncomingMessage['headers'], signIns: number, reads: number) => string
  /** The status of a `GET /api/token` replayed with cookies nobody issued; 200 by default. */
  readonly madeUpCookies?: number
  /** Another header of the page, whose value the write before it answered with. */
  readonly workspace?: true
}

async function signIn(t: TestContext, { token, madeUpCookies = 200, workspace }: App) {
  let signIns = 0
  let reads = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    req.resume()
    if (req.url === '/auth/sign_in') signIns += 1
    const { cookie } = req.headers
    const isMadeUp = cookie !== undefined && cookie !== `sid=${SID}`
    const reading = req.url === '/api/token'
    const answer = reading
      ? { token: token(req.headers, signIns, (reads += 1)) }
      : req.url === '/rpc'
        ? { workspace: WORKSPACE }
        : {}
    res.writeHead(reading && isMadeUp ? madeUpCookies : 200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(answer))
  })
  const jar = { cookie: `sid=${SID}` }
  const held = await signInAt(origin, {
    launchBrowser: scriptedSignInBrowser(origin, {
      cookies: [{ name: 'sid', value: SID }],
      signedIn: async send => {
        const { body } = await send('GET', '/api/token', jar)
        const own = { ...jar, 'x-app-guard': (JSON.parse(body) as { token: string }).token }
        await send('POST', '/rpc', own, '{}')
        const sent = workspace ? { ...own, 'x-workspace-id': WORKSPACE } : own
        await send('POST', '/rpc', sent, '{}')
      },
    }),
  })
  return { held, signIns }
}

/** The app's own per-session token for the session cookie, and a fresh anonymous one for anybody else. */
const perSession: App['token'] = ({ cookie }, signIns, reads) =>
  cookie === `sid=${SID}` ? minted(signIns) : `anonymous-${reads}`

test('a per-session token the cookies alone fetch again never costs a cookie sign-in', async t => {
  const cases: Array<[app: App, signIns: number]> = [
    [{ token: perSession }, 1],
    [{ token: perSession, madeUpCookies: 401 }, 1],
    // A workspace id beside it: only the second sign-in shows that it repeats.
    [{ token: perSession, workspace: true }, 2],
  ]
  for (const [app, expected] of cases) {
    const { held, signIns } = await signIn(t, app)
    if (held instanceof Error) throw held
    assert.equal(held.headerType, 'cookie')
    assert.equal(held.value, `sid=${SID}`)
    assert.deepEqual(held.headerCustody?.minted, {}, 'the token is no credential of its own')
    assert.ok(held.headerCustody?.retired.includes(minted(signIns)), 'issued, so redacted')
    assert.equal(signIns, expected)
  }
})

test('a cookie that does not decide who reads the header is still no session', async t => {
  const twins: Record<string, App> = {
    'every read mints another session header': { token: (_headers, _n, reads) => minted(reads) },
    'anybody reads the same value': { token: (_headers, signIns) => minted(signIns) },
    'any cookie at all reads it': {
      token: ({ cookie }, signIns, reads) =>
        cookie === undefined ? `anonymous-${reads}` : minted(signIns),
    },
    'the app fails on made-up cookies': { token: perSession, madeUpCookies: 500 },
  }
  for (const [name, app] of Object.entries(twins)) {
    const { held, signIns } = await signIn(t, app)
    assert.ok(held instanceof Error, name)
    assert.match(held.message, /no_private_witness/, name)
    assert.equal(signIns, 2, name)
  }
})
