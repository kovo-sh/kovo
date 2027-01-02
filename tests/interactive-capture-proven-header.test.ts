/**
 * An app signs its accounts in with a header of its own (`X-Session`) and keeps an unrelated `id_token` in web storage.
 * Once the replay proof says that the header is the session, a sign-in by hand and the refreshes after it never add the
 * stored token as a bearer: the app never sent it. Where nothing was proven, or the page did send a bearer, nothing changes.
 *
 * The real capture and refresh runners, and the real proof over loopback HTTP; only the browser is scripted.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { startInteractiveLoginCapture } from '../src/server/boundary/auth/browser-session-auth-capture.ts'
import type { StartInteractiveCaptureOptions } from '../src/server/boundary/auth/browser-session-auth.ts'
import type { SignInGeneration } from '../src/server/boundary/auth/issued-session-header-proof.ts'
import { scopeToPersona, type CaptureSnapshot } from '../src/server/boundary/custody/vault.ts'
import { asAuthBrowserDriver, idleBrowserCdp } from './helpers/auth-browser-driver-fake.ts'
import { refreshBrowserSessionForTest } from './helpers/browser-session-test-factory.ts'
import { listenDisposable } from './helpers/disposable.ts'

const resolveHost = async () => ['127.0.0.1']

const seg = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const jwt = (claims: Record<string, unknown>) =>
  `${seg({ alg: 'HS256', typ: 'JWT' })}.${seg({ exp: 4_000_000_000, ...claims })}.c2ln`
/** What a sign-in SDK left in storage; the app never sends it. */
const UNRELATED = jwt({ sub: 'sdk-user', nonce: 'n-1' })

/** The app: `POST /api/session` mints a session, and `GET /api/me` takes it in `X-Session` alone. */
async function app(t: TestContext) {
  const live = new Set<string>()
  const { port } = await listenDisposable(t, (req, res) => {
    req.resume()
    const json = (status: number, body: unknown) =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    if (req.method === 'POST' && req.url === '/api/session') {
      const token = `session-${live.size + 1}-4f9c2a7be1d0`
      live.add(token)
      return json(200, { token })
    }
    if (req.url === '/api/me')
      return live.has(String(req.headers['x-session'])) ? json(200, { me: 'ada' }) : json(401, {})
    res.writeHead(200, { 'content-type': 'text/html' }).end('<main>Welcome</main>')
  })
  return { origin: `http://shop-0123abcd-web:${port}`, port }
}

type Lab = Awaited<ReturnType<typeof app>>
type Listener = (value: unknown) => void

/** A browser whose page really sends its requests to the app, and whose storage holds `stored`. */
function browserOf({ origin, port }: Lab, stored: Record<string, string>) {
  const on = new Map<string, Listener[]>()
  const tell = (event: string, value: unknown) => on.get(event)?.forEach(listen => listen(value))
  const frame = {}
  let current = 'about:blank'
  const send = async (
    method: string,
    path: string,
    headers: Record<string, string>,
    resourceType: 'document' | 'fetch',
  ) => {
    const url = origin + path
    const isDocument = resourceType === 'document'
    const request = {
      ...{ url: () => url, method: () => method, headers: () => headers, postData: () => null },
      ...{ allHeaders: async () => headers, resourceType: () => resourceType },
      ...{ isNavigationRequest: () => isDocument, frame: () => frame },
    }
    tell('request', request)
    const answer = await fetch(`http://127.0.0.1:${port}${path}`, { method, headers })
    const body = await answer.text()
    const given = Object.fromEntries(answer.headers)
    const response = {
      ...{ url: () => url, status: () => answer.status, request: () => request },
      ...{ headers: () => given, allHeaders: async () => given, text: async () => body },
      frame: () => frame,
    }
    if (isDocument) current = url
    tell('response', response)
    if (isDocument) tell('framenavigated', frame)
    return { response, body }
  }
  const page = {
    goto: async (url: string) =>
      (await send('GET', new URL(url).pathname, {}, 'document')).response as never,
    ...{ url: () => current, title: async () => 'App', mainFrame: () => frame as never },
    on: (event: string, listener: never) =>
      void on.set(event, [...(on.get(event) ?? []), listener as Listener]),
    ...{ evaluate: async () => ({}) as never, content: async () => '<main>Welcome</main>' },
    close: async () => {},
  }
  const localStorage = Object.entries(stored).map(([name, value]) => ({ name, value }))
  const launchBrowser = async () =>
    asAuthBrowserDriver({
      newContext: async () => ({
        ...{ route: async () => {}, routeWebSocket: async () => {}, addInitScript: async () => {} },
        ...{ browser: idleBrowserCdp, newPage: async () => page, close: async () => {} },
        newCDPSession: async () => ({ send: async () => {}, on: () => {}, detach: async () => {} }),
        storageState: async () => ({ cookies: [], origins: [{ origin, localStorage }] }),
      }),
      close: async () => {},
    })
  return {
    launchBrowser,
    /** What the page does when a person signs in, with `beside` among the headers of its own read. */
    signIn: async (beside: Record<string, string>) => {
      const { token } = JSON.parse((await send('POST', '/api/session', {}, 'fetch')).body)
      await send('GET', '/api/me', { 'x-session': token, ...beside }, 'fetch')
      return String(token)
    },
  }
}

/** One sign-in by hand, and the capture it completes with. */
async function byHand(
  t: TestContext,
  lab: Lab,
  stored: Record<string, string>,
  {
    firstSignIn,
    beside = {},
  }: { firstSignIn?: SignInGeneration; beside?: Record<string, string> } = {},
) {
  const browser = browserOf(lab, stored)
  const options: StartInteractiveCaptureOptions = {
    ...{ projectId: 'project-1', targetOrigin: lab.origin, allowLocalLab: true, resolveHost },
    launchBrowser: browser.launchBrowser,
    ...(firstSignIn ? { firstSignIn } : {}),
  }
  const capture = await startInteractiveLoginCapture(options)
  t.after(() => capture.dispose())
  const token = await browser.signIn(beside)
  return { token, bundle: await capture.completeCapture(), again: capture.needsSecondSignIn() }
}

/** The pair of sign-ins that proves `X-Session`. */
async function provenByHand(
  t: TestContext,
  lab: Lab,
  stored: Record<string, string>,
  beside: Record<string, string> = {},
) {
  const { again } = await byHand(t, lab, stored, { beside })
  assert.ok(again, 'one sign-in cannot tell a session from a selector')
  const second = await byHand(t, lab, stored, { firstSignIn: again, beside })
  assert.deepEqual(second.bundle.headerCustody?.minted, { [lab.origin]: ['x-session'] })
  return second
}

test('a stored token the app never sent is no bearer beside a proven session header', async t => {
  const lab = await app(t)
  const { token, bundle } = await provenByHand(t, lab, { id_token: UNRELATED })
  assert.deepEqual({ ...bundle.observedHeaders }, { 'x-session': token })
  const session = scopeToPersona(bundle, [lab.origin])
  assert.deepEqual([session.headerType, session.value], ['header', token])
  assert.equal(session.expiresAt, undefined, 'the unrelated token does not date the session')
})

/** The headers after a refresh of `bundle` in which the app replaced what it stored, `before`, by `stored`. */
async function refreshed(
  lab: Lab,
  bundle: CaptureSnapshot,
  before: Record<string, string>,
  stored: Record<string, string>,
) {
  const localStorage = Object.entries(before).map(([name, value]) => ({ name, value }))
  const { capture } = await refreshBrowserSessionForTest({
    ...{ targetOrigin: lab.origin, originAllowlist: [lab.origin], allowLocalLab: true },
    ...{ verifyPath: '/home', loginUrl: `${lab.origin}/login`, settleMs: 200, resolveHost },
    storageState: { cookies: [], origins: [{ origin: lab.origin, localStorage }] },
    priorObservedHeaders: bundle.observedHeaders,
    headerCustody: bundle.headerCustody ?? undefined,
    launchBrowser: browserOf(lab, stored).launchBrowser,
  })
  return { ...capture.observedHeaders }
}

test('a refresh does not add that stored token either', async t => {
  const lab = await app(t)
  const { token, bundle } = await provenByHand(t, lab, {})
  const headers = await refreshed(lab, bundle, {}, { id_token: UNRELATED })
  assert.deepEqual(headers, { 'x-session': token })
})

test('a bearer the page sent beside the proven header is kept, and a refresh renews it from storage', async t => {
  const lab = await app(t)
  const expired = jwt({ sub: 'ada', exp: 1_000_000_000 })
  const beside = { authorization: `Bearer ${expired}` }
  const { token, bundle } = await provenByHand(t, lab, { access_token: expired }, beside)
  assert.deepEqual(
    { ...bundle.observedHeaders },
    { 'x-session': token, Authorization: `Bearer ${expired}` },
  )
  const renewed = jwt({ sub: 'ada' })
  const headers = await refreshed(lab, bundle, { access_token: expired }, { access_token: renewed })
  assert.deepEqual(headers, { 'x-session': token, Authorization: `Bearer ${renewed}` })
})

test('where no header is proven, the stored token stays the bearer', async t => {
  const lab = await app(t)
  const stored = jwt({ sub: 'ada' })
  const { bundle } = await byHand(t, lab, { access_token: stored })
  assert.deepEqual({ ...bundle.observedHeaders }, { Authorization: `Bearer ${stored}` })
  const renewed = jwt({ sub: 'ada', jti: '2' })
  const headers = await refreshed(lab, bundle, { access_token: stored }, { access_token: renewed })
  assert.deepEqual(headers, { Authorization: `Bearer ${renewed}` })
})
