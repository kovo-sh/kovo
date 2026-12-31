/**
 * UI tier (real Chromium): the browser of a sign-in stays open, and the app's own page renews the session in it. The app and its
 * provider are programs of the test that renew when told, so nothing waits for a token to end. When Kovo asks, and what follows
 * when nothing newer is there: `tests/signed-in-page-renews.test.ts`. The unchanged Firebase library in such a page:
 * `tests/ui/firebase-sign-in-library.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { launchDefaultChromium } from '../../src/server/boundary/auth/persona-auth.ts'
import { FORM, signInResultAt } from '../helpers/form-login-driver.ts'
import { expiredAt, PERIODIC } from '../helpers/refresh-trigger.ts'
import { heldSessionOf } from '../helpers/session-file-state.ts'
import { routedProvider, signInFlowApp, type FlowRoute } from '../helpers/sign-in-flow-app.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

/** The `n`th token of the account; each ends a minute after the one before. */
const START_SEC = Math.floor(Date.now() / 1_000)
const token = (n: number): string =>
  [
    { alg: 'HS256', typ: 'JWT' },
    { iss: 'provider-a', sub: 'alice', iat: START_SEC + n, exp: START_SEC + 600 + n * 60 },
    'lab signature, never verified here',
  ]
    .map(part => Buffer.from(JSON.stringify(part)).toString('base64url'))
    .join('.')
const cookie = (n: number, attributes = 'Path=/; HttpOnly; SameSite=Lax') =>
  `app_session=${token(n)}; ${attributes}`

/** An app that signs in by its form, and an account whose browser stays open. `provider` answers the page's own calls. */
async function openPageOf(
  t: TestContext,
  home: (provider: string) => FlowRoute,
  provider: Parameters<typeof routedProvider>[2] = () => ({}),
  routes: Readonly<Record<string, FlowRoute>> = {},
) {
  const idp = await routedProvider(t, 'provider-a', provider)
  const app = await signInFlowApp(t, {
    'GET /login': { body: FORM },
    'POST /login': {
      ...{ status: 303, headers: { 'set-cookie': cookie(1, 'Path=/'), location: '/home' } },
    },
    'GET /home': home(idp.origin),
    ...routes,
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-open-page-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const sessionPath = join(dir, 'session.json')
  const stop = new AbortController()
  t.after(() => stop.abort())
  const browserClosed = Promise.withResolvers<void>()
  const { refresh } = await signInResultAt(app.origin, {
    ...{ vendorRoutes: idp.routes, idpOrigins: [idp.origin], timeoutMs: 8_000 },
    launchBrowser: async pins => {
      const browser = await launchDefaultChromium(pins)
      const close = async (): Promise<void> => {
        await browser.close()
        browserClosed.resolve()
      }
      return { newContext: options => browser.newContext(options), close }
    },
    keeps: {
      afterSignIn: { kind: 'keep_open', until: stop.signal, changedByRun: () => false },
      sessionPath,
    },
  })
  assert.ok(refresh?.nextRenewalAtMs, 'the page stays open')
  const held = () => heldSessionOf(sessionPath).bundle?.cookies ?? []
  const holds = () => held().find(({ name }) => name === 'app_session')
  assert.equal(holds()?.value, token(1))
  return { app, idp, stop, refresh, holds, closed: browserClosed.promise }
}

const until = async (holds: () => boolean): Promise<void> => {
  while (!holds()) await new Promise(done => setTimeout(done, 20))
}

/** `everySoOften`: how the page starts its timer. */
const RENEWS = (provider: string, everySoOften: string) => `<p>home</p><script>
  const renew = async () => {
    const answer = await fetch('${provider}/tokens', { method: 'POST', body: '{}' })
    const { token } = await answer.json()
    if (!token) return
    document.cookie = 'app_session=' + token + '; Path=/'
    await fetch('/seen?renewed')
  }
  ${everySoOften}
</script>`
for (const [name, everySoOften] of [
  ['a timer', 'setInterval(renew, 100)'],
  [
    // As Clerk's library starts its timer. Kovo's sign-in browser has no `Worker`, because nobody could read its sockets
    // (`SECURE_WORKER_DENY_SCRIPT`), so such a library takes the timer of its page.
    'a timer it would start in a worker from a `blob:` address',
    `const start = () => {
      if (typeof Worker === 'undefined') return void setInterval(renew, 100)
      const code = new Blob(['setInterval(() => postMessage(0), 100)'], { type: 'text/javascript' })
      new Worker(URL.createObjectURL(code)).onmessage = renew
    }
    start()`,
  ],
] as const)
  test(`the page renews its session by ${name}, and Kovo takes it from there`, async t => {
    let due = 0
    const { app, refresh, holds, stop, closed } = await openPageOf(
      t,
      provider => ({ body: RENEWS(provider, everySoOften) }),
      () => {
        const headers = { 'access-control-allow-origin': '*' }
        const given = due
        due = 0
        return { headers, json: given === 0 ? {} : { token: token(given) } }
      },
    )
    assert.equal(await refresh(undefined, PERIODIC), 'unchanged')
    for (const n of [2, 3]) {
      due = n
      await until(() => app.seen.length === n - 1)
      assert.equal(await refresh(undefined, PERIODIC), undefined)
      assert.equal(holds()?.value, token(n))
    }
    assert.deepEqual(app.writes, ['POST /login'])
    stop.abort()
    await closed
    await assert.rejects(refresh(undefined, PERIODIC), { code: 'REFRESH_ABORTED' })
  })

test('a page opened again goes to the provider and back, and the cookies it then gets are the session', async t => {
  let given = 1
  let refuses = false
  const { app, refresh, holds } = await openPageOf(
    t,
    provider => req => {
      const location = `${provider}/authorize?back=http://${req.headers.host}/callback`
      return refuses ? { status: 302, headers: { location } } : { body: '<p>home</p>' }
    },
    req => {
      const location = new URL(req.url ?? '', 'https://provider').searchParams.get('back') ?? ''
      return { status: 302, headers: { location } }
    },
    {
      'GET /callback': () => {
        refuses = false
        return { status: 303, headers: { 'set-cookie': cookie(++given), location: '/home#start' } }
      },
    },
  )
  for (const n of [2, 3]) {
    // The app does not take the old token any more. The second time the address has a fragment.
    refuses = true
    assert.equal(await refresh(undefined, expiredAt(n - 1)), undefined)
    const now = holds()
    assert.deepEqual([now?.value, now?.issuedSameSite], [token(n), 'Lax'])
  }
  // Nothing newer there: the run then signs the account in anew.
  await assert.rejects(refresh(undefined, expiredAt(3)), /brought no newer one/)
  assert.deepEqual(app.writes, ['POST /login'])
})

test('an open page writes nothing to the app', async t => {
  let writes = false
  const { app } = await openPageOf(
    t,
    () => ({
      body: `<p>home</p><script>setInterval(async () => {
      if (!(await (await fetch('/told')).json())) return
      const how = await fetch('/api/items', { method: 'POST', body: '{}' }).then(() => 'sent', () => 'refused')
      await fetch('/seen?' + how)
    }, 100)</script>`,
    }),
    undefined,
    { 'GET /told': () => ({ json: writes }) },
  )
  writes = true
  await until(() => app.seen.length > 1)
  assert.deepEqual(new Set(app.seen), new Set(['refused']))
  assert.deepEqual(app.writes, ['POST /login'])
})
