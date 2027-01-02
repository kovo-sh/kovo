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
import { FORM, signInResultAt, type DriveOptions } from '../helpers/form-login-driver.ts'
import { expiredAt, PERIODIC } from '../helpers/refresh-trigger.ts'
import { outsideHost } from '../helpers/outside-host.ts'
import { heldSessionOf } from '../helpers/session-file-state.ts'
import { routedProvider, signInFlowApp, type FlowRoute } from '../helpers/sign-in-flow-app.ts'
import { succeeded } from '../helpers/sign-in-result.ts'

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
  drive: DriveOptions = {},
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
  const { launchBrowser = launchDefaultChromium } = drive
  const { refresh } = await signInResultAt(app.origin, {
    ...{ vendorRoutes: idp.routes, idpOrigins: [idp.origin], timeoutMs: 8_000, ...drive },
    launchBrowser: async pins => {
      const browser = await launchBrowser(pins)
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
  const renew = (...args: Parameters<typeof refresh>) => refresh(...args).then(succeeded)
  const { nextRenewalAtMs } = refresh
  return {
    ...{ app, idp, stop, holds, closed: browserClosed.promise },
    refresh: Object.assign(renew, { nextRenewalAtMs }),
  }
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
      assert.equal(await refresh(undefined, PERIODIC), 'renewed')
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
    assert.equal(await refresh(undefined, expiredAt(n - 1)), 'renewed')
    const now = holds()
    assert.deepEqual([now?.value, now?.issuedSameSite], [token(n), 'Lax'])
  }
  // Nothing newer there: the run then signs the account in anew.
  await assert.rejects(refresh(undefined, expiredAt(3)), /brought no newer one/)
  assert.deepEqual(app.writes, ['POST /login'])
})

test('Kovo is told once the page has what the provider gave it, or stored a token itself', async t => {
  let told: { readonly n: number; readonly by: 'provider' | 'storage' } | null = null
  let given = 1
  const { app, refresh, holds } = await openPageOf(
    t,
    provider => ({
      body: `<p>home</p><script>setInterval(async () => {
      const told = await (await fetch('/told')).json()
      if (told === null) return
      if (told.by === 'storage') {
        localStorage.setItem('seen', String(Date.now()))
        await fetch('/seen?no-token')
        return localStorage.setItem('auth', JSON.stringify({ token: told.token }))
      }
      const { token } = await (await fetch('${provider}/tokens', { method: 'POST', body: '{}' })).json()
      document.cookie = 'app_session=' + token + '; Path=/'
    }, 50)</script>`,
    }),
    () => ({ headers: { 'access-control-allow-origin': '*' }, json: { token: token(given) } }),
    {
      'GET /told': () => {
        const now = told
        told = null
        if (now !== null) given = now.n
        return { json: now && { by: now.by, token: token(now.n) } }
      },
    },
  )
  const next = async (n: number, by: 'provider' | 'storage'): Promise<number> => {
    let times = 0
    const looks = Promise.withResolvers<void>()
    refresh.nextRenewalAtMs?.(() => {
      times += 1
      looks.resolve()
    })
    told = { n, by }
    await looks.promise
    return times
  }
  assert.equal(await refresh(undefined, PERIODIC), 'unchanged')
  for (const n of [2, 3, 4]) {
    assert.equal(await next(n, 'provider'), 1)
    assert.equal(await refresh(undefined, PERIODIC), 'renewed', 'the first look finds it')
    assert.equal(holds()?.value, token(n))
    assert.equal(await refresh(undefined, PERIODIC), 'unchanged')
  }
  assert.equal(await next(5, 'storage'), 1, 'the entry without a token told nothing')
  assert.deepEqual(app.seen, ['no-token'])
})

test('while nobody answers at the provider or the app, the page is opened again until somebody does', async t => {
  let given = 1
  let home: 'page' | 'to_provider' | 'no_answer' = 'page'
  const files: Record<string, { type: string; body: string } | { to: string }> = {
    '/lib.js': { type: 'text/javascript', body: '' },
  }
  const provider = await outsideHost(t, 'login.provider-b.test', files)
  const { app, refresh, holds } = await openPageOf(
    t,
    () => req => {
      if (home === 'no_answer') req.socket.destroy()
      return home === 'to_provider'
        ? {
            status: 302,
            headers: { location: `${provider.origin}/authorize?state=in-the-address` },
          }
        : {
            body: `<p>home</p><script src="${provider.origin}/lib.js?key=in-the-address"></script>`,
          }
    },
    undefined,
    {
      'GET /callback': () => {
        home = 'page'
        return { status: 303, headers: { 'set-cookie': cookie(++given), location: '/home' } }
      },
    },
    { ...provider.drive, idpOrigins: [provider.origin], vendorRoutes: { kind: 'none' } },
  )
  files['/authorize'] = { to: `${app.origin}/callback` }
  const fails = async (who: string): Promise<void> => {
    await assert.rejects(refresh(undefined, expiredAt(given)), {
      kind: 'unreachable',
      message:
        `The session of ada was not renewed: ${who} could not be reached. ` +
        'ada goes on as soon as it can be reached again.',
    })
  }
  const at = 'the sign-in provider (login.provider-b.test)'
  await provider.goAway()
  await fails(at)
  home = 'to_provider'
  await fails(at)
  await fails(at)
  await provider.comeBack()
  assert.equal(await refresh(undefined, expiredAt(1)), 'renewed')
  assert.equal(holds()?.value, token(2))
  home = 'no_answer'
  await fails(`the app (${new URL(app.origin).host})`)
  home = 'to_provider'
  assert.equal(await refresh(undefined, expiredAt(2)), 'renewed')
  assert.equal(holds()?.value, token(3))
  // The provider answers, and brings nothing newer: that is no address out of reach.
  await assert.rejects(refresh(undefined, expiredAt(3)), /brought no newer one, also when/)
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
