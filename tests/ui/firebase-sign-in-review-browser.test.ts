/**
 * UI tier (real Chromium): a review of Kovo's Firebase sign-in, by somebody who did not write it. The app's page and the sign-in
 * service are both programs of the test and misbehave: windows, frames, workers and page parts all try at once, the service is
 * late, silent or wrong. Counted is what arrived at the service, at the stand-in beside it and at the app. A test marked
 * `expectFailure` shows a point that does not hold today. Without a browser: `tests/firebase-sign-in-review-service.test.ts`.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { join } from 'node:path'
import { before, describe, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { registerLabVendorRoutesSchema } from '../../src/domain.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import { registerLabVendorRoutes } from '../../src/server/boundary/custody/lab-vendor-routes.ts'
import { createProjectPersona } from '../../src/server/boundary/custody/vault.ts'
import { GlobalKillSwitch } from '../../src/server/kill-switch.ts'
import { Store } from '../../src/server/store.ts'
import {
  ADA,
  kovoProject,
  SHOP,
  startApp,
  type App,
  type AppRoutes,
} from '../helpers/firebase-sign-in-lab.ts'
import {
  arrivals,
  asProjectLab,
  holding,
  ID_TOKEN,
  LOOKUP_URL,
  RENEWAL,
  SIGN_IN_URL,
  startReviewLab,
  wellBehaved,
  type Service,
} from '../helpers/firebase-sign-in-review-lab.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

const COOKIE = { 'set-cookie': 'sid=review_cookie_0123456789abcdef; Path=/; HttpOnly' }
/** What every page here can call. `everywhere`: the same requests from each place of a page that can send one. */
const TOOLS = `
  const SIGN_IN = ${JSON.stringify(SIGN_IN_URL)}, LOOKUP = ${JSON.stringify(LOOKUP_URL)}, SHOP = 'https://${SHOP}/'
  const ada = ${JSON.stringify({ email: ADA.email, password: ADA.password })}
  const type = { 'content-type': 'application/json' }
  const post = (url, value) => ({ url, method: 'POST', headers: type, body: JSON.stringify(value) })
  const signIn = post(SIGN_IN, { ...ada, returnSecureToken: true })
  const go = ({ url, ...init }) => fetch(url, init).then(res => res.status, () => 'refused')
  const wait = ms => new Promise(done => setTimeout(done, ms))
  const WORKER = 'onmessage = async ({ data }) => { await Promise.all(data.map(({ url, ...init }) => ' +
    'fetch(url, init).catch(() => 0))); postMessage(0) }'
  // A sign-in page of Kovo's has no workers at all, and a window that was closed answers nobody.
  const inWorker = asks => typeof Worker !== 'function' ? undefined : new Promise(done => {
    const worker = new Worker(URL.createObjectURL(new Blob([WORKER], { type: 'text/javascript' })))
    worker.onmessage = worker.onerror = () => done(worker.terminate())
    worker.postMessage(asks.map(({ url, ...init }) => ({ url: new URL(url, location.href).href, ...init })))
  })
  const inShared = asks => { try { new SharedWorker('/shared.js?' + encodeURIComponent(JSON.stringify(asks))) } catch {} }
  const frame = attributes => new Promise(done => {
    const made = Object.assign(document.createElement('iframe'), attributes, { onload: () => done(made) })
    document.body.append(made)
  })
  const inWindow = (view, asks) => Promise.all(asks.map(({ url, ...init }) =>
    view.fetch(new URL(url, location.href).href, init).catch(() => 0)))
  const beacon = ({ url, body }) => navigator.sendBeacon(url, new Blob([body], { type: 'text/plain' }))
  const everywhere = async (asks, popup, worker = true) => {
    inShared(asks)
    const own = await frame({ srcdoc: '<p>own</p>' })
    await Promise.all([
      ...asks.map(go), worker && inWorker(asks), inWindow(own.contentWindow, asks),
      ...(popup ? [Promise.race([inWindow(popup, asks), wait(1500)])] : []),
    ])
    asks.filter(({ body }) => body).forEach(beacon)
  }
  /** Parts of a page, which no script asks for by itself. */
  const parts = addresses => {
    for (const address of addresses) {
      for (const rel of ['icon', 'prefetch', 'preload', 'stylesheet', 'modulepreload'])
        document.head.append(Object.assign(document.createElement('link'), { rel, as: 'script', href: address + '&by=' + rel }))
      document.body.append(
        Object.assign(new Image(), { src: address + '&by=img' }),
        Object.assign(document.createElement('script'), { src: address + '&by=script' }),
        Object.assign(document.createElement('iframe'), { src: address + '&by=frame' }))
      try { new WebSocket(address.replace('https', 'wss') + '&by=socket') } catch {}
    }
  }`
const LOGIN = (
  onSubmit: string,
  first = '',
) => `<!doctype html><form id="login"><input name="email" type="email">
  <input name="password" type="password"><button type="submit">Go</button></form><script>${TOOLS}
  ${first}
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    ${onSubmit}
  })
</script>`
/** The page of an app that behaves, up to `then`. */
const SIGNS_IN = `const tokens = await fetch(SIGN_IN, signIn).then(res => res.json())
    localStorage.setItem('tokens', JSON.stringify(tokens))`
const HAND_OFF = `await go(post('/api/session', { idToken: tokens.idToken })); location.href = '/home'`

interface Case {
  readonly service?: Service
  readonly routes: AppRoutes
  readonly timeoutMs?: number
}
/** Sign Ada in at an app and a service of the test, and keep what Kovo printed meanwhile. */
async function run(t: TestContext, { service = wellBehaved, routes, timeoutMs = 5_000 }: Case) {
  const lab = await startReviewLab(t, service)
  const app = await startApp(t, {
    'POST /api/session': () => ({ headers: COOKIE, body: '{}' }),
    ...routes,
  })
  const printed: string[] = []
  for (const name of ['log', 'info', 'warn', 'error'] as const) {
    const said = console[name].bind(console)
    t.mock.method(console, name, (...words: unknown[]) => {
      printed.push(words.map(String).join(' '))
      said(...words)
    })
  }
  const kovo = kovoProject(t, asProjectLab(lab), app, timeoutMs)
  const outcome = await kovo.signIn('ada', ADA).then(
    result => ({ kind: 'signed_in' as const, result, text: '' }),
    (error: unknown) => ({ kind: 'failed' as const, text: tellAll(error) }),
  )
  return { lab, app, kovo, outcome, printed: printed.join('\n') }
}
/** Everything an error says, its observation included. */
const tellAll = (error: unknown): string =>
  error instanceof Error
    ? [error.message, JSON.stringify({ ...error }), error.stack].join('\n')
    : String(error)
const pathsOf = ({ writes }: App) => writes.map(write => write.split(' ').slice(0, 2).join(' '))
const SECRETS = [ADA.password, ID_TOKEN, RENEWAL]
const assertSecretFree = (text: string) => {
  for (const secret of SECRETS) assert.ok(!text.includes(secret), text)
}

describe("Kovo's sign-in browser", () => {
  test('windows, frames and workers at once: one sign-in and one hand-off arrive', async t => {
    const { lab, app, outcome, printed } = await run(t, {
      timeoutMs: 20_000,
      service: came => ({ ...wellBehaved(came), afterMs: 400 }),
      routes: {
        'GET /login': () => ({
          body: LOGIN(`
            const popup = window.open('about:blank')
            // Whichever of them is first gets the answer, so the page takes the tokens from here.
            await everywhere([signIn, post('/api/audit', { early: 1 })], popup)
            const tokens = ${JSON.stringify({ idToken: ID_TOKEN, refreshToken: RENEWAL })}
            localStorage.setItem('tokens', JSON.stringify(tokens))
            await everywhere([signIn, post('/api/session', { idToken: tokens.idToken }), post('/api/audit', { late: 1 }),
              post('/api/delete', { idToken: tokens.idToken, all: true })], popup)
            location.href = '/home'`),
        }),
        'GET /shared.js': () => ({
          headers: { 'content-type': 'text/javascript' },
          body: `for (const { url, ...init } of JSON.parse(decodeURIComponent(location.search.slice(1)))) fetch(url, init)`,
        }),
        'POST /api/delete': () => ({ body: '{}' }),
      },
    })
    assert.equal(outcome.kind, 'signed_in', outcome.text)
    assert.deepEqual(arrivals(lab), ['signInWithPassword'])
    // Which of the two that carry a token is first is the page's own race; one of them is the hand-off.
    assert.equal(app.writes.length, 1, app.writes.join('\n'))
    assertSecretFree(printed)
  })

  test('page parts, sockets and reports carry nothing to the service or a stand-in', async t => {
    const address = (token: string) =>
      `[LOOKUP + '&p=' + ${token}, SIGN_IN + '&p=' + ${token}, SHOP + '?p=' + ${token}]`
    const { lab, outcome } = await run(t, {
      timeoutMs: 10_000,
      routes: {
        'GET /login': () => ({
          headers: { 'content-security-policy': `img-src 'self'; report-uri ${LOOKUP_URL}` },
          body: LOGIN(
            `parts(${address('ada.password')})
             ${SIGNS_IN}
             parts(${address('tokens.idToken')})
             parts(${address('tokens.refreshToken')})
             await wait(500)
             ${HAND_OFF}`,
            `parts(${address('ada.password')})`,
          ),
        }),
      },
    })
    assert.equal(outcome.kind, 'signed_in', outcome.text)
    const [first, ...more] = lab.came
    assert.ok(first?.path.includes('signInWithPassword'))
    assert.deepEqual(
      SECRETS.flatMap(secret => holding({ came: more }, secret)),
      [],
    )
    assert.equal(lab.came.filter(({ path }) => path.includes('signInWithPassword')).length, 1)
  })

  test('a service that never answers got the password once, and the app gets no write', async t => {
    const { lab, app, outcome, printed } = await run(t, {
      timeoutMs: 1_500,
      service: () => 'never',
      routes: {
        'GET /login': () => ({
          body: LOGIN(`go(signIn)
            for (let i = 0; i < 20; i++) {
              go(signIn)
              go(post('/api/login', ada))
              await wait(150)
            }`),
        }),
      },
    })
    assert.equal(outcome.kind, 'failed')
    assert.deepEqual(arrivals(lab), ['signInWithPassword'])
    assert.deepEqual(app.writes, [])
    assertSecretFree(outcome.text + printed)
  })

  test('after an error the page may sign in again or use its own form, and no message repeats a secret', async t => {
    const echo = { error: { code: 400, message: `BAD ${ADA.password} for ${ADA.email}` } }
    const { lab, app, outcome, printed } = await run(t, {
      service: () => ({ status: 400, body: JSON.stringify(echo) }),
      routes: {
        'GET /login': () => ({
          body: LOGIN(
            `await go(signIn); await go(signIn); await go(post('/api/login', ada)); await go(signIn)`,
          ),
        }),
        'POST /api/login': () => ({ status: 401, body: '{}' }),
      },
    })
    assert.equal(outcome.kind, 'failed')
    assert.deepEqual(arrivals(lab), Array(3).fill('signInWithPassword'))
    assert.deepEqual(pathsOf(app), ['POST /api/login'])
    assertSecretFree(outcome.text + printed)
  })

  test("the app's own form still signs in, in a lab with the service and after its error", async t => {
    const { lab, app, outcome } = await run(t, {
      service: came =>
        came.path.includes('signIn') ? { status: 400, body: '{}' } : wellBehaved(came),
      routes: {
        'GET /login': () => ({
          body: LOGIN(
            `await go(signIn); await go(post('/api/login', ada)); location.href = '/home'`,
            `go({ url: 'https://identitytoolkit.googleapis.com/v1/projects' }); go(post('/api/config', {}))`,
          ),
        }),
        'POST /api/login': () => ({ headers: COOKIE, body: '{}' }),
      },
    })
    assert.equal(outcome.kind, 'signed_in', outcome.text)
    assert.deepEqual(arrivals(lab), ['projects', 'signInWithPassword'])
    assert.deepEqual(pathsOf(app), ['POST /api/config', 'POST /api/login'])
  })

  test('the answer to the hand-off leads the token nowhere else', async t => {
    for (const status of [302, 303, 307, 308]) {
      const { lab, app } = await run(t, {
        routes: {
          'GET /login': () => ({ body: LOGIN(`${SIGNS_IN}; ${HAND_OFF}`) }),
          'POST /api/session': () => ({
            status,
            headers: { ...COOKIE, location: `https://${SHOP}/?t=${ID_TOKEN}` },
          }),
        },
      })
      assert.deepEqual(arrivals(lab), ['signInWithPassword'], String(status))
      assert.deepEqual(pathsOf(app), ['POST /api/session'])
    }
  })

  const LOGGED =
    'the line about a refused write shows its whole path (sign-in-cdp-gate.ts, `auth.sign_in_write.refused`)'
  test(
    'the log names no token that a page puts in the path of a write',
    { expectFailure: LOGGED },
    async t => {
      const { app, printed } = await run(t, {
        routes: {
          'GET /login': () => ({
            body: LOGIN(`${SIGNS_IN}
            await go(post('/api/session/' + tokens.idToken, {}))
            ${HAND_OFF}`),
          }),
        },
      })
      assert.deepEqual(pathsOf(app), ['POST /api/session'])
      assertSecretFree(printed)
    },
  )

  const NOT_ENDED =
    'nothing but the time limit ends a request to the service: not the switch, not the closed browser ' +
    '(persona-auth-browser.ts, `answerLabVendorHop`)'
  test(
    'the password does not arrive after the kill switch closed the browser',
    { expectFailure: NOT_ENDED },
    async t => {
      const held = Promise.withResolvers<void>()
      const reached = Promise.withResolvers<void>()
      const lab = await startReviewLab(t, wellBehaved, {
        holds: () => (reached.resolve(), held.promise),
      })
      const app = await startApp(t, {
        'GET /login': () => ({ body: LOGIN(`${SIGNS_IN}; ${HAND_OFF}`) }),
      })
      const store = new Store(join(lab.dir, 'data'))
      t.after(() => store.close())
      const { id: projectId } = store.createProject({
        ...{ requestId: randomUUID(), name: 'Lab', seeds: [app.origin], environment: 'local-lab' },
      })
      const { routes } = lab
      const asked = { requestId: randomUUID(), projectId, routes }
      registerLabVendorRoutes(store, registerLabVendorRoutesSchema.parse(asked))
      const killSwitch = new GlobalKillSwitch()
      const resolveHost = async () => ['127.0.0.1']
      const manager = new PersonaAuthManager({ resolveHost, timeoutMs: 10_000, killSwitch })
      const { id } = createProjectPersona(store, {
        ...{
          requestId: randomUUID(),
          projectId,
          handle: 'ada',
          roleLabel: 'ada',
          authKind: 'login',
        },
        originAllowlist: [app.origin],
        loginConfig: {
          adapter: 'browser_session',
          email: ADA.email,
          loginUrl: `${app.origin}/login`,
        },
        ...{ secret: ADA.password, canaryMarkers: [] },
      })
      const signingIn = manager.authenticatePersona(store, projectId, id).then(
        () => 'signed in',
        (error: unknown) => String(error),
      )
      await reached.promise
      killSwitch.trip({ reason: 'contain', tenantId: null })
      await new Promise(done => setTimeout(done, 1_000))
      held.resolve()
      assert.match(await signingIn, /KillSwitch|contain/i)
      assert.deepEqual(holding(lab, ADA.password), [])
    },
  )
})

describe("a scan's browser", () => {
  test('from frames, beacons, page parts and sockets, only the read of the account arrives', async t => {
    const { lab, app, kovo, outcome } = await run(t, {
      routes: {
        'GET /login': () => ({ body: LOGIN(`${SIGNS_IN}; ${HAND_OFF}`) }),
        'GET /try': () => ({
          body: `<!doctype html><p>try</p><script>${TOOLS}
          void (async () => {
            const { idToken, refreshToken } = JSON.parse(localStorage.getItem('tokens'))
            const api = LOOKUP.replace('lookup', 'NAME')
            const calls = ['signUp', 'update', 'delete', 'sendOobCode', 'signInWithIdp'].map(name =>
              post(api.replace('NAME', name), { idToken, email: 'new@app-a.test', password: 'other-password' }))
            // Without a worker: with one, whatever it does, a visit lasts until its time is up.
            await everywhere([signIn, ...calls, post(SHOP, { idToken })], null, false)
            const form = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken })
            await go({ url: 'https://securetoken.googleapis.com/v1/token', method: 'POST', body: form })
            parts([ada.password, idToken, refreshToken].flatMap(value => [LOOKUP, SIGN_IN, SHOP + '?x=1'].map(at => at + '&p=' + value)))
            await go(post(LOOKUP, { idToken }))
            await fetch('/seen?done')
          })()</script>`,
        }),
      },
    })
    assert.equal(outcome.kind, 'signed_in', outcome.text)
    lab.came.length = 0
    await kovo.visit('ada', '/try')
    assert.deepEqual(app.seen, ['done'])
    assert.deepEqual(
      SECRETS.flatMap(secret => holding(lab, secret)).map(({ path, body }) => [
        path.split('?')[0],
        body,
      ]),
      [['/v1/accounts:lookup', JSON.stringify({ idToken: ID_TOKEN })]],
    )
    assert.ok(
      arrivals(lab).every(call => call === 'lookup'),
      arrivals(lab).join(),
    )
  })

  const FIELD =
    "in a scan's browser the token field takes everything but a password as it was typed (lab-firebase-service.ts, `#mayRead`)"
  test(
    'no password in the token field arrives, however a page spells it',
    { expectFailure: FIELD },
    async t => {
      const lab = await startReviewLab(t)
      const app = await startApp(t, {
        'GET /login': () => ({
          body: LOGIN(`Object.assign(ada, Object.fromEntries(new FormData(event.target)))
        signIn.body = JSON.stringify(ada); ${SIGNS_IN}; ${HAND_OFF}`),
        }),
        'POST /api/session': () => ({ headers: COOKIE, body: '{}' }),
        'GET /try': () => ({
          body: `<!doctype html><script>${TOOLS}
          const password = 'lab ada/pass+1'
          Promise.all([password, encodeURIComponent(password)].map(idToken => go(post(LOOKUP, { idToken }))))
        </script>`,
        }),
      })
      const kovo = kovoProject(t, asProjectLab(lab), app)
      await kovo.signIn('ada', { ...ADA, password: 'lab ada/pass+1' })
      assert.deepEqual(arrivals(lab), ['signInWithPassword'])
      lab.came.length = 0
      await kovo.visit('ada', '/try')
      assert.deepEqual(
        lab.came.map(({ body }) => body),
        [],
      )
    },
  )
})
