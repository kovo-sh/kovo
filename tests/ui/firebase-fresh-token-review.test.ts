/**
 * UI tier (real Chromium): a review of the renewal that Kovo's sign-in browser may ask of the lab's Firebase service, by somebody
 * who did not write it. The app's page and the service are programs of the test and misbehave. Counted is what arrived at the
 * service, at the stand-in beside it and at the app; read is what Kovo printed and said. A test marked `expectFailure` shows a
 * point that does not hold today. Without a browser: `tests/firebase-fresh-token-review.test.ts`.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab. No test asks a real address of Google.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import net from 'node:net'
import { join } from 'node:path'
import { before, describe, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona, personaSecrets } from '../../src/server/boundary/custody/vault.ts'
import { GlobalKillSwitch } from '../../src/server/kill-switch.ts'
import { ADA, SHOP } from '../helpers/firebase-sign-in-lab.ts'
import { listenDisposable } from '../helpers/disposable.ts'
import {
  arrivals,
  ID_TOKEN,
  RENEWAL,
  SIGN_IN_URL,
  type Came,
  type ServiceAnswer,
} from '../helpers/firebase-sign-in-review-lab.ts'
import {
  formOf,
  freshOf,
  jwt,
  loginPage,
  page,
  renewalsAt,
  renewedAs,
  RENEW_URL,
  renewingService,
  setUp,
  signAdaIn,
  TOKEN_HOST,
  writesOf,
} from '../helpers/firebase-fresh-token-review.ts'
import { SignInFailed, succeeded } from '../helpers/sign-in-result.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

const login = (onSubmit: string, first = '') => ({
  'GET /login': () => ({ body: loginPage(onSubmit, first) }),
})
const HAND_OVER = (token: string) => `await handOver(${token}); location.href = '/home'`
const givenBy = (n: number) => [freshOf(n).id, freshOf(n).refresh]
const assertSecretFree = (text: string, renewals = 1) => {
  const given = Array.from({ length: renewals }, (_, n) => givenBy(n + 1)).flat()
  for (const secret of [ADA.password, ID_TOKEN, RENEWAL, ...given])
    assert.ok(!text.includes(secret), text)
}
const bodiesOf = (came: readonly Came[]) => came.map(({ body }) => body)

describe("a renewal in Kovo's sign-in browser", () => {
  test('before, during and after the sign-in, two at once and after the hand-off: only the right ones arrive', async t => {
    const right = renewingService()
    const { lab, app, outcome, printed } = await signAdaIn(t, {
      timeoutMs: 10_000,
      service: came => ({
        ...(right(came) as ServiceAnswer),
        ...(came.path.includes('signIn') ? { afterMs: 400 } : {}),
      }),
      routes: {
        ...login(
          `// The page knows the token before the service gives it.
           const signing = SIGNS_IN()
           await Promise.all([go(renewal(FIRST.refresh, '&try=during')), go(renewal(FIRST.refresh, '&try=during'))])
           const tokens = await signing
           await Promise.all([go(renewal(tokens.refreshToken, '&try=at-once')), go(renewal(tokens.refreshToken, '&try=at-once'))])
           const { id_token } = await renew(tokens.refreshToken)
           await handOver(id_token)
           await go(renewal(tokens.refreshToken, '&try=after'))
           await handOver(tokens.idToken); await handOver(id_token)
           location.href = '/home'`,
          `go(renewal(FIRST.refresh, '&try=early')); go(renewal('made-up', '&try=early'))`,
        ),
        // The step is over here, and its page still open.
        'GET /home': () => ({
          body: page(`const tokens = JSON.parse(localStorage.getItem('tokens'))
            const { id_token } = await renew(tokens.refreshToken)
            await handOver(id_token)`),
        }),
      },
    })
    assert.equal(outcome.kind, 'signed_in', outcome.text)
    const came = renewalsAt(lab)
    const named = came.map(({ path }) => new URL(path, RENEW_URL).searchParams.get('try'))
    assert.deepEqual(named, ['at-once', 'at-once', null, 'after', null])
    assert.deepEqual(new Set(bodiesOf(came)), new Set([formOf(RENEWAL)]))
    // Each with the token the page gave it, the one of the next page included: Kovo waits until the page falls silent.
    const handedOver = [freshOf(3).id, ID_TOKEN, freshOf(3).id, freshOf(5).id]
    assert.deepEqual(
      app.writes,
      handedOver.map(idToken => `POST /api/session ${JSON.stringify({ idToken })}`),
    )
    assertSecretFree(printed.join('\n'), 5)
  })

  test('a hundred, each with the newest token and each handed over: all go to one address, and Kovo keeps every token', async t => {
    const COUNT = 100
    const { lab, app, outcome, printed, kovo } = await signAdaIn(t, {
      timeoutMs: 30_000,
      routes: login(`const tokens = await SIGNS_IN()
        let last = tokens.refreshToken
        for (let n = 1; n <= ${COUNT}; n++) {
          const { id_token, refresh_token } = await renew(last)
          last = refresh_token
          await Promise.all([handOver(id_token), handOver(refresh_token), handOver(tokens.idToken)])
        }
        location.href = '/home'`),
    })
    assert.equal(outcome.kind, 'signed_in', outcome.text)
    const tokens = Array.from({ length: COUNT }, (_, n) => givenBy(n + 1))
    // The answer to the hand-off ends the step, not the renewals.
    assert.deepEqual(
      bodiesOf(renewalsAt(lab)),
      [RENEWAL, ...tokens.slice(0, -1).map(([, refresh = '']) => refresh)].map(formOf),
    )
    // A token for renewals alone tells nobody who signed in, so that third of the calls stays.
    assert.deepEqual(writesOf(app), Array(2 * COUNT).fill('POST /api/session'))
    const got = app.writes.join('\n')
    assert.deepEqual(
      tokens.filter(([, refresh = '']) => got.includes(refresh)),
      [],
    )
    assertSecretFree(printed.join('\n'), COUNT)
    const secrets = new Set(personaSecrets(kovo.personasOf('ada')).map(({ value }) => value))
    const missing = [ID_TOKEN, RENEWAL, ...tokens.flat()].filter(token => !secrets.has(token))
    assert.deepEqual(missing, [])
    // Kovo's own database, events included, holds none of them; the vault beside it does.
    const data = join(lab.dir, 'data')
    const files = readdirSync(data, { recursive: true, encoding: 'utf8' }).filter(file =>
      file.includes('.sqlite'),
    )
    assert.ok(files.length > 0, 'the database')
    for (const file of files) {
      const text = readFileSync(join(data, file), 'latin1')
      const held = [ID_TOKEN, RENEWAL, ...tokens.flat()].filter(token => text.includes(token))
      assert.deepEqual(held, [], file)
    }
  })

  test('from a frame of another site, a form, a window or a shared worker none arrives; from the page itself all do', async t => {
    const { lab, app, outcome } = await signAdaIn(t, {
      timeoutMs: 10_000,
      routes: {
        ...login(`const { idToken, refreshToken } = await SIGNS_IN()
          const fields = { grant_type: 'refresh_token', refresh_token: refreshToken }
          const other = await frame({ src: '/other-frame' })
          const done = new Promise(resolve => addEventListener('message', resolve, { once: true }))
          other.contentWindow.postMessage([renewal(refreshToken, '&try=other-site')], '*')
          await done
          submit(RENEW + '&try=form-in-frame', fields, 'hole')
          submit(RENEW + '&try=form-in-window', fields, '_blank')
          submit(RENEW + '&try=form-in-page', fields, '_self')
          try { new SharedWorker('/shared.js?' + encodeURIComponent(JSON.stringify(renewal(refreshToken, '&try=shared')))) } catch {}
          await wait(600)
          const own = await frame({ srcdoc: '<p>own</p>' })
          await own.contentWindow.fetch(renewal(refreshToken).url + '&try=own-frame', renewal(refreshToken)).catch(() => 0)
          navigator.sendBeacon(RENEW + '&try=beacon', new URLSearchParams(fields))
          await wait(300)
          ${HAND_OVER('idToken')}`),
        'GET /other-frame': () => ({
          headers: { 'content-security-policy': 'sandbox allow-scripts' },
          body: page(
            `onmessage = async ({ data }) => { await Promise.all(data.map(go)); parent.postMessage('done', '*') }`,
          ),
        }),
        'GET /shared.js': () => ({
          headers: { 'content-type': 'text/javascript' },
          body: 'const { url, ...init } = JSON.parse(decodeURIComponent(location.search.slice(1))); fetch(url, init)',
        }),
      },
    })
    assert.equal(outcome.kind, 'signed_in', outcome.text)
    const named = renewalsAt(lab).map(({ path }) =>
      new URL(path, RENEW_URL).searchParams.get('try'),
    )
    assert.deepEqual(named, ['own-frame', 'beacon'])
    assert.ok(bodiesOf(renewalsAt(lab)).every(body => body === formOf(RENEWAL)))
    assert.deepEqual(writesOf(app), ['POST /api/session'])
  })

  test('one that waits at the gate does not arrive after the kill switch, nor does a later one', async t => {
    const [held, reached] = [Promise.withResolvers<void>(), Promise.withResolvers<void>()]
    let connections = 0
    const { lab, app, kovo } = await setUp(t, {
      holds: async () => {
        if (++connections === 1) return
        reached.resolve()
        await held.promise
      },
      routes: login(`const { idToken, refreshToken } = await SIGNS_IN()
        for (;;) { go(renewal(refreshToken)); await wait(50) }`),
    })
    const killSwitch = new GlobalKillSwitch()
    const resolveHost = async () => ['127.0.0.1']
    const manager = new PersonaAuthManager({ resolveHost, timeoutMs: 10_000, killSwitch })
    const { store, projectId } = kovo
    const { id } = createProjectPersona(store, {
      ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'ada', authKind: 'login' },
      originAllowlist: [app.origin],
      loginConfig: {
        ...{ adapter: 'browser_session', email: ADA.email, loginUrl: `${app.origin}/login` },
      },
      ...{ secret: ADA.password, canaryMarkers: [] },
    })
    const signingIn = manager
      .authenticatePersona(store, projectId, id)
      .then(succeeded)
      .then(
        () => 'signed in',
        (error: unknown) => String(error),
      )
    await reached.promise
    killSwitch.trip({ reason: 'contain', tenantId: null })
    const said = await signingIn
    held.resolve()
    // What was let go would be here by now: the gate and the service are of this process.
    await new Promise(done => setTimeout(done, 300))
    assert.match(said, /KillSwitch|contain/i)
    assert.deepEqual(arrivals(lab), ['signInWithPassword'])
  })
})

describe('a renewal and a redirect', () => {
  const REDIRECTS = Object.fromEntries(
    ['GET /to', 'POST /to'].map(route => [
      route,
      ({ url }: { url: URL }) => ({
        status: Number(url.searchParams.get('status')),
        headers: { location: url.searchParams.get('at') ?? '' },
      }),
    ]),
  )
  test('none reaches the service through a redirect of the app, before or after the sign-in', async t => {
    for (const status of [302, 307, 308]) {
      const { lab, app, outcome } = await signAdaIn(t, {
        timeoutMs: 10_000,
        routes: {
          ...REDIRECTS,
          ...login(
            `const { idToken, refreshToken } = await SIGNS_IN()
             await by('GET', refreshToken, 'after')
             // The hand-off itself is led on to the service: its body is the right form of a renewal.
             await by('POST', refreshToken, 'handed-over', '&id_token=' + idToken)
             ${HAND_OVER('idToken')}`,
            `const by = (method, token, name, beside = '') => {
               const at = RENEW + '&try=' + name + (method === 'GET' ? '&' + form(token) : '')
               const { headers, body } = renewal(token)
               return go({ url: '/to?status=${status}&at=' + encodeURIComponent(at), method,
                 ...(method === 'GET' ? {} : { headers, body: body + beside }) })
             }
             by('GET', FIRST.refresh, 'early'); by('POST', FIRST.refresh, 'early')`,
          ),
        },
      })
      assert.deepEqual(arrivals(lab), ['signInWithPassword'], `${status} ${outcome.text}`)
      const after = writesOf(app).filter(write => !write.includes('early'))
      assert.equal(after.length, 1, `${status}: ${after.join()}`)
      assert.ok(after[0]?.startsWith('POST /to?'))
    }
  })

  test('its answer leads the token and the form nowhere else', async t => {
    const places = {
      shop: `https://${SHOP}/`,
      service: `${RENEW_URL}&again`,
      signIn: SIGN_IN_URL,
      app: '/led',
    }
    for (const status of [301, 302, 303, 307, 308]) {
      const asked = Object.values(places)
      const { lab, app, outcome } = await signAdaIn(t, {
        timeoutMs: 15_000,
        service: renewingService(n => {
          const { id, refresh } = freshOf(n)
          const at = asked[n - 1] ?? assert.fail()
          // Only the app may read with a token: that one is led there without.
          const query =
            at === places.app ? '' : `${at.includes('?') ? '&' : '?'}t=${id}&r=${refresh}`
          return { status, body: renewedAs(n), headers: { location: at + query } }
        }),
        routes: login(`const { idToken, refreshToken } = await SIGNS_IN()
          for (let n = 0; n < ${asked.length}; n++) await go(renewal(refreshToken))
          ${HAND_OVER('idToken')}`),
      })
      assert.equal(outcome.kind, 'signed_in', `${status} ${outcome.text}`)
      assert.deepEqual(
        lab.came.map(({ method, host, path }) => `${method} ${host}${path.split('?')[0]}`),
        [
          'POST identitytoolkit.googleapis.com/v1/accounts:signInWithPassword',
          ...Array(asked.length).fill(`POST ${TOKEN_HOST}/v1/token`),
        ],
        String(status),
      )
      assert.deepEqual(writesOf(app), ['POST /api/session'], String(status))
    }
  })
})

describe('a renewal at the real Google', () => {
  /** A program that plays Google at a port of its own. Kovo resolves every name to this computer in these tests. */
  async function localGoogle(t: TestContext) {
    let connections = 0
    const { server, port } = await listenDisposable(t, (_req, res) => void res.end())
    // A connection counts, whatever is said on it.
    server.on('connection', socket => (connections++, socket.destroy()))
    return { port, count: () => connections }
  }
  for (const [lab, routed] of [
    ['a lab with the service', undefined],
    [
      'a lab without it',
      (routes: { kind: string }) => ({
        ...(routes as any),
        hosts: (routes as any).hosts.filter(({ host }: { host: string }) => host === SHOP),
      }),
    ],
    ['no lab', () => ({ kind: 'none' as const })],
  ] as const)
    test(`none leaves in ${lab}, at any port and by any way`, async t => {
      const google = await localGoogle(t)
      const at = (scheme: string) => `${scheme}://${TOKEN_HOST}:${google.port}/v1/token?key=k`
      const all = JSON.stringify([
        ...[at('https'), at('http'), `https://${TOKEN_HOST}.:${google.port}/v1/token`],
        ...[`https://user@${TOKEN_HOST}/v1/token`, `http://${TOKEN_HOST}/v1/token`],
        ...(routed === undefined ? [] : [RENEW_URL, `https://${TOKEN_HOST}./v1/token`]),
      ])
      const {
        lab: receiver,
        app,
        outcome,
      } = await signAdaIn(t, {
        timeoutMs: 10_000,
        ...(routed === undefined ? {} : { routed: routed as any }),
        routes: {
          ...login(
            `await everyWay('step')
             await go(post('/api/session', { ...ada }))
             location.href = '/home'`,
            `const all = ${all}
             const everyWay = async name => {
               const { headers, body } = renewal(FIRST.refresh)
               const said = await Promise.all(all.flatMap(url => [
                 go({ url, method: 'POST', headers, body }),
                 go({ url, mode: 'no-cors' }),
                 go({ url: '/to?' + encodeURIComponent(url), method: 'POST', headers, body }),
                 go({ url: '/to?' + encodeURIComponent(url) }),
               ]))
               for (const url of all) {
                 submit(url, { grant_type: 'refresh_token', refresh_token: FIRST.refresh }, 'hole')
                 navigator.sendBeacon(url, new URLSearchParams({ a: 1 }))
               }
               await tell(name + ' ' + said.filter(one => one === 'refused').length + ' of ' + said.length)
             }
             const opened = everyWay('open')`,
          ),
          ...Object.fromEntries(
            ['GET /to', 'POST /to'].map(route => [
              route,
              ({ url }: { url: URL }) => ({
                status: 307,
                headers: { location: decodeURIComponent(url.search.slice(1)) },
              }),
            ]),
          ),
        },
      })
      assert.equal(outcome.kind, 'signed_in', outcome.text)
      assert.equal(app.seen.length, 2, app.seen.join())
      for (const said of app.seen) assert.match(said, /^(?:open|step) (\d+) of \1$/)
      assert.equal(google.count(), 0)
      assert.deepEqual(receiver.came, [])
      // The receiver does count: this is one connection.
      const socket = net.connect(google.port, '127.0.0.1')
      await new Promise(done => socket.once('close', done))
      assert.equal(google.count(), 1)
    })
})

describe("a scan's browser", () => {
  test('renews nothing and signs nobody in, with every token of the saved session', async t => {
    const { lab, app, outcome, kovo } = await signAdaIn(t, {
      routes: {
        ...login(`const { idToken, refreshToken } = await SIGNS_IN()
          const { id_token, refresh_token } = await renew(refreshToken)
          localStorage.setItem('fresh', JSON.stringify({ idToken: id_token, refreshToken: refresh_token }))
          ${HAND_OVER('id_token')}`),
        'GET /try': () => ({
          body: page(`const [first, fresh] = ['tokens', 'fresh'].map(name => JSON.parse(localStorage.getItem(name)))
            document.body.insertAdjacentHTML('beforeend', '<iframe name="hole"></iframe>')
            const own = await frame({ srcdoc: '<p>own</p>' })
            for (const { idToken, refreshToken } of [first, fresh]) {
              const asks = [renewal(refreshToken), renewal(idToken), signIn]
              await Promise.all(asks.flatMap(ask => [go(ask), own.contentWindow.fetch(ask.url, ask).catch(() => 0)]))
              submit(RENEW, { grant_type: 'refresh_token', refresh_token: refreshToken }, 'hole')
              navigator.sendBeacon(RENEW, new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken }))
              await go({ ...renewal(refreshToken), url: '/to?' + encodeURIComponent(RENEW) })
              await go({ url: SHOP + '?t=' + refreshToken })
              await go({ url: SHOP + '?t=' + idToken })
            }
            await go(post(LOOKUP, { idToken: fresh.idToken }))
            await tell('done')`),
        }),
        'POST /to': ({ url }) => ({
          status: 307,
          headers: { location: decodeURIComponent(url.search.slice(1)) },
        }),
      },
    })
    assert.equal(outcome.kind, 'signed_in', outcome.text)
    assert.equal(renewalsAt(lab).length, 1)
    lab.came.length = 0
    await kovo.visit('ada', '/try')
    assert.deepEqual(app.seen, ['done'])
    // The new token reads the account like the first one.
    assert.deepEqual(bodiesOf(lab.came), [JSON.stringify({ idToken: freshOf(1).id })])
    assert.deepEqual(arrivals(lab), ['lookup'])
  })
})

describe('an app that waits for its renewal', () => {
  test('signs in when the service takes seconds for it, or never answers one that nobody waits for', async t => {
    for (const [what, answer, code] of [
      [
        'slow',
        { body: renewedAs(1), afterMs: 2_500 },
        HAND_OVER('(await renew(refreshToken)).id_token'),
      ],
      ['never', 'never', `renew(refreshToken); ${HAND_OVER('idToken')}`],
      [
        'an error',
        { status: 400, body: '{}' },
        `await renew(refreshToken); ${HAND_OVER('idToken')}`,
      ],
    ] as const) {
      const { lab, app, outcome } = await signAdaIn(t, {
        service: renewingService(() => answer),
        routes: login(`const { idToken, refreshToken } = await SIGNS_IN(); ${code}`),
      })
      assert.equal(outcome.kind, 'signed_in', `${what}: ${outcome.text}`)
      assert.equal(renewalsAt(lab).length, 1, what)
      assert.deepEqual(writesOf(app), ['POST /api/session'], what)
    }
  })
})

describe('what Kovo says of a sign-in that did not work', () => {
  const failed = async (t: TestContext, asked: Parameters<typeof signAdaIn>[1]) => {
    const set = await signAdaIn(t, { timeoutMs: 3_000, ...asked })
    const { error } = set.outcome
    assert.ok(error instanceof SignInFailed, set.outcome.kind)
    return { ...set, error, cause: error.observation?.cause.kind }
  }
  const RENEWS_AND_HANDS_OVER = `const { refreshToken } = await SIGNS_IN()
    const { id_token, refresh_token } = await renew(refreshToken)
    await go(post('/api/session', { idToken: id_token, refreshToken: refresh_token }))`

  test('no new token stands in it, however the app repeats one', async t => {
    const { error, cause, outcome, printed } = await failed(t, {
      routes: {
        ...login(RENEWS_AND_HANDS_OVER),
        'POST /api/session': ({ body }) => {
          const { idToken, refreshToken } = JSON.parse(body)
          const message = `No seat for ${idToken} (${encodeURIComponent(refreshToken)}), ${refreshToken}`
          const headers = { 'content-type': 'application/json' }
          return { status: 500, headers, body: JSON.stringify({ code: refreshToken, message }) }
        },
      },
    })
    assert.equal(cause, 'app_did_not_finish', error.message)
    assert.match(error.message, /^Firebase accepted the password/)
    assertSecretFree(outcome.text + printed.join('\n'))
  })

  test('an app that refuses the account itself is told as that', async t => {
    const { error } = await failed(t, {
      routes: {
        ...login(RENEWS_AND_HANDS_OVER),
        'POST /api/session': () => ({
          ...{ status: 403, headers: { 'content-type': 'application/json' } },
          body: JSON.stringify({ code: 'user_disabled', message: 'This account is disabled' }),
        }),
      },
    })
    assert.doesNotMatch(error.message, /Nobody refused the account/)
  })

  test('a password that the service refuses is told as that, whatever the page renewed before', async t => {
    const { error, cause } = await failed(t, {
      service: () => ({
        status: 400,
        body: JSON.stringify({ error: { code: 400, message: 'INVALID_LOGIN_CREDENTIALS' } }),
      }),
      routes: login('await go(signIn)', `go(renewal('a-stale-token'))`),
    })
    assert.deepEqual([error.kind, cause], ['credentials_refused', 'error_answer'], error.message)
    assert.doesNotMatch(error.message, /accepted/)
  })

  /** The app's own sign-in, which says no with HTTP 200, as GraphQL servers do. */
  const saysNo = { 'POST /graphql': () => ({ body: '{"errors":[{"message":"Wrong password"}]}' }) }
  test('a password that the app refuses with HTTP 200 is told as refused', async t => {
    const { error, cause } = await failed(t, {
      routes: { ...login(`await go(post('/graphql', ada))`), ...saysNo },
    })
    assert.deepEqual(
      [error.kind, cause],
      ['credentials_refused', 'credentials_refused'],
      error.message,
    )
  })
  test('the same when the page then gets a token for a guest', async t => {
    const guest = JSON.stringify({ token: jwt({ sub: 'guest-1', role: 'anonymous' }) })
    const { error, cause } = await failed(t, {
      routes: {
        ...login(`await go(post('/graphql', ada)); await go({ url: '/api/guest' })`),
        ...saysNo,
        'GET /api/guest': () => ({
          headers: { 'content-type': 'application/json' },
          body: guest,
        }),
      },
    })
    assert.equal(cause, 'credentials_refused', error.message)
  })
  test('the same when the page asked for a renewal as it opened, which Kovo refused', async t => {
    const { error, cause } = await failed(t, {
      routes: {
        ...login(`await go(post('/graphql', ada))`, `go(renewal('a-stale-token'))`),
        ...saysNo,
      },
    })
    assert.equal(cause, 'credentials_refused', error.message)
  })
})
