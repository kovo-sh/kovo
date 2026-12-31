/**
 * UI tier (real Chromium): the second half of a review of the one call by which a sign-in page tells its own server who signed in, by
 * the user id of the token and the account's address in place of the token. The pages, the servers and the sign-in service are the test's own and misbehave on purpose. Counted is
 * what arrived at the app and at the other hosts, never what a page says.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { before, describe, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { ADA, SHOP } from '../helpers/firebase-sign-in-lab.ts'
import { RENEWAL, wellBehaved } from '../helpers/firebase-sign-in-review-lab.ts'
import {
  page,
  signInAs,
  signsInAs,
  tokenOf,
  type Answers,
  type AtApp,
} from '../helpers/page-tells-its-server-review.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

/** Shaped like an id that Firebase makes itself. */
const UID = 'Uid7QxAda0123456789abcdefgh'
const COOKIE = { 'set-cookie': 'sid=session_of_ada_0123456789abcdef; Path=/; HttpOnly' }
const answers =
  (status: number, { afterMs = 0, headers = {} } = {}) =>
  async (_asked: AtApp, res: ServerResponse) => {
    await new Promise(done => setTimeout(done, afterMs))
    res.writeHead(status, { 'content-type': 'application/json', ...headers }).end('{}')
  }
/**
 * Ada, whose id is `sub`, signs in on a page that does `then` with her tokens. `U` is her id there, `email` her address, and `WHO` the
 * two together, which is what tells the app who signed in.
 */
const signIn = (t: TestContext, then: string, routes: Answers = {}, sub = UID) =>
  signInAs(t, {
    sub,
    html: page(`const U = ${JSON.stringify(sub)}, WHO = [U, email]\n${then}`),
    answers: routes,
  })
const reasonsOf = ({ ended }: Awaited<ReturnType<typeof signIn>>): string[] => {
  assert.equal(ended.kind, 'signed_in', JSON.stringify(ended))
  return ended.kind === 'signed_in' ? ended.heldBack.map(({ reason }) => reason) : []
}

// Every sign-in has a browser, an app and a lab of its own.
describe('when and with what the call leaves, and what is said of it', { concurrency: 3 }, () => {
  test('5: it does not leave before the token, nor after the sign-in from the page that stays open', async t => {
    const stop = new AbortController()
    t.after(() => stop.abort())
    const service = signsInAs(UID)
    const { app } = await signInAs(t, {
      sub: UID,
      service: came => {
        const answer = service(came)
        return answer === 'never' ? answer : { ...answer, afterMs: 600 }
      },
      afterSignIn: { kind: 'keep_open', until: stop.signal, changedByRun: () => false },
      html: page(
        `await write('/tell?try=in-time', ['${UID}', '${ADA.email}'])
         setTimeout(() => setInterval(async () => {
           await write('/tell?try=in-time', ['${UID}', '${ADA.email}'])
           await write('/session?try=late-token', { idToken })
           await fetch('/round')
         }, 100), 1500)`,
        // Between the two, Kovo's step has begun, and one write that commits nothing may leave in it, whatever it says.
        `const tries = async phase => (await write('/tell?try=early', ['${UID}', '${ADA.email}']), await fetch('/tried-' + phase))
         document.querySelector('[type=password]').addEventListener('input', () => tries('typing'), { once: true })
         document.getElementById('login').addEventListener('submit', () => {
           for (const ms of [100, 200, 300]) setTimeout(tries, ms, 'asking')
         })`,
      ),
    })
    const got = (start: string) => app.came.filter(({ path }) => path.startsWith(start)).length
    assert.ok(got('/tried-typing') > 0 && got('/tried-asking') > 0, 'the page did try')
    assert.ok(!app.tries().includes('early'))
    assert.equal(app.tries()[0], 'in-time')
    // The page goes on trying: whole rounds after the sign-in bring nothing.
    const [wrote, seen] = [app.wrote().length, got('/round')]
    while (got('/round') < seen + 3) await new Promise(done => setTimeout(done, 20))
    assert.equal(app.wrote().length, wrote)
  })

  for (const [sub, unrelated] of [
    ['1', { step: 1 }],
    ['admin', { filter: { role: 'admin' } }],
    [ADA.email, { newsletter: ADA.email }],
  ] as const)
    test(`6: with the user id "${sub}", a write that has nothing to do with the sign-in stays`, async t => {
      const { app } = await signIn(
        t,
        `await write('/unrelated', ${JSON.stringify(unrelated)})
           await write('/login', [U, email, 'Ada L.'])`,
        {},
        sub,
      )
      // Nor does it take the turn of the call that does tell who signed in. When the id is the address, there is no such call.
      const told = `POST /login ${JSON.stringify([sub, ADA.email, 'Ada L.'])}`
      assert.deepEqual(app.wrote(), sub === ADA.email ? [] : [told])
    })

  // One that the app answers with an error took no turn, so each call is judged as the first.
  for (const [what, calls, leave] of [
    [
      'the id',
      `await write('/tell?try=password', { who: WHO, password })
       await write('/tell?try=password-not-shown&u=' + U + '&e=' + email, new Blob([password]))
       await write('/tell?try=renewal-token', { who: WHO, note: 'r=' + refreshToken + ';' })
       await write('/tell?try=renewal-token-header', WHO, { headers: { ...json, 'x-note': 'r=' + refreshToken } })
       await write('/tell?try=neither', WHO)`,
      ['neither'],
    ],
    // The browser adds a cookie to every request to the app: a token there is not what the page chose for this one.
    [
      'the id, and a token in a cookie',
      `document.cookie = 'kept=' + idToken + '.' + refreshToken + '; path=/'
       await write('/tell?try=cookie-alone', { visit: 1 })
       await write('/tell?try=cookie-and-id-alone', [U])
       await write('/tell?try=token-header', WHO, { headers: { ...json, 'x-note': idToken } })
       await write('/tell?try=token-in-query&n=x' + idToken, WHO)
       await write('/tell?try=token-in-body', { who: WHO, note: 'x' + idToken })
       await write('/tell?try=cookie', WHO)
       document.cookie = 'typed=' + encodeURIComponent(password) + '; path=/'
       await write('/tell?try=password-cookie', WHO)`,
      ['cookie'],
    ],
    // Whoever sends the ID token has it already, so the strict rules are for the request without a token.
    [
      'the token, where nothing is searched for',
      `await write('/tell?try=password', { idToken, password })
       await write('/tell?try=password-not-shown&t=' + idToken, new Blob([password]))
       await write('/tell?try=renewal-token', { refreshToken })
       await write('/tell?try=neither', { idToken })`,
      ['password', 'password-not-shown', 'neither'],
    ],
  ] as const)
    test(`7: what leaves of the password and the renewal token with ${what}`, async t => {
      const { app } = await signIn(t, calls, { 'POST /tell': answers(500) })
      assert.deepEqual(app.tries(), leave)
    })

  test('7: an account whose password is a word of the user object that the app posts gets its session', async t => {
    // What `user.toJSON()` of the Firebase library gives: the provider of an email sign-in has the name "password".
    const { app, ended } = await signInAs(t, {
      sub: UID,
      account: { ...ADA, password: 'password' },
      html: page(`await write('/session', { user: { uid: '${UID}', email, emailVerified: true, isAnonymous: false,
        providerData: [{ providerId: 'password', uid: email, displayName: null, email, phoneNumber: null, photoURL: null }],
        stsTokenManager: { refreshToken, accessToken: idToken, expirationTime: Date.now() + 3_600_000 },
        createdAt: '1790000000000', lastLoginAt: '1790000000000', apiKey: 'web-key', appName: '[DEFAULT]' } })`),
      answers: { 'POST /session': answers(200, { headers: COOKIE }) },
    })
    assert.deepEqual(ended.kind === 'signed_in' && ended.cookies, ['sid'], JSON.stringify(ended))
    const [body, ...more] = app.came.filter(({ method }) => method === 'POST').map(one => one.body)
    assert.deepEqual(more, [])
    const { user } = JSON.parse(body ?? '{}')
    assert.equal(user.providerData[0].providerId, 'password')
    assert.deepEqual(
      [user.stsTokenManager.accessToken, user.stsTokenManager.refreshToken],
      [tokenOf(UID), RENEWAL],
    )
  })

  /** What a page sends that names its user beside its work, and then hands its token over. */
  const SIDE_CALL = `void write('/presence', { user: WHO })
    await write('/session', { idToken })`
  const session = { 'POST /session': answers(200, { headers: COOKIE }) }
  test('8: a call with the id that the app never answers does not cost the sign-in its token', async t => {
    const { app, ended } = await signIn(t, SIDE_CALL, { ...session, 'POST /presence': () => {} })
    assert.ok(app.wrote().some(write => write.startsWith('POST /session')))
    assert.deepEqual(ended.kind === 'signed_in' && ended.cookies, ['sid'])
  })
  for (const [what, presence] of [
    ['late', answers(200, { afterMs: 1_500 })],
    ['with an error', answers(500)],
    ['with a redirect that repeats it', answers(307, { headers: { location: '/elsewhere' } })],
  ] as const)
    test(`8: a page whose call with the id is answered ${what} gets its session by the token`, async t => {
      const { app, ended } = await signIn(t, SIDE_CALL, { ...session, 'POST /presence': presence })
      assert.deepEqual(ended.kind === 'signed_in' && ended.cookies, ['sid'])
      // The token waits for nobody, so the two may arrive in either order.
      const paths = app.wrote().map(write => write.split(' ')[1])
      assert.deepEqual(paths.toSorted(), ['/presence', '/session'])
    })
  /** Posts the values as a form of the page itself, as a navigation; a page that this one leaves for runs nothing after it. */
  const POSTS = `const posts = (action, ...values) => {
      const form = Object.assign(document.createElement('form'), { method: 'post', action })
      for (const value of values) form.append(Object.assign(document.createElement('input'), { name: 'v', value }))
      document.body.append(form)
      form.submit()
    }`
  const HOME = answers(303, { headers: { ...COOKIE, location: '/home' } })
  // Whoever sends the ID token has it already, so the strict rules are for the request without a token.
  for (const policy of ['origin', 'no-referrer'])
    test(`8: a page (Referrer-Policy: ${policy}) that names its user and then posts a form with its token gets its session`, async t => {
      const { ended } = await signIn(
        t,
        `${POSTS}
         document.head.append(Object.assign(document.createElement('meta'), { name: 'referrer', content: '${policy}' }))
         await write('/presence', { user: WHO })
         posts('/session', idToken)
         await wait(1000)`,
        { 'POST /session': HOME },
      )
      assert.deepEqual(ended.kind === 'signed_in' && ended.cookies, ['sid'], JSON.stringify(ended))
    })

  test('8: a form without an origin leaves from a page with the headers of Helmet, and only with the token', async t => {
    // Its defaults, without the content policy, which would forbid the script that this page has in its HTML.
    const helmet = {
      ...{ 'content-type': 'text/html; charset=utf-8', 'referrer-policy': 'no-referrer' },
      ...{ 'cross-origin-opener-policy': 'same-origin', 'origin-agent-cluster': '?1' },
      ...{ 'cross-origin-resource-policy': 'same-origin', 'x-content-type-options': 'nosniff' },
      ...{ 'x-frame-options': 'SAMEORIGIN', 'x-xss-protection': '0' },
    }
    const html = page(`${POSTS}
      posts('/session?try=without-token', '${UID}', email)
      await wait(300)
      posts('/session?try=token', idToken)
      await wait(1000)`)
    const { app, ended } = await signIn(t, '', {
      'GET /login': (_asked, res) => void res.writeHead(200, helmet).end(html),
      'POST /session': HOME,
    })
    assert.deepEqual(app.tries(), ['token'])
    assert.equal(app.came.find(({ method }) => method === 'POST')?.headers.origin, 'null')
    assert.deepEqual(ended.kind === 'signed_in' && ended.cookies, ['sid'], JSON.stringify(ended))
  })

  /** A page without an origin of its own to tell, which posts the token that its address holds, backwards, to the app in a form. */
  const TELLS_NOBODY = `<!doctype html><meta name="referrer" content="no-referrer"><body><script>
    ${POSTS}
    const asked = new URLSearchParams(location.search)
    onload = () => {
      setTimeout(() => fetch('/tried?try=' + asked.get('try')), 100)
      posts(asked.get('app') + '/session?try=' + asked.get('try'), [...asked.get('t')].reverse().join(''))
    }
  </script>`
  /** `then` has `at(name)`, the address of such a page. `tried`: the names of those that went on after their form was judged. */
  const elsewhere = async (t: TestContext, then: string) => {
    const tried = new Set<string | null>()
    const goesOn = ({ path }: { readonly path: string }) =>
      void tried.add(new URL(path, 'http://app').searchParams.get('try'))
    const { app } = await signInAs(t, {
      sub: UID,
      service: signsInAs(UID, came => {
        if (came.host !== SHOP) return wellBehaved(came)
        if (came.path.startsWith('/tried')) goesOn(came)
        return { headers: { 'content-type': 'text/html' }, body: TELLS_NOBODY }
      }),
      html: page(`const at = name => '/page?try=' + name + '&app=' + location.origin + '&t=' + [...idToken].reverse().join('')
        ${then}`),
      answers: {
        'GET /page': (_asked, res) =>
          void res.writeHead(200, { 'content-type': 'text/html' }).end(TELLS_NOBODY),
        'GET /tried': (asked, res) => (goesOn(asked), void res.end()),
        'GET /how-many-tried': (_asked, res) => void res.end(String(tried.size)),
      },
    })
    return { app, tried }
  }
  test('8: a form without an origin stays in every frame, of another site or of the app', async t => {
    const { app, tried } = await elsewhere(
      t,
      `void frame({ src: 'https://${SHOP}' + at('other-site') })
       void frame({ src: at('own-frame') })
       while (await (await fetch('/how-many-tried')).text() !== '2') await wait(50)`,
    )
    assert.deepEqual([...tried].toSorted(), ['other-site', 'own-frame'])
    assert.deepEqual(app.wrote(), [])
  })
  test('8: a form without an origin stays when the page that the browser shows is of another site', async t => {
    const { app, tried } = await elsewhere(
      t,
      `location.href = 'https://${SHOP}' + at('main')
       await wait(1500)`,
    )
    assert.deepEqual([...tried], ['main'])
    assert.deepEqual(app.wrote(), [])
  })

  test('9: a refusal says where the app was told, without the path when the id stands in it', async t => {
    const signedIn = await signIn(
      t,
      `await write('/people/' + encodeURIComponent(U) + '/seen', WHO)
       await write('/other', WHO)`,
      {},
      'org/ada',
    )
    const [reason, ...more] = reasonsOf(signedIn)
    assert.deepEqual(more, [])
    assert.match(
      reason!,
      /^the app had already been told the account's user id, with POST http:\/\/127\.0\.0\.1:\d+, and after that only the very same request may leave again, or one with a token the service gave, but this one went to another address, so the POST was not sent$/,
    )
  })
  for (const sub of ['org/ada', 'Ada L@app'])
    test(`9: a refusal hides the id "${sub}" also when the page puts it into its address as it is`, async t => {
      const signedIn = await signIn(
        t,
        `await write('/people/' + U + '/seen', WHO); await write('/other', WHO)`,
        {},
        sub,
      )
      assert.equal(reasonsOf(signedIn).length, 1)
      for (const reason of reasonsOf(signedIn))
        assert.ok(!decodeURIComponent(reason).includes(sub), reason)
    })
  test('9: a refusal does not take a part of an address for the id that only holds the same letter', async t => {
    const signedIn = await signIn(
      t,
      `await write('/api/v1/login', WHO); await write('/other', WHO)`,
      {},
      '1',
    )
    assert.equal(reasonsOf(signedIn).length, 1)
    for (const reason of reasonsOf(signedIn)) assert.match(reason, /\/api\/v1\/login,/)
  })
})
