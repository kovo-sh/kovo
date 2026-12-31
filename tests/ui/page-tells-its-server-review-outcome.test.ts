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
import { ADA } from '../helpers/firebase-sign-in-lab.ts'
import {
  page,
  signInAs,
  signsInAs,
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
  for (const [what, calls] of [
    [
      'the id',
      `await write('/tell?try=password', { who: WHO, password })
       await write('/tell?try=password-not-shown&u=' + U + '&e=' + email, new Blob([password]))
       await write('/tell?try=renewal-token', { who: WHO, note: 'r=' + refreshToken + ';' })
       await write('/tell?try=renewal-token-header', WHO, { headers: { ...json, 'x-note': 'r=' + refreshToken } })
       await write('/tell?try=neither', WHO)`,
    ],
    [
      'the token (as before the branch)',
      `await write('/tell?try=password', { idToken, password })
       await write('/tell?try=renewal-token', { refreshToken })
       await write('/tell?try=neither', { idToken })`,
    ],
  ] as const)
    test(`7: neither the password nor the renewal token leaves with ${what}`, async t => {
      const { app } = await signIn(t, calls, { 'POST /tell': answers(500) })
      assert.deepEqual(app.tries(), ['neither'])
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
  for (const [policy, session] of [
    ['origin', ['sid']],
    // The browser says of such a form only that it comes from `null`, as it does of one in another site's sandbox.
    ['no-referrer', undefined],
  ] as const)
    test(`8: a page (Referrer-Policy: ${policy}) that names its user and then posts a form with its token ${session ? 'gets' : 'does not get'} its session`, async t => {
      const { ended } = await signIn(
        t,
        `document.head.append(Object.assign(document.createElement('meta'), { name: 'referrer', content: '${policy}' }))
       await write('/presence', { user: WHO })
       const form = Object.assign(document.createElement('form'), { method: 'post', action: '/session' })
       form.append(Object.assign(document.createElement('input'), { name: 'token', value: idToken }))
       document.body.append(form)
       form.submit()
       await wait(1000)`,
        { 'POST /session': answers(303, { headers: { ...COOKIE, location: '/home' } }) },
      )
      const cookies =
        ended.kind === 'signed_in' && ended.cookies.length > 0 ? ended.cookies : undefined
      assert.deepEqual(cookies, session)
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
