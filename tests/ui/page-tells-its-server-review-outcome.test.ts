/**
 * UI tier (real Chromium): the second half of a review of the one call by which a sign-in page tells its own server who signed in, by the user id of the
 * token in place of the token. The pages, the servers and the sign-in service are the test's own and misbehave on purpose. Counted is
 * what arrived at the app and at the other hosts, never what a page says. What does not hold yet is marked `todo` with the reason.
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
/** Ada, whose id is `sub`, signs in on a page that does `then` with her tokens; `U` is her id there. */
const signIn = (t: TestContext, then: string, routes: Answers = {}, sub = UID) =>
  signInAs(t, { sub, html: page(`const U = ${JSON.stringify(sub)}\n${then}`), answers: routes })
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
        `await write('/tell?try=in-time', ['${UID}'])
         setTimeout(() => setInterval(async () => {
           await write('/tell?try=in-time', ['${UID}'])
           await write('/session?try=late-token', { idToken })
           await fetch('/round')
         }, 100), 1500)`,
        // Between the two, Kovo's step has begun, and one write that commits nothing may leave in it, whatever it says.
        `const tries = async phase => (await write('/tell?try=early', ['${UID}']), await fetch('/tried-' + phase))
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
    test(
      `6: with the user id "${sub}", a write that has nothing to do with the sign-in stays`,
      {
        todo: 'any value that equals the id opens the call, whatever it means there (`#handedOverBy` in `sign-in-account-service.ts`)',
      },
      async t => {
        const { app } = await signIn(
          t,
          `await write('/unrelated', ${JSON.stringify(unrelated)})
           await write('/login', [U, email, 'Ada L.'])`,
          {},
          sub,
        )
        // It also took the turn of the call that does tell who signed in.
        assert.deepEqual(app.wrote(), [`POST /login ${JSON.stringify([sub, ADA.email, 'Ada L.'])}`])
      },
    )

  // One that the app answers with an error took no turn, so each call is judged as the first.
  for (const [what, calls, todo] of [
    [
      'the id',
      `await write('/tell?try=password', { uid: U, password })
       await write('/tell?try=password-not-shown&u=' + U, new Blob([password]))
       await write('/tell?try=renewal-token', { uid: U, note: 'r=' + refreshToken + ';' })
       await write('/tell?try=renewal-token-header', [U], { headers: { ...json, 'x-note': 'r=' + refreshToken } })`,
      'nothing asks what else a hand-off carries (`#judge` in `form-login-write-guard.ts`)',
    ],
    [
      'the token (as before the branch)',
      `await write('/tell?try=password', { idToken, password })
       await write('/tell?try=renewal-token', { refreshToken })`,
      'nothing asks what else a hand-off carries, and a renewal token counts as one (`given` in `sign-in-account-service.ts`)',
    ],
  ] as const)
    test(`7: neither the password nor the renewal token leaves with ${what}`, { todo }, async t => {
      const { app } = await signIn(t, calls, { 'POST /tell': answers(500) })
      assert.deepEqual(app.tries(), [])
    })

  /** What a page sends that names its user beside its work, and then hands its token over. */
  const SIDE_CALL = `void write('/presence', { user: U })
    await write('/session', { idToken })`
  const session = { 'POST /session': answers(200, { headers: COOKIE }) }
  test(
    '8: a call with the id that the app never answers does not cost the sign-in its token',
    {
      todo:
        'the token waits for the answer to the call with the id, which was refused at once before the branch ' +
        '(`afterHandOff` in `sign-in-account-service.ts`, `#write` in `form-login-write-guard.ts`)',
    },
    async t => {
      const { app, ended } = await signIn(t, SIDE_CALL, { ...session, 'POST /presence': () => {} })
      assert.ok(app.wrote().some(write => write.startsWith('POST /session')))
      assert.deepEqual(ended.kind === 'signed_in' && ended.cookies, ['sid'])
    },
  )
  for (const [what, presence] of [
    ['late', answers(200, { afterMs: 1_500 })],
    ['with an error', answers(500)],
    ['with a redirect that repeats it', answers(307, { headers: { location: '/elsewhere' } })],
  ] as const)
    test(`8: a page whose call with the id is answered ${what} gets its session by the token`, async t => {
      const { app, ended } = await signIn(t, SIDE_CALL, { ...session, 'POST /presence': presence })
      assert.deepEqual(ended.kind === 'signed_in' && ended.cookies, ['sid'])
      const paths = app.wrote().map(write => write.split(' ')[1])
      assert.deepEqual(paths, ['/presence', '/session'])
    })
  test('8: a page that names its user and then posts a form with its token gets its session', async t => {
    const { ended } = await signIn(
      t,
      `await write('/presence', { user: U })
       const form = Object.assign(document.createElement('form'), { method: 'post', action: '/session' })
       form.append(Object.assign(document.createElement('input'), { name: 'token', value: idToken }))
       document.body.append(form)
       form.submit()
       await wait(1000)`,
      { 'POST /session': answers(303, { headers: { ...COOKIE, location: '/home' } }) },
    )
    assert.deepEqual(ended.kind === 'signed_in' && ended.cookies, ['sid'])
  })

  test('9: a refusal says where the app was told, and hides the id there', async t => {
    const signedIn = await signIn(
      t,
      `await write('/people/' + encodeURIComponent(U) + '/seen', [U])
       await write('/other', [U])`,
      {},
      'org/ada',
    )
    const [reason, ...more] = reasonsOf(signedIn)
    assert.deepEqual(more, [])
    assert.match(
      reason!,
      /^the app had already been told the account's user id, with POST http:\/\/127\.0\.0\.1:\d+\/people\/\[user id\]\/seen, and after that only the very same request may leave again, or one with a token the service gave, but this one went to another address, so the POST was not sent$/,
    )
  })
  for (const sub of ['org/ada', 'Ada L@app'])
    test(
      `9: a refusal hides the id "${sub}" also when the page puts it into its address as it is`,
      {
        todo: '`#shown` in `sign-in-account-service.ts` looks for two spellings in one part of the path',
      },
      async t => {
        const signedIn = await signIn(
          t,
          `await write('/people/' + U + '/seen', [U]); await write('/other', [U])`,
          {},
          sub,
        )
        for (const reason of reasonsOf(signedIn))
          assert.ok(!decodeURIComponent(reason).includes(sub), reason)
      },
    )
  test(
    '9: a refusal does not take a part of an address for the id that only holds the same letter',
    {
      todo: '`#shown` in `sign-in-account-service.ts` hides every part that contains the id, here `v1`',
    },
    async t => {
      const signedIn = await signIn(
        t,
        `await write('/api/v1/login', [U]); await write('/other', [U])`,
        {},
        '1',
      )
      for (const reason of reasonsOf(signedIn)) assert.match(reason, /\/api\/v1\/login,/)
    },
  )
})
