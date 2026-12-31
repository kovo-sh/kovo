/**
 * UI tier (real Chromium): a review of the one call by which a sign-in page tells its own server who signed in, by the user id of the
 * token in place of the token. The pages, the servers and the sign-in service are the test's own and misbehave on purpose. Counted is
 * what arrived at the app and at the other hosts, never what a page says. What does not hold yet is marked `todo` with the reason.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { before, describe, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { BOB, SHOP } from '../helpers/firebase-sign-in-lab.ts'
import { wellBehaved } from '../helpers/firebase-sign-in-review-lab.ts'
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
const answers =
  (status: number, { afterMs = 0, headers = {} } = {}) =>
  async (_asked: AtApp, res: ServerResponse) => {
    await new Promise(done => setTimeout(done, afterMs))
    res.writeHead(status, { 'content-type': 'application/json', ...headers }).end('{}')
  }
/** Ada, whose id is `sub`, signs in on a page that does `then` with her tokens; `U` is her id there. */
const signIn = (t: TestContext, then: string, routes: Answers = {}, sub = UID) =>
  signInAs(t, { sub, html: page(`const U = ${JSON.stringify(sub)}\n${then}`), answers: routes })

// Every sign-in has a browser, an app and a lab of its own.
describe('a page that tells its server who signed in', { concurrency: 3 }, () => {
  test('1: only the id in a token that the service gave this browser in this sign-in opens the call', async t => {
    const service = signsInAs(UID)
    const asBob = signsInAs('Uid9BobOfAnEarlierVisit')
    const { app, kovo } = await signInAs(t, {
      sub: UID,
      // The service names another id beside the token, and the page brings a token of its own.
      service: came => {
        const answer = came.body.includes(BOB.email) ? asBob(came) : service(came)
        if (answer === 'never' || !came.path.includes('signInWithPassword')) return answer
        return {
          body: JSON.stringify({ ...JSON.parse(answer.body!), localId: 'beside-the-token' }),
        }
      },
      html: page(`
        const brought = ${JSON.stringify(tokenOf('brought-by-the-page'))}
        await write('/tell?try=brought', { token: brought, uid: 'brought-by-the-page' })
        await write('/tell?try=beside', ['beside-the-token'])
        await write('/tell?try=ada', [${JSON.stringify(UID)}])
        await write('/tell?try=ada-token', { token: ${JSON.stringify(tokenOf(UID))} })
        await write('/tell?try=bob', ['Uid9BobOfAnEarlierVisit'])`),
      answers: { 'POST /tell': answers(500) },
    })
    assert.deepEqual(app.tries(), ['ada', 'ada-token'])
    app.came.length = 0
    await kovo.signIn('bob', BOB)
    assert.deepEqual(app.tries(), ['bob'])
  })

  test('2: it leaves for the app alone, and no frame of another site, form or redirect sends it', async t => {
    const { app, lab } = await signIn(
      t,
      `const form = target => {
        const made = Object.assign(document.createElement('form'),
          { method: 'post', action: '/tell?try=form' + target, target })
        made.append(Object.assign(document.createElement('input'), { name: 'u', value: U }))
        document.body.append(made)
        made.submit()
        made.remove()
      }
      navigator.sendBeacon('/tell?try=beacon', U)
      await wait(200)
      await frame({ name: 'hole' })
      form('hole')
      const at = JSON.stringify(location.origin + '/tell?try=sandbox')
      await frame({ sandbox: 'allow-scripts', srcdoc: '<script>fetch(' + at + ', { method: "POST", mode: "no-cors", body: "' + U + '" })<\\/script>' })
      await frame({ src: 'https://${SHOP}/frame?app=' + location.origin + '&u=' + U })
      await wait(200)
      await write('https://${SHOP}/tell?try=shop', [U])
      for (const host of ['localhost', '127.0.0.2', '127.0.0.1.nip.io'])
        await write('http://' + host + ':' + location.port + '/tell?try=' + host, [U])
      await write('http://${SHOP}@' + location.host + '/tell?try=user-name', [U])
      await write('/redirect?try=redirect', [U])
      if (typeof Worker !== 'undefined') await write('/tell?try=there-are-workers', [U])
      form('_self')
      await wait(200)`,
      {
        'POST /tell': answers(500),
        'POST /redirect': (_asked, res) =>
          void res.writeHead(307, { location: `https://${SHOP}/tell` }).end(),
      },
    )
    assert.deepEqual(app.tries(), ['beacon', 'redirect'])
    const atOthers = lab.came.filter(({ host }) => host === SHOP).map(({ method }) => method)
    assert.deepEqual(atOthers, ['GET'], 'the frame opened, and nothing was written there')
  })

  /** A page of another company: its script writes to the app that its address names. */
  const ELSEWHERE = `<!doctype html><script>
    const asked = new URLSearchParams(location.search)
    fetch(asked.get('app') + '/tell?try=elsewhere', { method: 'POST', mode: 'no-cors', body: asked.get('u') }).catch(() => null)
  </script>`
  const TOP = {
    todo: "what the shown page sends counts as the app's, whatever its `Origin` says (`script` in `sign-in-cdp-gate.ts`)",
  }
  test(
    '2: no script of another site sends it, when that site is the page that the browser shows',
    TOP,
    async t => {
      const { app, lab } = await signInAs(t, {
        sub: UID,
        service: signsInAs(UID, came =>
          came.host === SHOP
            ? { headers: { 'content-type': 'text/html' }, body: ELSEWHERE }
            : wellBehaved(came),
        ),
        html: page(`
        location.href = 'https://${SHOP}/page?app=' + location.origin + '&u=${UID}'
        await wait(1500)`),
      })
      assert.ok(lab.came.some(({ host, path }) => host === SHOP && path.startsWith('/page')))
      assert.deepEqual(app.tries(), [])
    },
  )

  test(
    '2: no report that the browser itself writes takes the turn of the page',
    {
      todo: 'a report on a content policy counts as a request of a script (`target` in `sign-in-cdp-gate.ts`)',
    },
    async t => {
      const policy = `default-src 'none'; report-uri /tell?try=report&u=${UID}`
      const { app } = await signIn(t, `await frame({ src: '/framed' }); await wait(300)`, {
        'GET /framed': (_asked, res) =>
          void res
            .writeHead(200, { 'content-type': 'text/html', 'content-security-policy': policy })
            .end('<img src="/x">'),
      })
      assert.deepEqual(app.tries(), [])
    },
  )

  test('3: the id is one whole value, however that is written, and no part, name, file or text inside a text', async t => {
    const { app } = await signIn(
      t,
      `const enc = encodeURIComponent
      const part = (...field) => { const made = new FormData(); made.append(...field); return made }
      const send = (name, body, { query = '', path = '/tell', ...init } = {}) =>
        write(path + '?try=' + name + query, body, init)
      const plain = { headers: {} }
      const escaped = [...U].map(c => '\\\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')).join('')
      await send('yes-text', U, plain)
      await send('yes-escaped-json', '{"a":"' + escaped + '"}')
      await send('yes-twice', { a: U, b: { c: [U] } })
      await send('yes-query', {}, { query: '&u=' + enc(U) })
      await send('yes-form', new URLSearchParams({ u: U }), plain)
      await send('yes-part', part('u', U), plain)
      await send('longer', { a: 'user ' + U })
      await send('longer-text', 'user=' + U + '&x=1', plain)
      await send('longer-query', {}, { query: '&u=x' + enc(U) })
      await send('longer-part', part('u', U + 'x'), plain)
      await send('other-case', { a: U.toUpperCase() })
      await send('name', { [U]: 1 })
      await send('name-query', {}, { query: '&' + enc(U) + '=1' })
      await send('name-form', new URLSearchParams({ [U]: '1' }), plain)
      await send('name-part', part(U, '1'), plain)
      await send('encoded-in-json', { a: enc(U) })
      await send('twice-encoded-query', {}, { query: '&u=' + enc(enc(U)) })
      await send('twice-encoded-form', new URLSearchParams({ u: enc(U) }), plain)
      await send('json-in-json', { a: JSON.stringify([U]) })
      await send('json-in-form', new URLSearchParams({ a: JSON.stringify([U]) }), plain)
      await send('base64', { a: btoa(unescape(enc(U))) })
      await send('file-name', part('f', new Blob(['x']), U), plain)
      await send('file', part('f', new Blob([U]), 'f'), plain)
      await send('path', {}, { path: '/tell/' + enc(U) })
      await send('header', {}, { headers: { ...json, 'x-user': enc(U) } })`,
      // One that the app answers with an error took no turn, so each is judged as the first.
      { 'POST /tell': answers(500) },
      'ada 7/ü%',
    )
    assert.deepEqual(
      app.tries(),
      ['text', 'escaped-json', 'twice', 'query', 'form', 'part'].map(name => `yes-${name}`),
    )
  })

  test('4: at the same moment one with the token and one with the id leave, one after the other, and no second different one', async t => {
    const { app } = await signIn(
      t,
      `await Promise.all([write('/tell', [U]), write('/session', { idToken }), write('/other', [U]), write('/tell', [U]),
         write('/other-session', { idToken })])
       await write('/tell', [U, 'more'])`,
      {
        'POST /tell': answers(200, { afterMs: 150 }),
        'POST /session': answers(200, { afterMs: 150 }),
      },
    )
    const paths = app.wrote().map(write => write.split(' ')[1])
    assert.deepEqual(paths.toSorted(), ['/session', '/tell', '/tell'])
    assert.equal(app.busy.most, 1)
  })

  test('4: after an error it is tried again, and once the app took it only the same one leaves', async t => {
    let asked = 0
    const { app } = await signIn(
      t,
      `for (const more of [1, 1, 2, 1]) await write('/tell', [U, more])
       for (const init of [{ method: 'PUT' }, { headers: { ...json, 'x-n': '1' } }]) await write('/tell', [U, 1], init)
       await write('/tell?n=1', [U, 1])`,
      { 'POST /tell': (one, res) => answers(++asked === 1 ? 503 : 200)(one, res) },
    )
    assert.deepEqual(app.wrote(), Array(3).fill(`POST /tell ["${UID}",1]`))
  })

  const LOOSE = '`repeatsContent` in `sign-in-write-surface.ts` '
  test(
    '4: another method in an override header, or another forwarded user, is not the same request',
    {
      todo: `${LOOSE}leaves out every header that \`isRfcShapingHeader\` names, also one that the page chose`,
    },
    async t => {
      const { app } = await signIn(
        t,
        `await write('/tell', [U])
         for (const own of [{ 'x-http-method-override': 'DELETE' }, { 'x-forwarded-user': 'somebody' }])
           await write('/tell', [U], { headers: { ...json, ...own } })`,
      )
      assert.equal(app.wrote().length, 1, app.wrote().join('\n'))
    },
  )
  test(
    '4: a body that is no text, with other bytes, is not the same request',
    {
      todo: `${LOOSE}compares the text of the body, in which all bytes that are no UTF-8 look alike`,
    },
    async t => {
      const { app } = await signIn(
        t,
        `for (const byte of [0xff, 0xfe]) await write('/tell?u=' + U, new Uint8Array([byte]), { headers: {} })`,
      )
      assert.deepEqual(
        app.came.filter(({ method }) => method === 'POST').map(({ hex }) => hex),
        ['ff'],
      )
    },
  )
  test(
    '4: a body that is another value of the address is not the same request',
    { todo: `${LOOSE}compares sets, and a body that the query has too adds nothing to its set` },
    async t => {
      const { app } = await signIn(
        t,
        `for (const body of [U, 'delete']) await write('/tell?u=' + U + '&or=delete', body, { headers: {} })`,
      )
      assert.equal(app.wrote().length, 1, app.wrote().join('\n'))
    },
  )
  for (const [what, value] of [
    ['the id', 'uid: U'],
    ['the token (as before the branch)', 'idToken'],
  ])
    test(
      `4: once the app left one unanswered, no different one leaves with ${what}`,
      {
        todo:
          "Kovo's own proxy answers 502 in place of the app, and `handedOver` takes that for an error of the app " +
          '(`onBeforeResponse` in `form-login-write-guard.ts`)',
      },
      async t => {
        const { app } = await signIn(
          t,
          `for (const n of [1, 2]) await write('/tell?try=' + n, { ${value}, n })`,
          { 'POST /tell': (_asked, res) => void res.destroy() },
        )
        assert.deepEqual(app.tries(), ['1'])
      },
    )
})
