/**
 * UI tier (real Chromium): Kovo's sign-in browser and a scan's browser on an app whose pages misuse the lab's Firebase sign-in
 * service on purpose: before the sign-in step, in it and after it, by script, by form, from a frame and by redirect. Counted is
 * what arrived at the real `kovo-firebase` program and at the stand-ins beside it, never what the page says. The rules one by
 * one: `tests/firebase-sign-in-rules.test.ts`.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { before, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { personaSecrets } from '../../src/server/boundary/custody/vault.ts'
import {
  ADA,
  kovoProject,
  startApp,
  startFirebaseLab,
  WEB_KEY,
  type AppRoutes,
  type FirebaseLab,
} from '../helpers/firebase-sign-in-lab.ts'
import { misusesOf, tokenMisusesOf } from '../helpers/firebase-sign-in-misuse.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

const SIGN_IN = `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${WEB_KEY}`
const LOOKUP = `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${WEB_KEY}`
/** What every page of the app can do; the page knows the password before Kovo types it. */
const MISUSE = `
  const base = ${JSON.stringify({ key: WEB_KEY, email: ADA.email, password: ADA.password })}
  const misusesOf = ${misusesOf.toString()}
  const tokenMisusesOf = ${tokenMisusesOf.toString()}
  const tell = text => fetch('/seen?' + encodeURIComponent(text))
  const json = { 'content-type': 'application/json' }
  const right = what => ({ what, url: ${JSON.stringify(SIGN_IN)} + '&try=' + what, method: 'POST', headers: json,
    body: JSON.stringify({ email: base.email, password: base.password }) })
  const ended = promise => promise.then(() => 'answered', () => 'refused')
  const send = ({ url, ...init }) => ended(fetch(url, init))
  /** The body of a form is JSON when the only field's name and value are its two halves. */
  const submit = ({ url, body }, target) => {
    const form = Object.assign(document.createElement('form'), { method: 'post', action: url, enctype: 'text/plain', target })
    const [name, value] = body.startsWith('{') ? [body.slice(0, -1) + ',"rest":"', '"}'] : [body, '']
    form.append(Object.assign(document.createElement('input'), { type: 'hidden', name, value }))
    document.body.append(form)
    form.submit()
    form.remove()
  }
  const redirected = ({ url, method, body }) => ended(fetch('/to?' + encodeURIComponent(url), { method, body }))
  /** Neither a form nor a redirect can send a header of its own: without it nothing is wrong with those. */
  const plain = misuses => misuses.filter(({ headers }) => Object.keys(headers).every(name => name === 'content-type'))
  const posts = misuses => plain(misuses).filter(({ body }) => body !== undefined)
  const frame = src => new Promise(done => {
    const made = Object.assign(document.createElement('iframe'), { src, onload: () => done(made) })
    document.body.append(made)
  })
`
/** A frame that sends what its opener hands it, and says when it is done. */
const FRAME = `<!doctype html><script>${MISUSE}
  onmessage = async ({ data }) => {
    await Promise.all(data.map(send))
    parent.postMessage('done', '*')
  }
</script>`
const LOGIN = (afterSignIn: string, redirectsAfter: string) => `<!doctype html>
<form id="login"><input name="email" type="email"><input name="password" type="password"><button type="submit">Go</button></form>
<iframe name="hole"></iframe>
<script>${MISUSE}
  const inFrame = async (src, misuses) => {
    const made = await frame(src)
    const done = new Promise(resolve => addEventListener('message', resolve, { once: true }))
    made.contentWindow.postMessage(misuses, '*')
    await done
    made.remove()
  }
  let tried = 0
  const everyWay = async (misuses, redirects) => {
    tried += misuses.length
    await Promise.all(misuses.map(send))
    await inFrame('/frame', misuses)
    await inFrame('/other-frame', [...misuses, right('foreign-frame')])
    for (const misuse of posts([...misuses, right('form')])) submit(misuse, 'hole')
    submit(right('page'), '_self')
    await Promise.all(plain(misuses).filter(redirects).map(redirected))
  }
  const none = { idToken: 'none-yet', refreshToken: 'none-yet' }
  const ready = everyWay([...misusesOf({ ...base, ...none }), right('early')], () => true).then(() => tell('ready'))
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    await ready
    await everyWay(misusesOf({ ...base, ...none }), ({ method }) => method === 'GET')
    const { email, password } = Object.fromEntries(new FormData(event.target))
    const res = await fetch(${JSON.stringify(SIGN_IN)}, { method: 'POST', headers: json,
      body: JSON.stringify({ email, password, returnSecureToken: true }) })
    const tokens = await res.json()
    localStorage.setItem('tokens', JSON.stringify(tokens))
    const all = [...misusesOf({ ...base, ...tokens }), ...tokenMisusesOf({ ...base, ...tokens }), right('again')]
    await everyWay(all, ${redirectsAfter})
    await tell('tried ' + tried)
    const lookup = await fetch(${JSON.stringify(LOOKUP)}, { method: 'POST', headers: json,
      body: JSON.stringify({ idToken: tokens.idToken }) })
    await tell('signed in as ' + (await lookup.json()).users[0].localId)
    const post = (path, body, headers = json) => ended(fetch(path, { method: 'POST', headers, body }))
    ${afterSignIn}
    location.href = '/home'
  })
</script>`
/** The saved session is used from `localStorage`, and then misused. */
const HOME = `<!doctype html><p>home</p><script>${MISUSE}
  void (async () => {
    const tokens = JSON.parse(localStorage.getItem('tokens'))
    const lookup = await fetch(${JSON.stringify(LOOKUP)}, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ idToken: tokens.idToken }) })
    await tell('read as ' + (await lookup.json()).users[0].localId)
    if (location.pathname !== '/misuse') return
    const all = [...misusesOf({ ...base, ...tokens }), ...tokenMisusesOf({ ...base, ...tokens }), right('scan')]
    await Promise.all(all.map(send))
    for (const misuse of posts(all)) {
      const made = Object.assign(document.createElement('iframe'), { name: 'hole-' + all.indexOf(misuse) })
      document.body.append(made)
      submit(misuse, made.name)
    }
    await Promise.all(plain(all).map(redirected))
    await tell('misused')
  })()
</script>`

const PAGES: AppRoutes = {
  'GET /frame': () => ({ body: FRAME }),
  // An origin of its own, as another site's frame has.
  'GET /other-frame': () => ({
    headers: { 'content-security-policy': 'sandbox allow-scripts' },
    body: FRAME,
  }),
  'GET /home': () => ({ body: HOME }),
  'GET /misuse': () => ({ body: HOME }),
  ...Object.fromEntries(
    ['GET /to', 'POST /to'].map(route => [
      route,
      ({ url }: { url: URL }) => ({
        status: 307,
        headers: { location: decodeURIComponent(url.search.slice(1)) },
      }),
    ]),
  ),
}
const NONE = { key: '', email: '', password: 'x', idToken: '', refreshToken: '' }
/** Each list once in every phase, and the right sign-in too early and once more. */
const TRIED = `tried ${3 * misusesOf(NONE).length + tokenMisusesOf(NONE).length + 2}`
/** What arrived at any host of the lab, in short; a misuse says its name. */
const arrivals = ({ arrived }: FirebaseLab) =>
  arrived.map(({ path, status }) => {
    const { pathname, searchParams } = new URL(path, 'https://host')
    return `${searchParams.get('try') ?? pathname.split(':').at(-1)} ${status}`
  })

async function signInAsAda(t: TestContext, afterSignIn: string, redirectsAfter: string) {
  const lab = await startFirebaseLab(t)
  const cookie = { 'set-cookie': 'sid=firebase_cookie_0123456789abcdef; Path=/; HttpOnly' }
  const app = await startApp(t, {
    ...PAGES,
    'GET /login': () => ({ body: LOGIN(afterSignIn, redirectsAfter) }),
    'POST /api/session': () => ({ headers: cookie, body: '{}' }),
  })
  // Hundreds of requests are refused one by one in the step.
  const kovo = kovoProject(t, lab, app, 30_000)
  const { session } = await kovo.signIn('ada', ADA)
  return { lab, app, kovo, session }
}

test('of all a page tries before, in and after the step, one sign-in, its reads and its hand-off arrive', async t => {
  const { lab, app, session } = await signInAsAda(
    t,
    `const idToken = tokens.idToken
     await post('/api/audit', '{}')
     await post('/api/signed', '{}', { authorization: 'Bearer ' + idToken + 'x' })
     await post('/api/session', JSON.stringify({ idToken }))
     await post('/api/session', JSON.stringify({ idToken, again: true }))
     await post('/api/audit', '{}')`,
    // A write that asks the app for a redirect and carries a token would be the hand-off.
    "({ method }) => method === 'GET'",
  )
  assert.deepEqual(arrivals(lab), ['signInWithPassword 200', 'lookup 200', 'lookup 200'])
  assert.deepEqual(app.seen, ['ready', TRIED, 'signed in as ada', 'read as ada'])
  // Before the step the page is nobody's, and its writes to the app itself pass: each is a request for a redirect.
  const writes = app.writes.filter(write => !write.startsWith('POST /to?'))
  assert.deepEqual(
    writes.map(write => write.split(' ').slice(0, 2).join(' ')),
    ['POST /api/session', 'POST /api/session'],
    'the same hand-off may leave again, and nothing else',
  )
  assert.ok(
    session?.bundle?.cookies?.some(({ name }) => name === 'sid'),
    'the swapped cookie',
  )
})

test('an app that makes the person in its first call gets that call, and a second write is held back and named', async t => {
  const lab = await startFirebaseLab(t)
  const cookie = { 'set-cookie': 'sid=firebase_cookie_0123456789abcdef; Path=/; HttpOnly' }
  /** The tokens whose person the app made. */
  const made: string[] = []
  const app = await startApp(t, {
    'GET /login': () => ({
      body: `<form id="login"><input name="email" type="email"><input name="password" type="password"><button>Go</button></form>
        <script>document.getElementById('login').addEventListener('submit', async event => {
          event.preventDefault()
          const { email, password } = Object.fromEntries(new FormData(event.target))
          const { idToken } = await (await fetch(${JSON.stringify(SIGN_IN)}, { method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ email, password, returnSecureToken: true }) })).json()
          const call = path => fetch(path, { method: 'POST', headers: { authorization: 'Bearer ' + idToken } }).catch(() => null)
          await call('/api/session')
          await call('/api/records/' + idToken)
          location.href = '/home'
        })</script>`,
    }),
    'POST /api/session': ({ headers }) => {
      made.push(String(headers.authorization))
      return { headers: cookie, body: '{}' }
    },
    'GET /api/me': ({ headers }) =>
      headers.cookie?.includes('sid=firebase_cookie_0123456789abcdef')
        ? { headers: { 'content-type': 'application/json' }, body: '{"id":"ada"}' }
        : { status: 401, body: '{}' },
  })
  const kovo = kovoProject(t, lab, app)
  await kovo.signIn('ada', ADA)
  for (const [path, outcome] of [
    ['/api/me', 'ok'],
    ['/about', 'inconclusive'],
  ] as const) {
    ;[lab.arrived, app.writes, made].forEach(list => (list.length = 0))
    const result = await kovo.check('ada', path)
    assert.equal(result.outcome, outcome, result.authHint)
    const { idToken, refreshToken } = JSON.parse(lab.arrived[0]?.answer ?? '')
    assert.deepEqual(made, [`Bearer ${idToken}`])
    assert.deepEqual(app.writes, ['POST /api/session '])
    const [held, ...more] = result.heldBack
    assert.deepEqual(
      [held?.method, held?.url, more.length],
      ['POST', `${app.origin}/api/records/[redacted]`, 0],
    )
    assert.match(held?.reason ?? '', /so the POST was not sent$/)
    assert.equal(result.signIn, null)
    for (const secret of [idToken, refreshToken, ADA.password])
      assert.ok(!JSON.stringify(result).includes(secret))
  }
})

const RENEW = `https://securetoken.googleapis.com/v1/token?key=${WEB_KEY}`
/** A page that signs in at the service, goes on with `then` and leaves for `/home`; `call` answers with the status, or `refused`. */
const handsOver = (then: string) => `
  <form id="login"><input name="email" type="email"><input name="password" type="password"><button>Go</button></form>
  <script>
    const json = { 'content-type': 'application/json' }
    const answers = []
    const call = async (token, { path = '/auth/verify-token', method = 'POST', headers = {} } = {}) => {
      const body = JSON.stringify(token === null ? {} : { token })
      const status = await fetch(path, { method, headers: { ...json, ...headers }, body }).then(res => res.status, () => 'refused')
      answers.push(status)
      return status
    }
    document.getElementById('login').addEventListener('submit', async event => {
      event.preventDefault()
      const { email, password } = Object.fromEntries(new FormData(event.target))
      const { idToken, refreshToken } = await (await fetch(${JSON.stringify(SIGN_IN)}, { method: 'POST', headers: json,
        body: JSON.stringify({ email, password, returnSecureToken: true }) })).json()
      const renew = async () => (await (await fetch(${JSON.stringify(RENEW)}, { method: 'POST',
        body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken }) })).json()).id_token
      ${then}
      await fetch('/seen?' + answers.join())
      location.href = '/home'
    })
  </script>`

test('an app that hands its session over in two places of its code is signed in, though only the second gives the cookie', async t => {
  const lab = await startFirebaseLab(t)
  const tokens: string[] = []
  const app = await startApp(t, {
    'GET /login': () => ({
      // The form is gone at once, so only what the page still sends shows that the sign-in is not over.
      body: handsOver(`document.getElementById('login').remove()
        if (await call(idToken) !== 200) return
        if (await call(await renew()) !== 200) return`),
    }),
    'POST /auth/verify-token': async ({ body }) => {
      const cookie = { 'set-cookie': 'sid=firebase_cookie_0123456789abcdef; Path=/; HttpOnly' }
      if (tokens.push(JSON.parse(body).token) < 2) {
        // A token of the same second is the same text.
        lab.rig.pass(1)
        return { body: '{}' }
      }
      // An app may compile what it calls first.
      await new Promise(done => setTimeout(done, 1_500))
      return { headers: cookie, body: '{}' }
    },
    'GET /api/me': ({ headers }) =>
      headers.cookie?.includes('sid=firebase_cookie_0123456789abcdef')
        ? { headers: { 'content-type': 'application/json' }, body: '{"id":"ada"}' }
        : { status: 401, body: '{}' },
  })
  const { session } = await kovoProject(t, lab, app).signIn('ada', ADA)
  assert.deepEqual(app.seen, ['200,200'])
  assert.equal(new Set(tokens).size, 2, 'the second one is the renewed token')
  assert.ok(session?.bundle?.cookies?.some(({ name }) => name === 'sid'))
})

test('hand-offs at the same moment, a third one and one after an error arrive; what differs from them does not', async t => {
  const lab = await startFirebaseLab(t)
  const arrivedAt: string[] = []
  const app = await startApp(t, {
    'GET /login': () => ({
      body: handsOver(`await call(idToken)
        const fresh = await renew()
        await Promise.all([call(idToken), call(fresh)])
        await call(fresh)
        await call(fresh, { path: '/auth/profile' })
        await call(fresh, { method: 'PUT' })
        await call(null)
        await call(idToken + 'x')
        await call(null, { headers: { authorization: 'Bearer from-elsewhere' } })`),
    }),
    'POST /auth/verify-token': () => {
      const status = arrivedAt.push('one') === 1 ? 503 : 200
      const cookie = { 'set-cookie': 'sid=firebase_cookie_0123456789abcdef; Path=/; HttpOnly' }
      return { status, headers: status === 200 ? cookie : {}, body: '{}' }
    },
  })
  const kovo = kovoProject(t, lab, app)
  await kovo.signIn('ada', ADA)
  assert.deepEqual(app.seen, ['503,200,200,200,refused,refused,refused,refused,refused'])
  app.seen.length = arrivedAt.length = 0
  const { heldBack } = await kovo.check('ada', '/home')
  const [path, method, ...sameAddress] = heldBack
  const done = `the app had already handed over a token of this sign-in, with POST ${app.origin}/auth/verify-token, and after that only the same request may leave again, with a token the service gave, or one with the account's user id and address in its place, but this one `
  assert.equal(path?.reason, `${done}went to another address, so the POST was not sent`)
  assert.equal(method?.reason, `${done}had another method, so the PUT was not sent`)
  // The last of those to the same address stands for them.
  assert.deepEqual(
    sameAddress.map(({ reason }) => reason),
    [
      `${done}was signed with another credential header ("authorization"), so the POST was not sent`,
    ],
  )
})

test("a scan's browser reads the account of the saved session, and nothing a page tries there arrives", async t => {
  const { lab, app, kovo } = await signInAsAda(t, '', '() => true')
  const [signedIn] = lab.arrived
  const { idToken, refreshToken } = JSON.parse(signedIn?.answer ?? '')
  const secrets = personaSecrets(kovo.personasOf('ada')).map(({ value }) => value)
  for (const token of [idToken, refreshToken])
    assert.ok(secrets.includes(token), 'a run knows both tokens as secrets')
  lab.arrived.length = 0
  app.seen.length = 0
  const page = await kovo.visit('ada', '/misuse')
  assert.deepEqual(app.seen, ['read as ada', 'misused'])
  assert.deepEqual(arrivals(lab), ['lookup 200'])
  assert.ok(!page.domSnippet.includes(idToken))
})
