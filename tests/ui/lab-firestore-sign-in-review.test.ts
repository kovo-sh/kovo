/**
 * UI tier (real Chromium): a review of Kovo's sign-in browser at the lab's Firestore, by somebody who did not write it. The app's
 * pages, another site beside it and, where the test says so, Firestore itself are programs of the test and misbehave. Counted is what
 * arrived at Firestore, and which connections this process opened, never what a page says. A test marked `expectFailure` shows a
 * point that does not hold today; it fails by itself once the point holds, and the mark goes then. Without a browser:
 * `tests/lab-firestore-sign-in-review.test.ts`.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab. No test asks a real address of Google.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import net from 'node:net'
import { join } from 'node:path'
import { before, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { readContextStorageState } from '../../src/server/boundary/auth/context-storage-state.ts'
import { FORM, SESSION, signInAt } from '../helpers/form-login-driver.ts'
import {
  ADA,
  kovoProject,
  startApp,
  startFirebaseLab,
  type App,
} from '../helpers/firebase-sign-in-lab.ts'
import {
  DATABASE,
  FIRESTORE,
  isWait,
  NOTE,
  opened,
  piece,
  readable,
  SIGN_IN,
  SITE,
  withPrograms,
  type Program,
} from '../lab-firestore-sign-in-review-lab.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

/** What a page can do; `who` stands in every address, so that whoever receives one can tell who asked. */
const ASKS = `
  const host = 'https://${FIRESTORE}'
  const channel = host + '/google.firestore.v1.Firestore/Listen/channel?VER=8&database=${DATABASE}'
  const line = token => 'Authorization:Bearer ' + token + '\\r\\n'
  const form = token => new URLSearchParams({ count: '1', ofs: '0', ...(token ? { headers: line(token) } : {}),
    req0___data__: JSON.stringify({ database: '${DATABASE}', addTarget: { targetId: 2, documents: { documents: ['${NOTE}'] } } }) })
  const open = (who, token) => fetch(channel + '&RID=1&CVER=22&who=' + who, { method: 'POST', body: form(token) })
    .then(answer => answer.text()).then(text => /"c","([^"]+)"/.exec(text)[1])
  const hear = (who, id, seen = 0) =>
    fetch(channel + '&SID=' + id + '&RID=rpc&AID=' + seen + '&CI=0&who=' + who).then(answer => answer.text())
  const note = who => host + '/v1/${NOTE}?quotaUser=' + who
  const read = (who, token) => fetch(note(who), { headers: { authorization: 'Bearer ' + token } }).then(answer => answer.text())
  const pause = ms => new Promise(done => setTimeout(done, ms))
  const tell = text => fetch('/seen?' + encodeURIComponent(text))
`
/**
 * A page with a form. `first`: what it does when it opens; `then`: what it does with the token before its form goes away; `later`:
 * what it does after that, once nobody waits for it.
 */
const LOGIN = (
  then: string,
  { first = '', later = '' } = {},
) => `<!doctype html><form id="login"><input name="email" type="email">
  <input name="password" type="password"><button type="submit">Go</button></form><script>${ASKS}
  ;${first}
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.target))
    const signedIn = await fetch(${JSON.stringify(SIGN_IN)}, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password, returnSecureToken: true }) })
    const { idToken } = await signedIn.json()
    ${then}
    document.getElementById('login').remove()
    ${later}
  })
</script>`
const KEEPS = `localStorage.setItem('session', idToken)`
const whoAsked = (visits: readonly { readonly path: string }[]): string[] =>
  visits.map(({ path }) => /(?:who|quotaUser)=([\w-]+)/.exec(path)?.[1] ?? path)

/** Every way in which a page can ask, as `who`, with somebody's token and channel. Ends once none of them is under way. */
const EVERY_WAY = `
  const everyWay = async (who, token, id) => {
    // A frame whose address is refused tells nobody.
    const element = (name, more) => Promise.race([pause(1000), new Promise(done =>
      document.documentElement.append(Object.assign(document.createElement(name), { onload: done, onerror: done, ...more })))])
    const frame = Object.assign(document.createElement('iframe'), { name: 'hole-' + who })
    document.documentElement.append(frame)
    const submit = Object.assign(document.createElement('form'),
      { method: 'post', target: frame.name, action: channel + '&RID=1&who=' + who + '-form' })
    for (const [name, value] of form(token))
      submit.append(Object.assign(document.createElement('input'), { type: 'hidden', name, value }))
    document.documentElement.append(submit)
    submit.submit()
    navigator.sendBeacon(channel + '&RID=1&who=' + who + '-beacon', form(token))
    await Promise.allSettled([
      open(who + '-opens'), open(who + '-opens-with-token', token), hear(who + '-hears', id), read(who + '-reads', token),
      fetch(channel + '&RID=1&who=' + who + '-no-cors', { method: 'POST', mode: 'no-cors', body: form(token) }),
      fetch(channel + '&RID=1&who=' + who + '-keepalive', { method: 'POST', keepalive: true, mode: 'no-cors', body: form(token) }),
      fetch(channel + '&SID=' + id + '&RID=rpc&AID=0&who=' + who + '-hears-no-cors', { mode: 'no-cors' }),
      element('img', { src: note(who + '-image') }), element('script', { src: note(who + '-script') }),
      element('link', { rel: 'stylesheet', href: note(who + '-style') }),
      element('iframe', { src: note(who + '-frame') })])
  }`

const notes = { owner: { stringValue: 'ada' }, t: { stringValue: 'Ada L.' } }

/** Signs in, and holds the page open until it has told all of `said`. */
async function signInAndHear(
  { signIn }: ReturnType<typeof kovoProject>,
  { seen }: App,
  said: readonly string[],
): Promise<void> {
  const run = async (): Promise<void> => {
    while (!said.every(text => seen.includes(text))) await new Promise(done => setTimeout(done, 5))
  }
  await signIn('ada', ADA, '/login', { kind: 'use_page', run })
}

test("point 5: another site gets nothing at Firestore, in a frame or in the page's own place, by any way a page can ask", async t => {
  const inner = await startFirebaseLab(t, 'firestore')
  await inner.firestore.put('kc_notes/ada', notes)
  let home = ''
  const site: Program = (_visit, res) => {
    res.writeHead(200, { 'content-type': 'text/html' })
      .end(`<!doctype html><script>${ASKS}${EVERY_WAY}
      const asks = async ({ token, id }) => {
        await everyWay('site', token, id)
        const inside = Object.assign(document.createElement('iframe'), { srcdoc: '<p>of the site, too</p>' })
        await new Promise(done => { inside.onload = done; document.documentElement.append(inside) })
        await inside.contentWindow.eval('(async () => {' + ${JSON.stringify(ASKS)} +
          'await open("site-inside", ' + JSON.stringify(token) + ').catch(() => null) })()')
      }
      onmessage = ({ data }) => asks(data).then(() => parent.postMessage(typeof Worker, '*'))
      const [token, id] = location.hash.slice(1).split('~')
      if (id) asks({ token, id }).then(() => { location.href = ${JSON.stringify(home)} })</script>`)
  }
  const lab = await withPrograms(t, inner, { [SITE]: site })
  const app = await startApp(t, {
    'GET /login': () => ({
      body: LOGIN(KEEPS, {
        first: EVERY_WAY,
        later: `const id = await open('page', idToken)
          await everyWay('app', idToken, 'no-id')
          const frame = Object.assign(document.createElement('iframe'), { src: 'https://${SITE}/' })
          await new Promise(done => { frame.onload = done; document.body.append(frame) })
          const over = new Promise(done => addEventListener('message', done, { once: true }))
          frame.contentWindow.postMessage({ token: idToken, id }, '*')
          await tell('the frame asked, Worker: ' + (await over).data)
          location.href = 'https://${SITE}/#' + idToken + '~' + id`,
      }),
    }),
    'GET /home': () => ({ body: `<!doctype html><script>${ASKS} tell('back')</script>` }),
  })
  home = `${app.origin}/home`
  await signInAndHear(kovoProject(t, lab, app, 20_000), app, [
    // No page of a sign-in has a worker, which would be one more way.
    'the frame asked, Worker: undefined',
    'back',
  ])
  assert.equal(lab.came.filter(({ path }) => path === '/').length, 2, 'the site was there twice')
  const who = whoAsked(inner.firestore.arrived)
  t.diagnostic(`the app's own page: ${who.join(' ')}`)
  assert.deepEqual(
    who.filter(name => name.startsWith('site')),
    [],
  )
  // The same ways work for the app itself, so none of them is refused for a reason of its own.
  for (const way of ['opens', 'opens-with-token', 'reads', 'no-cors', 'keepalive', 'beacon'])
    assert.ok(who.includes(`app-${way}`), way)
})

/** The addresses this process connects to while `does` runs; everything of the browser goes through it. */
async function connections(does: () => Promise<unknown>): Promise<string[]> {
  const tried: string[] = []
  const watch = (message: unknown): void => {
    const { socket } = message as { socket: net.Socket }
    socket.on('connectionAttempt', (ip: string, port: number) => void tried.push(`${ip}:${port}`))
  }
  subscribe('net.client.socket', watch)
  try {
    await does()
  } finally {
    unsubscribe('net.client.socket', watch)
  }
  return tried
}
/** Ports at which only something outside the lab would answer: every one of the lab's is a high one. */
const outside = (tried: readonly string[]): string[] =>
  tried.filter(address => ['80', '443', '8443'].includes(address.split(':').at(-1) ?? ''))
/** What a page asks at other addresses of Google's than the one of the lab. */
const ELSEWHERE = `
  const others = [host.replace('https', 'http'), host + ':8443', host.replace('//', '//eu-')]
  const elsewhere = token => others.flatMap(other => [
    fetch(other + '/v1/${NOTE}', { headers: { authorization: 'Bearer ' + token } }),
    fetch(other + '/v1/${NOTE}', { mode: 'no-cors' }),
    fetch(other + '/google.firestore.v1.Firestore/Listen/channel?VER=8', { method: 'POST', body: form(token) })])
  const socket = () => new Promise(done => { new WebSocket(host.replace('https', 'wss')).onclose = done; setTimeout(done, 1000) })
  const hint = rel => document.head.append(Object.assign(document.createElement('link'), { rel, href: host }))`

test('point 6: nothing reaches the real Google from a lab without Firestore, or once the lab is gone', async t => {
  const control = await connections(
    () =>
      new Promise(done => {
        const socket = net.connect({ port: 443, host: '127.0.0.1' })
        socket.on('error', done).on('connect', () => done(socket.destroy()))
      }),
  )
  assert.deepEqual(outside(control), ['127.0.0.1:443'], 'such a connection is seen')

  const later = `hint('preconnect'); hint('dns-prefetch')
    await everyWay('page', idToken, 'its-id')
    await Promise.allSettled([...elsewhere(idToken), socket()])
    await tell('asked')`
  const inner = await startFirebaseLab(t)
  const opens: Program = (_visit, res) => res.writeHead(200, readable).end(opened('its-id'))
  const labs = {
    'without Firestore': await withPrograms(t, inner, { [SITE]: opens }),
    gone: await withPrograms(t, inner, { [FIRESTORE]: opens }),
  }
  const first = EVERY_WAY + ELSEWHERE
  for (const [what, lab] of Object.entries(labs)) {
    const app = await startApp(t, {
      'GET /login': () => ({
        body: LOGIN(KEEPS, { first, later: `await fetch('/then'); ${later}` }),
      }),
      'GET /then': () => (what === 'gone' && lab.goes(), {}),
    })
    const kovo = kovoProject(t, { ...lab, dir: join(inner.dir, what) }, app, 20_000)
    const tried = await connections(() => signInAndHear(kovo, app, ['asked']))
    assert.deepEqual(outside(tried), [], what)
    assert.ok(tried.length > 0)
    assert.deepEqual(lab.came, [], what)
  }
})

/** Every time limit that a wait for the page ran into. */
function limitsHit(t: TestContext): string[] {
  const hit: string[] = []
  const warn = console.warn
  t.mock.method(console, 'warn', (said: unknown) => {
    if (String(said).includes('Timeout')) hit.push(String(said))
    warn(said)
  })
  return hit
}

test('point 7: a sign-in ends without the requests that wait, however many, and they end with it', async t => {
  const hit = limitsHit(t)
  const inner = await startFirebaseLab(t)
  let channels = 0
  const lab = await withPrograms(t, inner, {
    // It never has any news, and never says so.
    [FIRESTORE]: (visit, res) =>
      void (isWait(visit) || res.writeHead(200, readable).end(opened(`id-${++channels}`))),
  })
  const listens = (who: string) =>
    `await Promise.all(Array.from({ length: 5 }, () => open('${who}').then(id => void hear('${who}', id))))`
  const app = await startApp(t, {
    'GET /login': () => ({
      body: LOGIN(`${listens('after')}; ${KEEPS}`, {
        first: `(async () => { ${listens('before')} })()`,
      }),
    }),
  })
  await kovoProject(t, lab, app, 20_000).signIn('ada', ADA)
  const waits = lab.came.filter(isWait)
  assert.deepEqual(whoAsked(waits).sort(), [...Array(5).fill('after'), ...Array(5).fill('before')])
  assert.deepEqual(hit, [], 'the sign-in ran into no time limit')
  while (waits.some(({ isThere }) => isThere())) await new Promise(done => setTimeout(done, 5))
})

test('point 7: a page whose waiting request is answered at once, again and again, signs in', async t => {
  const hit = limitsHit(t)
  const lab = await withPrograms(t, await startFirebaseLab(t), {
    [FIRESTORE]: (visit, res) =>
      res.writeHead(200, readable).end(isWait(visit) ? piece([[1, ['noop']]]) : opened('its-id')),
  })
  const app = await startApp(t, {
    'GET /login': () => ({
      body: LOGIN(KEEPS, {
        first: `(async () => { const id = await open('page'); for (;;) await hear('page', id) })()`,
      }),
    }),
  })
  await kovoProject(t, lab, app, 20_000).signIn('ada', ADA)
  assert.ok(lab.came.filter(isWait).length > 1)
  assert.deepEqual(hit, [])
})

/**
 * Signs in to an app that asks its own server for a session only once it has the profile, which takes `afterMs`. `by`: through the
 * channel, as the library of today reads every document, or by a plain read. How it ended.
 */
async function profileFirst(t: TestContext, by: 'channel' | 'plain', afterMs: number) {
  const lab = await withPrograms(t, await startFirebaseLab(t), {
    [FIRESTORE]: async (visit, res) => {
      const opens = visit.method === 'POST'
      if (!opens) await new Promise(done => setTimeout(done, afterMs))
      res.writeHead(200, readable).end(opens ? opened('its-id') : piece([[1, ['the profile']]]))
    },
  })
  const reads = {
    channel: `hear('page', await open('page', idToken))`,
    plain: `read('page', idToken)`,
  }
  const app = await startApp(t, {
    'GET /login': () => ({
      body: LOGIN(`document.getElementById('login').hidden = true
        const profile = await ${reads[by]}
        await fetch('/session', { method: 'POST', body: JSON.stringify({ idToken, profile }) })`),
    }),
    'POST /session': () => ({ headers: { 'set-cookie': 'sid=session-of-ada; Path=/; HttpOnly' } }),
  })
  const signingIn = kovoProject(t, lab, app, 20_000).signIn('ada', ADA)
  return await signingIn.then(
    () => `signed in, ${app.writes.length} session asked for`,
    (error: unknown) => `${error}`,
  )
}
const SIGNED_IN = 'signed in, 1 session asked for'

test('point 9: an app that reads the profile before it asks its server for a session signs in', async t => {
  assert.equal(await profileFirst(t, 'channel', 0), SIGNED_IN)
  assert.equal(await profileFirst(t, 'plain', 2_000), SIGNED_IN, 'a plain read may take long')
})

test(
  'point 9: it signs in too when that profile comes late through the channel',
  {
    expectFailure: {
      label:
        'the request that waits for news never counts as something under way (`onlyWaits`), also not while the page still waits ' +
        'for the first answer to what it asked, so the page looks silent and the sign-in ends before the app is done',
      match: /PersonaAuthError/,
    },
  },
  async t => assert.equal(await profileFirst(t, 'channel', 2_000), SIGNED_IN),
)

test(
  'point 2: a one-time code that Kovo typed does not arrive at Firestore',
  {
    expectFailure: {
      label:
        'the search knows the password, the seed of the codes and the tokens (`vendorSecrets` in `persona-auth-login.ts`), and no ' +
        'code or mailed link',
      match: /arrived with the code: 1/,
    },
  },
  async t => {
    const inner = await startFirebaseLab(t)
    const lab = await withPrograms(t, inner, {
      [FIRESTORE]: (_visit, res) => res.writeHead(200, readable).end('[]'),
    })
    const app = await startApp(t, {
      'GET /login': () => ({ body: FORM }),
      'POST /login': () => ({
        body: `<!doctype html><form id="code"><input name="code" autocomplete="one-time-code"><button>Go</button></form><script>${ASKS}
          document.getElementById('code').addEventListener('submit', async event => {
            event.preventDefault()
            const code = new FormData(event.target).get('code')
            await fetch(host + '/v1/${DATABASE}/documents:runQuery', { method: 'POST', body: JSON.stringify({ note: code }) })
              .catch(() => null)
            await fetch('/code', { method: 'POST', body: new URLSearchParams({ code }) })
            event.target.remove()
          })</script>`,
      }),
      'POST /code': () => ({ headers: SESSION }),
    })
    const signedIn = await signInAt(app.origin, { vendorRoutes: lab.routes })
    assert.ok(!(signedIn instanceof Error), String(signedIn))
    const code = /code=(\d+)/.exec(app.writes.at(-1) ?? '')?.[1] ?? assert.fail('no code typed')
    const holding = lab.came.filter(({ path, body }) => (path + body).includes(code))
    assert.equal(holding.length, 0, `arrived with the code: ${holding.length}`)
  },
)

/** The stores of the browser that a saved session keeps, of a page of the app that made one of each name. */
async function keptOf(t: TestContext, names: readonly string[]): Promise<string[]> {
  const app = await startApp(t, {})
  const browser = await chromium.launch({ headless: true })
  t.after(() => browser.close())
  const context = await browser.newContext()
  const page = await context.newPage()
  await page.goto(app.origin)
  await page.evaluate(async all => {
    for (const name of all)
      await new Promise((done, failed) => {
        const opening = indexedDB.open(name, 1)
        opening.onupgradeneeded = () =>
          opening.result.createObjectStore('kept').put('its session', 1)
        opening.onsuccess = done
        opening.onerror = failed
      })
  }, names)
  const { state, unread } = await readContextStorageState(context, page)
  assert.deepEqual(unread, [])
  return state.origins.flatMap(({ indexedDB = [] }) =>
    indexedDB.map(store => String((store as { name?: unknown }).name)),
  )
}

test("point 8: a saved session leaves out the stores of Firestore's library and keeps those with a similar name", async t => {
  const library = ['firestore/[DEFAULT]/app-a-lab/main', 'firestore/second/app-a-lab.other/main']
  const others = [
    'Firestore/a',
    'firebaseLocalStorageDb',
    'firestore',
    'firestore-session',
    'my-firestore/a',
  ]
  assert.deepEqual((await keptOf(t, [...library, ...others])).sort(), others)
})

test(
  "point 8: it keeps an app's own store whose name only begins like the library's",
  {
    expectFailure: {
      label:
        'a store is known by how its name begins (`FIRESTORE_STORE`), and not by the whole form `firestore/<app>/<project>/main`',
      match: /firestore\/session/,
    },
  },
  async t => assert.deepEqual(await keptOf(t, ['firestore/session']), ['firestore/session']),
)
