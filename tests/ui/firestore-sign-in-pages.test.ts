/**
 * UI tier (real Chromium): Kovo's sign-in browser on pages that ask the lab's Firestore by hand, as the library does. A frame of
 * another site gets nothing there, an app that keeps 20 MB of documents in the browser signs in, and so does one that writes the
 * account's own record, for which the sign-in waits. A page that has to change another document is told as that. Counted is what
 * arrived at Kovo's real Firestore server, never what the page says. The rules one by one: `tests/firestore-sign-in-rules.test.ts`
 * and `tests/firestore-own-record.test.ts`; with the unchanged library: `tests/ui/firestore-sign-in-library.test.ts`.
 */
import assert from 'node:assert/strict'
import { before, test } from 'node:test'
import { chromium } from 'playwright-core'
import { PersonaAuthError } from '../../src/server/boundary/auth/persona-auth-types.ts'
import {
  ADA,
  kovoProject,
  startApp,
  startFirebaseLab,
  WEB_KEY,
} from '../helpers/firebase-sign-in-lab.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

const SIGN_IN = `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${WEB_KEY}`
const DATABASE = 'projects/app-a-lab/databases/(default)'
/** What a page and a frame can do: open a channel as a visitor or with a token, and read a document. */
const ASKS = `
  const host = 'https://firestore.googleapis.com'
  const documents = host + '/v1/${DATABASE}/documents'
  const channel = host + '/google.firestore.v1.Firestore/Listen/channel?VER=8&database=${DATABASE}'
  const open = (who, token) => fetch(channel + '&RID=1&CVER=22&who=' + who, { method: 'POST', body: new URLSearchParams({
    count: '1', ofs: '0',
    req0___data__: JSON.stringify({ database: '${DATABASE}', addTarget: { targetId: 2,
      documents: { documents: ['${DATABASE}/documents/kc_notes/ada'] } } }),
    ...(token ? { headers: 'Authorization:Bearer ' + token + '\\r\\n' } : {}),
  }) }).then(async answer => /"c","([^"]+)"/.exec(await answer.text())[1])
  const hear = (who, id) => fetch(channel + '&SID=' + id + '&RID=rpc&AID=0&CI=0&who=' + who).then(answer => answer.text())
  const read = (who, token) => fetch(documents + '/kc_notes/ada?quotaUser=' + who, { headers: { authorization: 'Bearer ' + token } })
    .then(async answer => (await answer.json()).fields.t.stringValue)
  const record = '${DATABASE}/documents/kc_signed/'
  const commit = (token, name, t) => fetch(documents + ':commit', { method: 'POST', headers: { authorization: 'Bearer ' + token },
    body: JSON.stringify({ writes: [{ update: { name: record + name, fields: { t: { stringValue: t } } } }] }) })
  // As the library does: one channel, whose answers come only to a request that waits for them.
  const writes = async (token, name, t) => {
    const at = more => channel.replace('/Listen/', '/Write/') + '&' + more
    const form = (first, said) => new URLSearchParams({ count: '1', ofs: String(first), req0___data__: JSON.stringify(said) })
    const greeting = form(0, { database: '${DATABASE}' })
    greeting.set('headers', 'Authorization:Bearer ' + token + '\\r\\n')
    const opened = await fetch(at('RID=1&CVER=22'), { method: 'POST', body: greeting })
    const id = /"c","([^"]+)"/.exec(await opened.text())[1]
    const until = async (seen, words) => {
      for (;;) {
        const text = await (await fetch(at('SID=' + id + '&RID=rpc&TYPE=xmlhttp&CI=0&AID=' + seen))).text()
        if (text.includes(words)) return
      }
    }
    await until(0, 'streamToken')
    const change = { update: { name: record + name, fields: { t: { stringValue: t } } } }
    await fetch(at('SID=' + id + '&RID=2&AID=1'), { method: 'POST', body: form(1, { streamToken: 'MA==', writes: [change] }) })
    await until(1, 'commitTime')
    void fetch(at('SID=' + id + '&RID=3&TYPE=terminate'), { method: 'POST' })
  }
  const tell = text => fetch('/seen?' + encodeURIComponent(text))`
/** `then`: what the page does with the token before it shows that Ada is signed in. */
const LOGIN = (then: string) => `<!doctype html><form id="login"><input name="email" type="email">
  <input name="password" type="password"><button type="submit">Go</button></form><p id="who"></p><script>${ASKS}
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.target))
    const signedIn = await fetch(${JSON.stringify(SIGN_IN)}, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password, returnSecureToken: true }) })
    const { idToken } = await signedIn.json()
    ${then}
    localStorage.setItem('session', idToken)
    document.getElementById('login').remove()
  })
</script>`
/** Uses the token and the channel that its opener hands it. */
const FRAME = `<!doctype html><script>${ASKS}
  onmessage = async ({ data: { token, id } }) => {
    const all = [open('frame'), open('frame', token), hear('frame', id), read('frame', token)]
    const ended = await Promise.all(all.map(one => one.then(() => 'answered', () => 'refused')))
    parent.postMessage(ended.join(), '*')
  }
</script>`

test("a frame of another site gets nothing at Firestore, with the page's own token and channel", async t => {
  const lab = await startFirebaseLab(t, 'firestore')
  const { arrived, put } = lab.firestore
  await put('kc_notes/ada', { owner: { stringValue: 'ada' }, t: { stringValue: 'Ada L.' } })
  const app = await startApp(t, {
    // An origin of its own, as another site's frame has.
    'GET /other-frame': () => ({
      headers: { 'content-security-policy': 'sandbox allow-scripts' },
      body: FRAME,
    }),
    'GET /login': () => ({
      body: LOGIN(`
        const id = await open('page', idToken)
        await tell((await hear('page', id)).includes('Ada L.') ? 'heard' : 'not heard')
        await tell('read ' + await read('page', idToken))
        const frame = Object.assign(document.createElement('iframe'), { src: '/other-frame' })
        await new Promise(done => { frame.onload = done; document.body.append(frame) })
        const said = new Promise(done => addEventListener('message', done, { once: true }))
        frame.contentWindow.postMessage({ token: idToken, id }, '*')
        await tell('frame ' + (await said).data)`),
    }),
  })
  await kovoProject(t, lab, app).signIn('ada', ADA)
  assert.deepEqual(app.seen, ['heard', 'read Ada L.', 'frame refused,refused,refused,refused'])
  const who = arrived.map(({ path }) => /(?:who|quotaUser)=(\w+)/.exec(path)?.[1])
  assert.deepEqual(who, ['page', 'page', 'page'])
})

test('an app that keeps 20 MB of documents in the browser signs in, and its saved session holds none', async t => {
  const lab = await startFirebaseLab(t, 'firestore')
  const keeps = (name: string, bytes: number) => `await new Promise((done, failed) => {
      const opening = indexedDB.open(${JSON.stringify(name)}, 1)
      opening.onupgradeneeded = () => opening.result.createObjectStore('kept')
      opening.onsuccess = () => {
        const writing = opening.result.transaction('kept', 'readwrite')
        for (let i = 0; i < 20; i++) writing.objectStore('kept').put(${JSON.stringify(name)} + 'x'.repeat(${bytes / 20}), i)
        writing.oncomplete = done
        writing.onerror = failed
      }
    })`
  const app = await startApp(t, {
    'GET /login': () => ({
      body: LOGIN(
        keeps('firestore/[DEFAULT]/app-a-lab/main', 20 * 2 ** 20) + '\n' + keeps('own-session', 20),
      ),
    }),
  })
  const kovo = kovoProject(t, lab, app)
  await kovo.signIn('ada', ADA)
  const saved = JSON.stringify(kovo.personasOf('ada').get('ada')?.session)
  assert.ok(saved.includes('own-session'), 'what else the app keeps there is saved')
  assert.ok(!saved.includes('firestore/'))
})

/** Every one of them shows that Ada is signed in only after what it says here. */
const OWN_RECORD = {
  // Writes the record at each sign-in, around the one hand-off of the token to the app.
  'writes-each-time': `await writes(idToken, 'ada', 'signed in at ' + email)
    await fetch('/session', { method: 'POST', body: JSON.stringify({ idToken }) })
    await writes(idToken, 'ada', 'seen')`,
  // Makes the record when there is none, and reads it afterwards.
  'first-time': `const profile = async () => (await fetch(documents + ':batchGet', { method: 'POST',
      headers: { authorization: 'Bearer ' + idToken }, body: JSON.stringify({ documents: [record + 'ada'] }) })).json()
    if ((await profile())[0].missing) await commit(idToken, 'ada', 'made')
    await tell((await profile())[0].found.fields.t.stringValue)`,
  // Goes on without an answer.
  'does-not-wait': `commit(idToken, 'ada', 'left behind')`,
}

test("an app that writes the account's own record signs in each time, and the record is there", async t => {
  const lab = await startFirebaseLab(t, 'firestore')
  const { emulator, arrived } = lab.firestore
  const app = await startApp(t, {
    ...Object.fromEntries(
      Object.entries(OWN_RECORD).map(([name, then]) => [
        `GET /${name}`,
        () => ({ body: LOGIN(then) }),
      ]),
    ),
    'POST /session': () => ({ headers: { 'set-cookie': 'sid=session-of-ada; Path=/; HttpOnly' } }),
  })
  const kovo = kovoProject(t, lab, app)
  const record = () => emulator.fieldsOf('kc_signed/ada')?.t.stringValue
  const signsIn = async (page: string, handle: string): Promise<number> => {
    const from = Date.now()
    const { heldBack } = await kovo.signIn(handle, ADA, `/${page}`)
    assert.deepEqual(heldBack, [])
    return Date.now() - from
  }
  for (const [page, holds] of [
    ['first-time', 'made'],
    ['writes-each-time', 'seen'],
  ] as const) {
    const took: number[] = []
    // The second one finds the record there.
    for (let i = 0; i < 2; i++) {
      took.push(await signsIn(page, `${page}-${i}`))
      assert.equal(record(), holds)
    }
    t.diagnostic(`${page}: ${took.join(', ')} ms`)
  }
  assert.deepEqual(app.seen, ['made', 'made'])
  assert.equal(app.writes.length, 2, 'one hand-off for each')
  // A server that takes its time: nothing is on its way any more when the sign-in is over.
  emulator.slow.changeMs = 2_000
  for (const page of ['writes-each-time', 'does-not-wait'])
    t.diagnostic(`${page}, 2 s for each change: ${await signsIn(page, `slow-${page}`)} ms`)
  assert.equal(record(), 'left behind')
  assert.ok(!arrived.some(({ body }) => body.includes(ADA.password)))
})

test('a page that stays open changes nothing after the sign-in, its own record included', async t => {
  const lab = await startFirebaseLab(t, 'firestore')
  const { emulator, arrived } = lab.firestore
  const app = await startApp(t, {
    'GET /login': () => ({
      body: LOGIN(`await commit(idToken, 'ada', 'at the sign-in')
        setInterval(() => commit(idToken, 'ada', 'later').then(() => tell('changed'), () => tell('refused')), 200)`),
    }),
  })
  const stop = new AbortController()
  t.after(() => stop.abort())
  const kovo = kovoProject(t, lab, app)
  // The page goes on writing meanwhile, which still belongs to the sign-in.
  await kovo.signIn('ada', ADA, '/login', {
    ...{ kind: 'keep_open', until: stop.signal, changedByRun: () => false },
  })
  const [all, told] = [arrived.length, app.seen.length]
  assert.ok(emulator.fieldsOf('kc_signed/ada'))
  while (app.seen.length < told + 3) await new Promise(done => setTimeout(done, 20))
  assert.equal(arrived.length, all)
  assert.deepEqual(app.seen.slice(-2), ['refused', 'refused'])
})

test('a sign-in that has to change another document says which, and that the seed can make it', async t => {
  const lab = await startFirebaseLab(t, 'firestore')
  const commits = `await commit(idToken, 'ada-and-bob', 'x')`
  const app = await startApp(t, {
    'GET /login': () => ({ body: LOGIN(commits) }),
    'GET /goes-on': () => ({ body: LOGIN(`${commits}.catch(() => null)`) }),
  })
  const kovo = kovoProject(t, lab, app)
  const why =
    "Kovo lets a page change only the account's own record in Firestore during a sign-in, and this was for another document in " +
    'kc_signed; the page may be waiting for it'
  const failed = await kovo.signIn('ada', ADA).then(
    () => assert.fail('it signed in'),
    (error: unknown) => error,
  )
  assert.ok(failed instanceof PersonaAuthError, String(failed))
  assert.ok(failed.message.includes(why), failed.message)
  assert.match(failed.message, /this is the likely reason why the sign-in did not finish/)
  assert.match(failed.message, /let the lab's seed make it\./)
  assert.ok(!failed.message.includes('ada-and-bob') && !failed.message.includes('a new account'))
  t.diagnostic(failed.message)
  const { heldBack } = await kovo.signIn('goes-on', ADA, '/goes-on')
  assert.deepEqual(
    heldBack.map(({ method, reason }) => [method, reason]),
    [['POST', `${why}, so the POST was not sent`]],
  )
  assert.deepEqual(lab.firestore.arrived, [])
})

/** The page tells its own server who signed in, as a server action of Next.js does: the arguments as JSON, and no token. */
const TELLS = `const tells = (args, to = '/login') => fetch(to, { method: 'POST', body: JSON.stringify(args),
    headers: { 'content-type': 'text/plain;charset=UTF-8', 'next-action': '40c0ffee' } })
  const tries = (args, to) => tells(args, to).then(() => tell('sent'), () => tell('refused'))
  const user = ['ada', ${JSON.stringify(ADA.email)}, 'Ada L.']`
const TOLD = `POST /login ${JSON.stringify(['ada', ADA.email, 'Ada L.'])}`

test('an app whose server is told who signed in, without a token, signs in five times of five', async t => {
  const lab = await startFirebaseLab(t, 'firestore')
  const app = await startApp(t, {
    'GET /login': () => ({
      body: LOGIN(`${TELLS}
        await commit(idToken, 'ada', 'signed in')
        if ((await (await tells(user)).text()) !== '1:{"ok":true}') return`),
    }),
    'POST /login': () => ({
      headers: { 'content-type': 'text/x-component' },
      body: '1:{"ok":true}',
    }),
  })
  const kovo = kovoProject(t, lab, app)
  for (let i = 1; i <= 5; i++) {
    const { heldBack } = await kovo.signIn(`ada-${i}`, ADA)
    assert.deepEqual(heldBack, [])
    assert.deepEqual(app.writes, Array(i).fill(TOLD), 'once for each sign-in')
  }
})

/** Writes `token` where the browser adds it to every request to the app, as apps do that read it on their server. */
const KEEPS = `const keeps = token => { document.cookie = '__session=' + token + '; path=/' }`

test('an app that keeps its token in a cookie and tells its server who signed in signs in five times of five', async t => {
  const lab = await startFirebaseLab(t)
  const cookies: string[] = []
  const app = await startApp(t, {
    'GET /login': () => ({
      body: LOGIN(`${TELLS}\n${KEEPS}
        keeps(idToken)
        if ((await (await tells(user)).text()) !== '1:{"ok":true}') return`),
    }),
    // The same call once more, after a renewal and with the new token in the cookie.
    'GET /renews': () => ({
      body: LOGIN(`${TELLS}\n${KEEPS}
        const { refreshToken } = await signedIn.clone().json()
        keeps(idToken)
        await tells(user)
        await fetch('/tick')
        const renewed = await fetch('https://securetoken.googleapis.com/v1/token?key=${WEB_KEY}', { method: 'POST',
          body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken }) })
        keeps((await renewed.json()).id_token)
        await tells(user)`).replace('await signedIn.json()', 'await signedIn.clone().json()'),
    }),
    'GET /tick': () => (lab.rig.pass(1), {}),
    'POST /login': ({ headers }) => {
      cookies.push(String(headers.cookie))
      return { headers: { 'content-type': 'text/x-component' }, body: '1:{"ok":true}' }
    },
  })
  const kovo = kovoProject(t, lab, app)
  const given = () =>
    lab.arrived.flatMap(({ answer }) => {
      const { idToken, id_token } = JSON.parse(answer)
      return idToken ?? id_token ?? []
    })
  for (let i = 1; i <= 5; i++) {
    const { heldBack } = await kovo.signIn(`ada-${i}`, ADA)
    assert.deepEqual(heldBack, [])
    assert.deepEqual(app.writes, Array(i).fill(TOLD), 'once for each sign-in')
    assert.equal(cookies.at(-1), `__session=${given().at(-1)}`)
  }
  app.writes.length = cookies.length = lab.arrived.length = 0
  const { heldBack } = await kovo.signIn('renews', ADA, '/renews')
  assert.deepEqual([heldBack, app.writes], [[], [TOLD, TOLD]])
  assert.equal(new Set(given()).size, 2, 'the renewal gave another token')
  assert.deepEqual(
    cookies,
    given().map(token => `__session=${token}`),
  )
})

test('of all that names the account, one call to the app arrives, and nothing before the password or after the sign-in', async t => {
  const lab = await startFirebaseLab(t, 'firestore')
  const other = await startApp(t, {})
  const app = await startApp(t, {
    'GET /login': () => ({
      body: `${LOGIN(`${TELLS}
        await tries(['bob', user[1], user[2]])
        await tries([{ page: '/people?id=ada&tab=1' }, 'user-ada', user[1]])
        await tries([user[1]])
        await tries([user[0], user[2]])
        await tries(user, ${JSON.stringify(`${other.origin}/login`)})
        await tries(user)
        await tries([...user, 'and more'])
        await tries(user, '/profile')
        await tell('done')
        setInterval(() => tries(user), 200)`)}
        <script>{ ${TELLS}
          document.querySelector('[type=password]').addEventListener('input', () => tries(user), { once: true }) }</script>`,
    }),
  })
  const stop = new AbortController()
  t.after(() => stop.abort())
  const kovo = kovoProject(t, lab, app)
  await kovo.signIn('ada', ADA, '/login', {
    ...{ kind: 'keep_open', until: stop.signal, changedByRun: () => false },
  })
  const upTo = app.seen.indexOf('done')
  assert.deepEqual(app.seen.slice(0, upTo), [
    ...['refused', 'refused', 'refused', 'refused', 'refused', 'refused'],
    ...['sent', 'refused', 'refused'],
  ])
  // The very same call may leave again until the sign-in is over, and then no more.
  const [all, told] = [app.writes.length, app.seen.length]
  while (app.seen.length < told + 3) await new Promise(done => setTimeout(done, 20))
  assert.equal(app.writes.length, all)
  assert.deepEqual(app.seen.slice(-2), ['refused', 'refused'])
  assert.deepEqual(new Set(app.writes), new Set([TOLD]))
  assert.deepEqual(other.writes, [])
})

test('a page that names its user and hands its token over does both, whichever comes first', async t => {
  const lab = await startFirebaseLab(t)
  const handsOver = `await fetch('/session', { method: 'POST', body: JSON.stringify({ idToken }) })`
  const works = 'await new Promise(done => setTimeout(done, 1500))'
  const cookies: (string | undefined)[] = []
  const app = await startApp(t, {
    'GET /names-first': () => ({ body: LOGIN(`${TELLS}\ntells(user)\n${handsOver}`) }),
    // The answer to the call ends no sign-in: the token may still come.
    'GET /names-and-works': () => ({
      body: LOGIN(`${TELLS}\nawait tells(user)\n${works}\n${handsOver}`),
    }),
    'GET /token-first': () => ({ body: LOGIN(`${TELLS}\n${handsOver}\nawait tells(user)`) }),
    'GET /token-beside': () => ({
      body: LOGIN(`${TELLS}\n${handsOver.replace('await', 'void')}\nawait tells(user)`),
    }),
    'POST /login': ({ headers }) => (cookies.push(headers.cookie), {}),
    'POST /session': () => ({ headers: { 'set-cookie': 'sid=session-of-ada; Path=/; HttpOnly' } }),
  })
  const kovo = kovoProject(t, lab, app)
  for (const [page, order] of [
    ['names-first', ['/login', '/session']],
    ['names-and-works', ['/login', '/session']],
    ['token-first', ['/session', '/login']],
    ['token-beside', ['/session', '/login']],
  ] as const) {
    app.writes.length = cookies.length = 0
    const { session, heldBack } = await kovo.signIn(page, ADA, `/${page}`)
    assert.deepEqual(heldBack, [])
    const paths = app.writes.map(write => write.split(' ')[1])
    // The token waits for nobody, so the two may arrive in either order.
    assert.deepEqual(page === 'names-first' ? paths.toSorted() : paths, order)
    // Whatever comes after the token has its cookie, and so cannot be given another one.
    assert.deepEqual(cookies, [order[0] === '/session' ? 'sid=session-of-ada' : undefined])
    assert.ok(session?.bundle?.cookies?.some(({ name }) => name === 'sid'))
  }
})
