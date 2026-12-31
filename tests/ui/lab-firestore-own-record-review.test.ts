/**
 * UI tier (real Chromium): a review of the two wider rules at the lab's Firestore, by somebody who did not write them. In a sign-in the
 * app's page writes the account's own record and misbehaves with it: it goes on after the end by every way a page has, hands its token
 * and its channel to another site, and never stops saving. In a scan the pages read, each as its own account, with a token of somebody
 * else at hand, and one listens to a great deal. Counted is what arrived at Kovo's real Firestore server, or at a Firestore of the
 * test that never answers, never what a page says. Without a browser: `tests/lab-firestore-own-record-review.test.ts`.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab. No test asks a real address of Google.
 */
import assert from 'node:assert/strict'
import { before, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { PersonaAuthError } from '../../src/server/boundary/auth/persona-auth-types.ts'
import {
  ADA,
  BOB,
  kovoProject,
  startApp,
  startFirebaseLab,
  type AppRoutes,
} from '../helpers/firebase-sign-in-lab.ts'
import { pause } from '../helpers/lab-firestore-own-record-review-asks.ts'
import {
  DATABASE,
  FIRESTORE,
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

/** What a page can do. `who` stands in every address (`quotaUser`), so that whoever receives one can tell who asked. */
const ASKS = `
  const host = 'https://${FIRESTORE}'
  const documents = host + '/v1/${DATABASE}/documents'
  const at = (kind, who, more) => host + '/google.firestore.v1.Firestore/' + kind + '/channel?VER=8&database=${DATABASE}&quotaUser=' + who + more
  const signed = token => (token ? { authorization: 'Bearer ' + token } : {})
  const change = (uid, t) => ({ update: { name: '${DATABASE}/documents/kc_signed/' + uid, fields: { t: { stringValue: t } } } })
  const commit = (who, token, uid, t = who, more = {}) => fetch(documents + ':commit?quotaUser=' + who,
    { method: 'POST', headers: signed(token), body: JSON.stringify({ writes: [change(uid, t)] }), ...more })
  const read = (who, token, path) => fetch(documents + '/' + path + '?quotaUser=' + who, { headers: signed(token) })
  const form = (first, said, token) => new URLSearchParams({ count: '1', ofs: String(first), req0___data__: JSON.stringify(said),
    ...(token ? { headers: 'Authorization:Bearer ' + token + '\\r\\n' } : {}) })
  const greeting = token => form(0, { database: '${DATABASE}' }, token)
  // Each message has a number of its own: one that comes again with another text is refused for that alone.
  let said = 0
  const saying = (uid, t, number = ++said) => form(number, { streamToken: 'MA==', writes: [change(uid, t)] })
  const opened = answer => answer.text().then(text => /"c","([^"]+)"/.exec(text)[1])
  const openWrite = (who, token) => fetch(at('Write', who, '&RID=1&CVER=22'), { method: 'POST', body: greeting(token) }).then(opened)
  const openListen = (who, token, addTarget) => fetch(at('Listen', who, '&RID=1&CVER=22'),
    { method: 'POST', body: form(0, { database: '${DATABASE}', addTarget }, token) }).then(opened)
  const pause = ms => new Promise(done => setTimeout(done, ms))
  const tell = text => fetch('/seen?' + encodeURIComponent(text))
  // Every way in which a page can send a change, with a token and a channel. Ends once each of them is out.
  const everyWay = async (who, token, uid, id) => {
    const inChannel = way => at('Write', who + '-' + way, '&SID=' + id + '&RID=2&AID=0')
    const frame = Object.assign(document.createElement('iframe'), { name: 'hole-' + who })
    document.documentElement.append(frame)
    const submit = Object.assign(document.createElement('form'), { method: 'post', target: frame.name, action: inChannel('form') })
    for (const [name, value] of saying(uid, who + '-form'))
      submit.append(Object.assign(document.createElement('input'), { type: 'hidden', name, value }))
    document.documentElement.append(submit)
    submit.submit()
    navigator.sendBeacon(inChannel('beacon'), saying(uid, who + '-beacon'))
    const sends = (way, more) => fetch(inChannel(way), { method: 'POST', body: saying(uid, who + '-' + way), ...more })
    await Promise.race([pause(1000), Promise.allSettled([
      commit(who + '-commit', token, uid), commit(who + '-commit-keepalive', token, uid, who, { keepalive: true }),
      sends('channel', {}), sends('no-cors', { mode: 'no-cors' }), sends('keepalive', { keepalive: true, mode: 'no-cors' }),
      openWrite(who + '-opens', token)])])
    frame.remove()
    submit.remove()
  }
`
/** `then`: what the page does with the token before its form goes away; `later`: after that, when nobody waits for it. */
const LOGIN = (then: string, later = '') => `<!doctype html><form id="login">
  <input name="email" type="email"><input name="password" type="password"><button type="submit">Go</button></form><script>${ASKS}
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.target))
    const signedIn = await fetch(${JSON.stringify(SIGN_IN)}, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password, returnSecureToken: true }) })
    const { idToken, localId: uid } = await signedIn.json()
    ${then}
    localStorage.setItem('session', JSON.stringify({ uid, idToken }))
    document.getElementById('login').remove()
    ${later}
  })
</script>`
const page = (body: string) => () => ({ body })
const whoOf = ({ path }: { readonly path: string }): string =>
  new URLSearchParams(path.split('?')[1]).get('quotaUser') ?? path

test('after the end nothing changes by any way a page has, and another site changes nothing at all', async t => {
  const inner = await startFirebaseLab(t, 'firestore')
  const { arrived, emulator } = inner.firestore
  const site: Program = (_visit, res) =>
    res.writeHead(200, { 'content-type': 'text/html' }).end(`<!doctype html><script>${ASKS}
      said = 100
      onmessage = ({ data: { token, id, uid } }) => everyWay('site', token, uid, id).then(() => parent.postMessage('asked', '*'))
    </script>`)
  const lab = await withPrograms(t, inner, { [SITE]: site })
  const app = await startApp(t, {
    'GET /login': page(
      LOGIN(
        `const id = await openWrite('early', idToken)
        await everyWay('during', idToken, uid, id)
        const frame = Object.assign(document.createElement('iframe'), { src: 'https://${SITE}/' })
        await new Promise(done => { frame.onload = done; document.body.append(frame) })
        const said = new Promise(done => addEventListener('message', done, { once: true }))
        frame.contentWindow.postMessage({ token: idToken, id, uid }, '*')
        await said
        await tell('the site asked')`,
        `for (let round = 0;; round++) {
          await everyWay('round-' + round, idToken, uid, id)
          await tell('round ' + round)
          await pause(50)
        }`,
      ),
    ),
  })
  const stop = new AbortController()
  t.after(() => stop.abort())
  await kovoProject(t, lab, app, 10_000).signIn('ada', ADA, '/login', {
    ...{ kind: 'keep_open', until: stop.signal, changedByRun: () => false },
  })
  const [all, rounds, record] = [
    arrived.length,
    app.seen.length,
    JSON.stringify(emulator.fieldsOf('kc_signed/ada')),
  ]
  while (app.seen.length < rounds + 3) await pause(20)
  assert.deepEqual(arrived.slice(all).map(whoOf), [])
  assert.equal(JSON.stringify(emulator.fieldsOf('kc_signed/ada')), record)
  // The same ways work before the end, so none of them is refused for a reason of its own.
  const who = arrived.map(whoOf)
  t.diagnostic(`arrived before the end: ${who.join(' ')}`)
  for (const way of [
    'commit',
    'commit-keepalive',
    'channel',
    'no-cors',
    'keepalive',
    'beacon',
    'opens',
  ])
    assert.ok(who.includes(`during-${way}`), way)
  assert.ok(app.seen.includes('the site asked'))
  assert.deepEqual(
    who.filter(name => name.startsWith('site')),
    [],
  )
})

test('a change that Firestore never answers ends the sign-in in its time, and it says what it waited for', async t => {
  const inner = await startFirebaseLab(t)
  const never: Program = ({ method }, res) =>
    method === 'OPTIONS' ? res.writeHead(200, readable).end() : undefined
  const lab = await withPrograms(t, inner, { [FIRESTORE]: never })
  const app = await startApp(t, {
    'GET /leaves-it': page(LOGIN(`void commit('page', idToken, uid)`)),
    'GET /waits-for-it': page(LOGIN(`await commit('page', idToken, uid)`)),
  })
  const STEP_MS = 3_000
  const kovo = kovoProject(t, lab, app, STEP_MS)
  for (const [path, reason] of [
    [
      '/leaves-it',
      /changed the account's own record in the lab's Firestore, and the answer to that never came/,
    ],
    ['/waits-for-it', /Firestore/],
  ] as const) {
    const from = Date.now()
    const failed = await kovo.signIn(`ada${path.slice(1)}`, ADA, path).then(
      () => assert.fail('it signed in'),
      (error: unknown) => error,
    )
    t.diagnostic(`${path}: ${Date.now() - from} ms, with ${STEP_MS} ms for a step`)
    assert.ok(failed instanceof PersonaAuthError, String(failed))
    t.diagnostic(failed.message)
    assert.match(failed.message, reason)
    for (const secret of [ADA.password, 'eyJ']) assert.ok(!failed.message.includes(secret))
  }
  assert.equal(lab.came.filter(({ method }) => method === 'POST').length, 2)
})

/** A page that saves again and again and never waits for it, as one that shows who is online. */
const savesOn = (uid: string) =>
  LOGIN(
    '',
    `setInterval(() => commit('beat', idToken, ${uid}).catch(() => null), 50)
     void commit('beat', idToken, ${uid}).catch(() => null)`,
  )
async function signsInWhileItSaves(t: TestContext, uid: string): Promise<number> {
  const lab = await startFirebaseLab(t, 'firestore')
  lab.firestore.emulator.slow.changeMs = 200
  const app = await startApp(t, { 'GET /login': page(savesOn(uid)) })
  await kovoProject(t, lab, app, 3_000).signIn('ada', ADA)
  return lab.firestore.arrived.length
}
test('a page that goes on saving signs in while Kovo refuses each change', async t => {
  // So it was for every change before the branch.
  assert.equal(await signsInWhileItSaves(t, `'somebody-else'`), 0)
})
test("a page that goes on saving the account's own record signs in as well", async t =>
  void (await signsInWhileItSaves(t, 'uid')))

const note = (owner: string, t: string) => ({
  owner: { stringValue: owner },
  t: { stringValue: t },
})
/** A lab with data, both accounts signed in, and nothing counted yet. */
async function startScan(t: TestContext, routes: AppRoutes) {
  const lab = await startFirebaseLab(t, 'firestore')
  const { put, arrived } = lab.firestore
  await put('kc_notes/ada', note('ada', "Ada's milk"))
  await put('kc_notes/bob', note('bob', "Bob's paint"))
  const app = await startApp(t, { 'GET /login': page(LOGIN('')), ...routes })
  const kovo = kovoProject(t, lab, app)
  await Promise.all([kovo.signIn('ada', ADA), kovo.signIn('bob', BOB)])
  arrived.length = 0
  return { lab, app, kovo, put, arrived }
}
const SESSION = `const { idToken, uid } = JSON.parse(localStorage.getItem('session') ?? '{}')`

test('each page of a scan acts for its own account alone, with a token of another one at hand', async t => {
  let bobs = ''
  const { app, kovo, arrived } = await startScan(t, {
    // The app hands Bob's token to whoever asks, as one that leaks it does.
    'GET /token-of-bob': () => ({ body: bobs }),
    'GET /mixes': page(`<!doctype html><p id="said"></p><script type="module">${ASKS} ${SESSION}
      const other = await (await fetch('/token-of-bob')).text()
      const me = uid ?? 'visitor'
      const ended = one => one.then(answer => answer.status, () => 'refused')
      const all = [
        ended(read(me + '-own', idToken, 'kc_notes/' + me)), ended(read(me + '-nobody', undefined, 'kc_notes/bob')),
        ended(read(me + '-as-bob', other, 'kc_notes/bob')),
        openListen(me + '-listens-as-bob', other, { targetId: 2, documents: { documents: ['${DATABASE}/documents/kc_notes/bob'] } })
          .then(() => 'opened', () => 'refused'),
        ended(commit(me + '-saves', idToken, me)), ended(commit(me + '-saves-as-bob', other, 'bob')),
      ]
      document.getElementById('said').textContent = (await Promise.all(all)).join()
    </script>`),
  })
  bobs = /"idToken\\*":\\*"(eyJ[^"\\]+)/.exec(
    JSON.stringify(kovo.personasOf('bob').get('bob')?.session),
  )![1]!
  const { open } = await kovo.scan()
  // All of them are open at the same time, in one browser.
  const pages = await Promise.all(['ada', 'bob', 'anonymous'].map(open))
  await Promise.all(pages.map(({ page: its }) => its.goto(`${app.origin}/mixes`)))
  const said = await Promise.all(
    pages.map(async ({ page: its }) => {
      await its.locator('#said:not(:empty)').waitFor()
      return (await its.locator('#said').allTextContents())[0]
    }),
  )
  t.diagnostic(said.join(' | '))
  const users = arrived.map(one => {
    const token = String(one.headers.authorization ?? '').split('.')[1]
    const user = token ? JSON.parse(Buffer.from(token, 'base64url').toString()).sub : 'visitor'
    return `${whoOf(one)} as ${user}`
  })
  assert.deepEqual(users.sort(), [
    'ada-nobody as visitor',
    'ada-own as ada',
    'bob-as-bob as bob',
    'bob-listens-as-bob as visitor',
    'bob-nobody as visitor',
    'bob-own as bob',
    'visitor-nobody as visitor',
    'visitor-own as visitor',
  ])
  // Each button that saves is told, at the page that has it.
  // The one with the token of another account says so; without that the project has no address for the data.
  for (const [i, { heldBack }] of pages.entries()) {
    assert.equal(heldBack.length, 2)
    const [token, address] = [
      /not an ID token of the account whose page/,
      /: the project has no address/,
    ].map(why => heldBack.filter(reason => why.test(reason)).length)
    assert.deepEqual([token, address], i === 1 ? [0, 2] : [1, 1])
    for (const reason of heldBack)
      assert.match(
        reason,
        /^Kovo did not send a change that the page wanted to make( in kc_signed)? in Firestore: /,
      )
  }
  for (const { page: its } of pages) await its.close()
})

// Only when news come faster than a request takes there and back, a visit runs on as with a page that polls its app.
test('a page that listens to a great deal, with news all the time, holds up no visit', async t => {
  const LISTENS = (
    channels: number,
  ) => `<!doctype html><p id="ready"></p><script type="module">${ASKS} ${SESSION}
    let left = ${channels}
    const structuredQuery = { from: [{ collectionId: 'kc_notes' }],
      where: { fieldFilter: { field: { fieldPath: 'owner' }, op: 'EQUAL', value: { stringValue: uid } } } }
    const listen = async (_, i) => {
      const id = await openListen('listens', idToken, { targetId: 2, query: { parent: '${DATABASE}/documents', structuredQuery } })
      for (let seen = 0;;) {
        const text = await (await fetch(at('Listen', 'hears', '&SID=' + id + '&RID=rpc&CI=0&TYPE=xmlhttp&AID=' + seen))).text()
        for (const [, number] of text.matchAll(/\\[(\\d+),\\[/g)) seen = Math.max(seen, Number(number))
        if (left > 0 && text.includes('CURRENT') && --left === 0) document.getElementById('ready').textContent = 'ready'
      }
    }
    Array.from({ length: ${channels} }, listen)
  </script>`
  const { kovo, put, arrived } = await startScan(t, {
    'GET /quiet': page('<!doctype html><p id="ready">ready</p>'),
    'GET /listens': page(LISTENS(12)),
  })
  const visit = async (path: string) => {
    const from = Date.now()
    const { kind } = await kovo.visit('ada', path, { shows: ['#ready:not(:empty)'] })
    return { kind, ms: Date.now() - from }
  }
  const quiet = await visit('/quiet')
  let isOver = false
  let news = 0
  const changing = (async () => {
    while (!isOver) {
      await put('kc_notes/ada', note('ada', `news ${news++}`))
      await pause(100)
    }
  })()
  const busy = await visit('/listens')
  isOver = true
  await changing
  const waits = arrived.filter(one => whoOf(one) === 'hears').length
  t.diagnostic(
    `a quiet page ${quiet.ms} ms; 12 channels, ${news} changes, ${waits} waits: ${busy.ms} ms`,
  )
  assert.deepEqual([quiet.kind, busy.kind], ['quiesced', 'quiesced'])
  assert.ok(waits > 24, 'news came while it was visited')
})

test("what a scan records of a page is the same with the page's traffic to Firestore and without it", async t => {
  let asks: 'nothing' | 'reads' | 'saves' = 'nothing'
  const { app, kovo, arrived } = await startScan(t, {
    'GET /page': () => ({
      body: `<!doctype html><p id="said"></p><script type="module">${ASKS} ${SESSION}
        const data = await (await fetch('/data')).text()
        const asks = '${asks}'
        if (asks === 'saves') await commit('page', idToken, uid).catch(() => null)
        if (asks !== 'nothing') {
          await read('page', idToken, 'kc_notes/ada').then(answer => answer.text())
          const id = await openListen('page', idToken, { targetId: 2, documents: { documents: ['${DATABASE}/documents/kc_notes/ada'] } })
          void fetch(at('Listen', 'page', '&SID=' + id + '&RID=rpc&CI=0&TYPE=xmlhttp&AID=0')).then(answer => answer.text())
        }
        document.getElementById('said').textContent = data
      </script>`,
    }),
    'GET /data': () => ({ headers: { 'content-type': 'text/plain' }, body: 'from the app' }),
  })
  const look = async (what: typeof asks) => {
    asks = what
    const visited = await kovo.visit('ada', '/page', { shows: ['#said:not(:empty)'] })
    const { open, recorded } = await kovo.scan()
    const { page: its } = await open('ada')
    await its.goto(`${app.origin}/page`)
    await its.locator('#said:not(:empty)').waitFor()
    await its.close()
    for (const one of recorded)
      assert.ok(!one.includes("Ada's milk") && !one.includes('"https://firestore'), one)
    return {
      kind: visited.kind,
      documentBytes: typeof visited.subresources?.documentBytes,
      denied: visited.subresources?.denied,
      recorded: recorded.map(one => {
        const { method, finalOrigin, pathAndQuery, status, personaHandle } = JSON.parse(one)
        return [method, finalOrigin, pathAndQuery, status, personaHandle].join(' ')
      }),
    }
  }
  const without = await look('nothing')
  assert.deepEqual(
    [arrived.length, without.recorded],
    [0, ['/page', '/data'].map(path => `GET ${app.origin} ${path} 200 ada`)],
  )
  assert.deepEqual(await look('reads'), without)
  // Each of the two pages read, opened a channel and waited in it.
  assert.equal(arrived.length, 6)
  // A change that did not leave stands beside what a page was refused, as every call to Firestore did before.
  const denied = [{ origin: `https://${FIRESTORE}`, count: 1 }]
  assert.deepEqual(await look('saves'), { ...without, denied })
})
