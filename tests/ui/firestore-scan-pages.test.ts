/**
 * UI tier (real Chromium): the scan's browser on pages that show what the lab's Firestore holds. Ada and Bob sign in once, with
 * Kovo's own sign-in browser; then a scan opens their pages with the saved sessions. Each sees their own list, a visitor only what
 * is public, a page that stays open hears of a change made meanwhile, and listening makes no visit longer. A change that a page wants
 * to make is told and does not leave, and a frame of another site gets nothing. Counted is what arrived at Kovo's real Firestore
 * server. The rules one by one: `tests/firestore-scan-pages.test.ts`.
 *
 * With the unchanged `firebase` library only under `KOVO_REQUIRE_DOCKER_TESTS=1`: it comes from a small image with pinned npm packages.
 */
import assert from 'node:assert/strict'
import { before, test } from 'node:test'
import { chromium } from 'playwright-core'
import { KOVO_EXECUTION_ATTESTATION_BINDING } from '../../src/server/boundary/browser/scoped-browser-attestor.ts'
import { scopedRenderSweepPort } from '../../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import { firebaseLibraries } from '../helpers/firebase-libraries.ts'
import {
  ADA,
  BOB,
  kovoProject,
  startApp,
  startFirebaseLab,
  WEB_KEY,
  type AppRoutes,
} from '../helpers/firebase-sign-in-lab.ts'
import { UNGUARDED_REQUESTS } from '../helpers/unguarded-requests.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const SKIP =
  process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1'
    ? false
    : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'
// A missing browser fails here, by name, and not as a page that shows nothing.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

const SIGN_IN = `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${WEB_KEY}`
const DATABASE = 'projects/app-a-lab/databases/(default)'
/** What a page does by hand as the library does it. The session is a JSON text, as the older versions keep it. */
const ASKS = `
  const host = 'https://firestore.googleapis.com'
  const documents = host + '/v1/${DATABASE}/documents'
  const { idToken, uid } = JSON.parse(self.origin === 'null' ? '{}' : localStorage.getItem('session') ?? '{}')
  const signed = token => (token ? { authorization: 'Bearer ' + token } : {})
  const notes = uid
    ? { from: [{ collectionId: 'kc_notes' }], where: { fieldFilter: { field: { fieldPath: 'owner' }, op: 'EQUAL', value: { stringValue: uid } } } }
    : { from: [{ collectionId: 'kc_open' }] }
  const channel = host + '/google.firestore.v1.Firestore/Listen/channel?VER=8&database=${DATABASE}'
  const open = (token, structuredQuery = notes) => fetch(channel + '&RID=1&CVER=22', { method: 'POST', body: new URLSearchParams({
    count: '1', ofs: '0',
    req0___data__: JSON.stringify({ database: '${DATABASE}', addTarget: { targetId: 2, query: { parent: '${DATABASE}/documents', structuredQuery } } }),
    ...(token ? { headers: 'Authorization:Bearer ' + token + '\\r\\n' } : {}),
  }) }).then(async answer => /"c","([^"]+)"/.exec(await answer.text())[1])
  const read = (path, token) => fetch(documents + '/' + path, { headers: signed(token) }).then(answer => 'got ' + answer.status)
  const commit = (path, token) => fetch(documents + ':commit', { method: 'POST', headers: signed(token),
    body: JSON.stringify({ writes: [{ update: { name: '${DATABASE}/documents/' + path, fields: { t: { stringValue: 'by the page' } } } }] }) })
  const shown = new Map()
  const show = document => {
    shown.set(document.name, document.fields.t.stringValue)
    globalThis.list.innerHTML = [...shown.values()].map(text => '<li>' + text + '</li>').join('')
  }
  const tell = text => fetch('/seen?' + encodeURIComponent(text))`
const LOGIN = `<!doctype html><form id="login"><input name="email" type="email">
  <input name="password" type="password"><button type="submit">Go</button></form><script>
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.target))
    const signedIn = await fetch(${JSON.stringify(SIGN_IN)}, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password, returnSecureToken: true }) })
    const { idToken, localId } = await signedIn.json()
    localStorage.setItem('session', JSON.stringify({ uid: localId, idToken }))
    document.getElementById('login').remove()
  })
</script>`
const LIST = `<!doctype html><ul id="list"></ul>`
const PAGES: Record<string, string> = {
  // Asks once.
  '/reads': `${LIST}<script type="module">${ASKS}
    const answer = await fetch(documents + ':runQuery', { method: 'POST', headers: signed(idToken), body: JSON.stringify({ structuredQuery: notes }) })
    for (const { document } of await answer.json()) if (document) show(document)
  </script>`,
  // Asks for as long as it is open.
  '/listens': `${LIST}<script type="module">${ASKS}
    const id = await open(idToken)
    for (let seen = 0;;) {
      const text = await (await fetch(channel + '&SID=' + id + '&RID=rpc&CI=0&TYPE=xmlhttp&AID=' + seen)).text()
      for (let rest = text; rest !== '';) {
        const at = rest.indexOf('\\n')
        const end = at + 1 + Number(rest.slice(0, at))
        for (const [number, content] of JSON.parse(rest.slice(at + 1, end))) {
          seen = number
          for (const { documentChange } of Array.isArray(content) ? content : []) if (documentChange) show(documentChange.document)
        }
        rest = rest.slice(end)
      }
    }
  </script>`,
  '/saves': `<!doctype html><button id="save">Save</button><script>${ASKS}
    document.getElementById('save').onclick = () => commit('kc_signed/' + uid, idToken).then(() => tell('saved'), () => tell('not saved'))
  </script>`,
  // Wants to change something as soon as it is open.
  '/saves-at-once': `${LIST}<script type="module">${ASKS}
    await commit('kc_signed/' + uid, idToken).catch(() => null)
    const answer = await fetch(documents + ':runQuery', { method: 'POST', headers: signed(idToken), body: JSON.stringify({ structuredQuery: notes }) })
    for (const { document } of await answer.json()) if (document) show(document)
  </script>`,
  // An origin of its own, as another site's frame has, with the token that its opener hands it.
  '/frame': `<!doctype html><script>${ASKS}
    onmessage = async ({ data }) => {
      const all = [open(undefined), open(data), read('kc_notes/ada', data), read('kc_open/hello')]
      parent.postMessage((await Promise.all(all.map(one => one.then(() => 'answered', () => 'refused')))).join(), '*')
    }
  </script>`,
  '/frames': `<!doctype html><p id="said"></p><script type="module">${ASKS}
    const frame = Object.assign(document.createElement('iframe'), { src: '/frame' })
    await new Promise(done => { frame.onload = done; document.body.append(frame) })
    const said = new Promise(done => addEventListener('message', done, { once: true }))
    frame.contentWindow.postMessage(idToken, '*')
    document.getElementById('said').textContent = 'frame ' + (await said).data
  </script>`,
}
const note = (owner: string, t: string) => ({
  owner: { stringValue: owner },
  t: { stringValue: t },
})
const SHOWS = { shows: ['li'] }

/** The lab with a note of each account and a public one, and both accounts signed in. */
async function startScan(t: Parameters<typeof startFirebaseLab>[0], routes: AppRoutes) {
  const lab = await startFirebaseLab(t, 'firestore')
  const { put } = lab.firestore
  await put('kc_notes/a1', note('ada', 'Milk'))
  await put('kc_notes/a2', note('ada', 'Bread'))
  await put('kc_notes/b1', note('bob', 'Paint'))
  await put('kc_open/hello', note('nobody', 'Welcome'))
  const app = await startApp(t, routes)
  const kovo = kovoProject(t, lab, app)
  await Promise.all([kovo.signIn('ada', ADA), kovo.signIn('bob', BOB)])
  lab.firestore.arrived.length = 0
  return { lab, app, kovo, put }
}
const BY_HAND: AppRoutes = {
  'GET /login': () => ({ body: LOGIN }),
  ...Object.fromEntries(
    Object.entries(PAGES).map(([path, body]) => [
      `GET ${path}`,
      () => ({
        headers: path === '/frame' ? { 'content-security-policy': 'sandbox allow-scripts' } : {},
        body,
      }),
    ]),
  ),
}
const itemsOf = (html: string) =>
  [...(/<ul id="list">.*?<\/ul>/s.exec(html)?.[0] ?? assert.fail(html)).matchAll(/<li>([^<]*)</g)]
    .map(([, text]) => text)
    .sort()

/** What each page of the app shows to whom, and how long the visits take. `path`: by whether the page listens. */
async function showsToEach(
  t: Parameters<typeof startFirebaseLab>[0],
  { app, kovo, put }: Awaited<ReturnType<typeof startScan>>,
): Promise<void> {
  for (const path of ['/reads', '/listens'])
    for (const [handle, items] of [
      ['ada', ['Bread', 'Milk']],
      ['bob', ['Paint']],
      [null, ['Welcome']],
    ] as const) {
      const from = Date.now()
      const seen = await kovo.visit(handle, path, SHOWS)
      t.diagnostic(`${path} as ${handle ?? 'a visitor'}: ${Date.now() - from} ms`)
      assert.deepEqual(itemsOf(seen.domSnippet), items, `${path} ${handle}`)
      assert.equal(seen.kind, 'quiesced')
      assert.deepEqual(seen.subresources?.heldBack, [])
    }
  const scan = await kovo.scan()
  const { page } = await scan.open('ada')
  await page.goto(`${app.origin}/listens`)
  await page.getByText('Bread').waitFor()
  await put('kc_notes/a3', note('ada', 'Eggs'))
  await page.getByText('Eggs').waitFor()
  assert.deepEqual((await page.locator('li').allTextContents()).sort(), ['Bread', 'Eggs', 'Milk'])
  await page.close()
  assert.ok(scan.recorded.length > 0)
  assert.ok(!scan.recorded.some(one => one.includes('Bread')))
}

test("each account's page shows its own list, and one that stays open hears of a change", async t => {
  await showsToEach(t, await startScan(t, BY_HAND))
})

test('a change that a page wants to make is told and does not leave, and the visit goes on', async t => {
  const { lab, app, kovo } = await startScan(t, BY_HAND)
  const why =
    'Kovo does not let a page change data in Firestore during a scan yet (commit): a button that saves something does nothing here, ' +
    'and that is no fault of the app'
  const visited = await kovo.visit('ada', '/saves-at-once', SHOWS)
  assert.deepEqual(visited.subresources?.heldBack, [{ reason: why, count: 1 }])
  assert.deepEqual(itemsOf(visited.domSnippet), ['Bread', 'Milk'])

  const { open, runtime } = await kovo.scan()
  const { page, heldBack } = await open('ada')
  await page.goto(`${app.origin}/saves`)
  await page.locator('#save').click()
  while (app.seen.length === 0) await new Promise(done => setTimeout(done, 10))
  await page.close()
  assert.deepEqual([app.seen, heldBack], [['not saved'], [why]])

  // The host's own round over the pages of an app stops at any request that could write: here none could.
  const swept = await scopedRenderSweepPort(
    runtime,
    AbortSignal.timeout(30_000),
    () => undefined,
  ).visit({
    ...{ persona: 'ada', url: `${app.origin}/saves-at-once`, timeoutMs: 30_000 },
    attestationNonce: 'scanPagesNonce0123456789abcdefABCDEF',
    guard: { kind: 'consult', consult: ({ method }) => (method === 'GET' ? 'proceed' : 'abort') },
  })
  assert.equal(swept.kind, 'loaded', JSON.stringify(swept))
  assert.equal(lab.firestore.emulator.fieldsOf('kc_signed/ada'), null)
  assert.ok(!lab.firestore.arrived.some(({ path }) => path.endsWith(':commit')))
})

test("a frame of another site gets nothing, and a stored script runs in the app's page and is seen", async t => {
  const { lab, app, kovo, put } = await startScan(t, BY_HAND)
  const framed = await kovo.visit('ada', '/frames', { shows: ['#said:not(:empty)'] })
  assert.match(framed.domSnippet, /frame refused,refused,refused,refused</)
  assert.deepEqual(lab.firestore.arrived, [])

  const nonce = 'scanPagesNonce0123456789abcdefABCDEF'
  await put(
    'kc_notes/a4',
    note('ada', `<img src="/none" onerror="${KOVO_EXECUTION_ATTESTATION_BINDING}('${nonce}')">`),
  )
  const { runtime } = await kovo.scan()
  const url = `${app.origin}/listens`
  const seen = async (persona: string) =>
    (
      await runtime.visitPage(persona, url, {
        ...{ attestationNonce: nonce, signal: AbortSignal.timeout(30_000) },
        requestGuard: UNGUARDED_REQUESTS,
      })
    ).c8Attested
  assert.deepEqual([await seen('ada'), await seen('bob')], [true, false])
})

const CONFIG = JSON.stringify({
  ...{ apiKey: WEB_KEY, authDomain: 'app-a.firebaseapp.com', projectId: 'app-a-lab' },
})
const VERSIONS = ['13.5.1', '8.10.1'] as const
/** Loads a version. `find`: the notes of a user, or what is public; `once` and `watch` hand out the texts of what it finds. */
const loaded = (version: (typeof VERSIONS)[number], code: string): string =>
  version === '8.10.1'
    ? `${['app', 'auth', 'firestore'].map(name => `<script src="/lib/${name}.js"></script>`).join('')}<script>
      firebase.initializeApp(${CONFIG})
      const auth = firebase.auth()
      const signIn = (email, password) => auth.signInWithEmailAndPassword(email, password)
      const onUser = then => auth.onAuthStateChanged(then)
      const db = firebase.firestore()
      const find = user => (user ? db.collection('kc_notes').where('owner', '==', user.uid) : db.collection('kc_open'))
      const once = (found, then) => found.get().then(got => then(got.docs.map(one => one.data().t)))
      const watch = (found, then) => found.onSnapshot(got => then(got.docs.map(one => one.data().t)))
      ${code}</script>`
    : `<script type="importmap">
      {"imports":{"https://www.gstatic.com/firebasejs/${version}/firebase-app.js":"/lib/app.js"}}</script>
      <script type="module">
      import { initializeApp } from '/lib/app.js'
      import { getAuth, onAuthStateChanged, signInWithEmailAndPassword } from '/lib/auth.js'
      import { collection, getDocs, getFirestore, onSnapshot, query, where } from '/lib/firestore.js'
      const app = initializeApp(${CONFIG})
      const auth = getAuth(app)
      const signIn = (email, password) => signInWithEmailAndPassword(auth, email, password)
      const onUser = then => onAuthStateChanged(auth, then)
      const db = getFirestore(app)
      const find = user => (user ? query(collection(db, 'kc_notes'), where('owner', '==', user.uid)) : collection(db, 'kc_open'))
      const once = (found, then) => getDocs(found).then(got => then(got.docs.map(one => one.data().t)))
      const watch = (found, then) => onSnapshot(found, got => then(got.docs.map(one => one.data().t)))
      ${code}</script>`
const SHOW = `const show = texts => { document.getElementById('list').innerHTML = texts.map(text => '<li>' + text + '</li>').join('') }`
const LIBRARY_LOGIN = `<!doctype html><form id="login"><input name="email" type="email">
  <input name="password" type="password"><button type="submit">Go</button></form>`
const SIGNS_IN = `document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.target))
    await signIn(email, password)
    document.getElementById('login').remove()
  })`

test('the pages of an app with the unchanged library show the same', { skip: SKIP }, async t => {
  const library = await firebaseLibraries(t, VERSIONS)
  for (const version of VERSIONS)
    await t.test(`firebase ${version}`, async t => {
      const script = (body: string) => () => ({
        headers: { 'content-type': 'text/javascript' },
        body,
      })
      const page = (html: string, code: string) => () => ({ body: html + loaded(version, code) })
      const scan = await startScan(t, {
        'GET /lib/app.js': script(library[version].app),
        'GET /lib/auth.js': script(library[version].auth),
        'GET /lib/firestore.js': script(library[version].firestore),
        'GET /login': page(LIBRARY_LOGIN, SIGNS_IN),
        'GET /reads': page(LIST, `${SHOW}; onUser(user => once(find(user), show))`),
        'GET /listens': page(LIST, `${SHOW}; onUser(user => watch(find(user), show))`),
      })
      await showsToEach(t, scan)
    })
})
