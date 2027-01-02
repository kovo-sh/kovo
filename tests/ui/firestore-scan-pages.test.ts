/**
 * UI tier (real Chromium): the scan's browser on pages that show what the lab's Firestore holds. Ada and Bob sign in once, with
 * Kovo's own sign-in browser; then a scan opens their pages with the saved sessions. Each sees their own list, a visitor only what
 * is public, a page that stays open hears of a change made meanwhile, and listening makes no visit longer. A button saves, waits while a
 * proof holds the data, and is marked: a proof in whose time a page or a sign-in changed something does not stand. Without an address for
 * the data a change is told and does not leave, and a frame of another site gets nothing. Counted is what arrived at Kovo's real
 * Firestore server. The rules one by one: `tests/firestore-scan-pages.test.ts`.
 *
 * With the unchanged `firebase` library only under `KOVO_REQUIRE_DOCKER_TESTS=1`: it comes from a small image with pinned npm packages.
 */
import assert from 'node:assert/strict'
import { before, test } from 'node:test'
import { chromium } from 'playwright-core'
import { KOVO_EXECUTION_ATTESTATION_BINDING } from '../../src/server/boundary/browser/scoped-browser-attestor.ts'
import { scopedRenderSweepPort } from '../../src/server/verify/coding-prove/prove-browser-render-sweep-port.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { firebaseLibraries } from '../helpers/firebase-libraries.ts'
import { startScanRun } from '../helpers/firestore-scan-run.ts'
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
import { roundVisitsOf } from '../helpers/rendered-live-page.ts'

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
  const nameOf = path => '${DATABASE}/documents/' + path
  const says = (path, t) => ({ update: { name: nameOf(path), fields: { t: { stringValue: t } } } })
  const commits = (writes, token) => fetch(documents + ':commit', { method: 'POST', headers: signed(token),
    body: JSON.stringify({ writes }) }).then(answer => { if (!answer.ok) throw new Error(answer.status) })
  const commit = (path, token) => commits([says(path, 'by the page')], token)
  const shown = new Map()
  const show = document => {
    shown.set(document.name, document.fields.t.stringValue)
    globalThis.list.innerHTML = [...shown.values()].map(text => '<li>' + text + '</li>').join('')
  }
  const tell = text => fetch('/seen?' + encodeURIComponent(text))`
/** `then`: what the page does with the token before it shows that somebody is signed in. */
const login = (then = '') => `<!doctype html><form id="login"><input name="email" type="email">
  <input name="password" type="password"><button type="submit">Go</button></form><script>
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.target))
    const signedIn = await fetch(${JSON.stringify(SIGN_IN)}, { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password, returnSecureToken: true }) })
    const { idToken, localId } = await signedIn.json()
    ${then}
    localStorage.setItem('session', JSON.stringify({ uid: localId, idToken }))
    document.getElementById('login').remove()
  })
</script>`
/** As many apps do: the account's own record is written at every sign-in. */
const LOGIN_WITH_RECORD =
  login(`await fetch('https://firestore.googleapis.com/v1/${DATABASE}/documents:commit', { method: 'POST',
      headers: { authorization: 'Bearer ' + idToken },
      body: JSON.stringify({ writes: [{ update: { name: '${DATABASE}/documents/kc_signed/' + localId, fields: { t: { stringValue: email } } } }] }) })`)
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
  // One button for each way in which a page changes a list. With \`?as=\` it asks with a token that somebody hands it.
  '/tasks': `<!doctype html>${['add', 'finish', 'remove'].map(id => `<button id="${id}">${id}</button>`).join('')}<script>${ASKS}
    const token = new URLSearchParams(location.hash.slice(1)).get('as') ?? idToken
    const does = {
      add: () => commits([{ ...says('kc_signed/new', 'Buy tea'), currentDocument: { exists: false } }], token),
      finish: async () => {
        const got = await fetch(documents + ':batchGet', { method: 'POST', headers: signed(token),
          body: JSON.stringify({ documents: [nameOf('kc_signed/old')] }) })
        const [{ found }] = await got.json()
        const { updateTime, fields } = found
        await commits([{ ...says('kc_signed/old', fields.t.stringValue + ' (done)'), currentDocument: { updateTime } }], token)
      },
      remove: () => commits([{ delete: nameOf('kc_signed/gone') }], token),
    }
    for (const [id, act] of Object.entries(does))
      document.getElementById(id).onclick = () => act().then(() => tell(id), () => tell('not ' + id))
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

/** The lab with a note of each account and a public one, and both accounts signed in. `address`: whether a scan can ask for the data. */
async function startScan(
  t: Parameters<typeof startFirebaseLab>[0],
  routes: AppRoutes,
  address: 'no_address' | 'address' = 'no_address',
) {
  const lab = await startFirebaseLab(t, 'firestore')
  const { put } = lab.firestore
  await put('kc_notes/a1', note('ada', 'Milk'))
  await put('kc_notes/a2', note('ada', 'Bread'))
  await put('kc_notes/b1', note('bob', 'Paint'))
  await put('kc_open/hello', note('nobody', 'Welcome'))
  const app = await startApp(t, routes)
  const data = address === 'address' ? lab.firestore.data : null
  const kovo = kovoProject(t, lab, app, 5_000, data)
  await Promise.all([kovo.signIn('ada', ADA), kovo.signIn('bob', BOB)])
  lab.firestore.arrived.length = 0
  return { lab, app, kovo, put }
}
const BY_HAND: AppRoutes = {
  'GET /login': () => ({ body: login() }),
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

test('without an address for the data a change is told and does not leave, and the visit goes on', async t => {
  const { lab, app, kovo } = await startScan(t, BY_HAND)
  const why =
    'Kovo did not send a change that the page wanted to make in kc_signed in Firestore: the project has no address at which a scan asks ' +
    'for this data. A button that makes it does nothing here, and that is no fault of the app'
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
    roundVisitsOf(runtime),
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

/** The same with an address for the data, three tasks and a run. */
async function startRun(t: Parameters<typeof startFirebaseLab>[0], routes: AppRoutes) {
  const scan = await startScan(t, routes, 'address')
  for (const task of ['old', 'gone'])
    await scan.put(`kc_signed/${task}`, { t: { stringValue: task } })
  const { lab, kovo, app } = scan
  const run = await startScanRun(t, kovo, app, lab.firestore.data)
  lab.firestore.arrived.length = 0
  const task = (id: string) => lab.firestore.emulator.fieldsOf(`kc_signed/${id}`)?.t?.stringValue
  const commits = () => lab.firestore.arrived.filter(({ body }) => body.includes('"writes"')).length
  /** Until the page has told `count` things. */
  const told = async (count: number) => {
    while (app.seen.length < count) await new Promise(done => setTimeout(done, 5))
    return app.seen
  }
  return { ...scan, run, task, commits, told }
}
type Run = Awaited<ReturnType<typeof startRun>>
const pause = (ms: number) => new Promise(done => setTimeout(done, ms))

/** One button adds a task, one finishes one in a transaction, one deletes one; each is marked, and none is evidence. */
async function buttonsSave({ run, app, task, told }: Run): Promise<void> {
  const { page, heldBack } = await run.open('ada')
  await page.goto(`${app.origin}/tasks`)
  for (const [i, id] of ['add', 'finish', 'remove'].entries()) {
    await page.locator(`#${id}`).click()
    assert.equal((await told(i + 1)).at(-1), id, heldBack.join())
  }
  await page.close()
  assert.deepEqual([task('new'), task('old'), task('gone')], ['Buy tea', 'old (done)', undefined])
  assert.deepEqual(heldBack, [])
  const marks = run.marks()
  assert.equal(marks.length, 3)
  assert.equal(run.spent(), 3, "each counts toward the run's budget of requests")
  assert.ok(
    marks.every(({ method, settledAfterSeq }) => method === 'POST' && settledAfterSeq !== null),
  )
  assert.ok(!run.factLog.orderedExchanges().some(({ origin }) => origin.includes('googleapis')))
}

test('a button adds, one finishes in a transaction and one deletes, each marked and none evidence', async t => {
  await buttonsSave(await startRun(t, BY_HAND))
})

test('while a proof holds the data a button waits, and a proof in whose time it saves does not stand', async t => {
  const { run, app, task, commits, told } = await startRun(t, BY_HAND)
  const { page } = await run.open('ada')
  await page.goto(`${app.origin}/tasks`)
  assert.equal(await run.proves(async () => {}), 'confirmed')

  const release = await run.holds()
  const before = commits()
  await page.locator('#add').click()
  await pause(300)
  assert.deepEqual([commits(), task('new'), app.seen], [before, undefined, []])
  assert.deepEqual(run.marks(), [], 'what waits has changed nothing')
  release()
  assert.deepEqual(await told(1), ['add'])

  const during = await run.proves(async () => {
    await page.locator('#remove').click()
    await told(2)
  })
  assert.equal(during, 'foreign_mutations_in_window')
  assert.equal(await run.proves(async () => {}), 'confirmed', 'the next one stands again')
  // A page that closes while its change waits: that one is never made.
  const again = await run.holds()
  await page.locator('#finish').click()
  await pause(300)
  await page.close()
  again()
  await pause(100)
  assert.equal(task('old'), 'old')
})

test('a sign-in in the middle of a scan is marked, and waits when the clock asked for it', async t => {
  const { lab, kovo, run, commits } = await startRun(t, {
    ...BY_HAND,
    'GET /login': () => ({ body: LOGIN_WITH_RECORD }),
  })
  assert.deepEqual(run.marks(), [], 'the sign-ins before the scan mark nothing')
  const ada = kovo.ids.get('ada') ?? assert.fail()
  const signsIn = async () => {
    const minted = await kovo.manager.mintIsolatedPersonaSession('ada', run.runId, {
      ...{ storage: kovo.store, projectId: kovo.projectId, personaId: ada },
      universe: CANONICAL_LOGIN,
      waiting: new AbortController().signal,
    })
    assert.equal(minted.kind, 'minted')
  }
  assert.equal(await run.proves(signsIn), 'foreign_mutations_in_window')
  assert.equal(await run.proves(async () => {}), 'confirmed')
  assert.equal(run.marks().length, 1)

  // A round that holds the data and waits for a sign-in gets one.
  const release = await run.holds()
  await signsIn()
  assert.equal(run.marks().length, 2)
  const before = commits()
  const arrived = lab.arrived.length
  const byClock = kovo.manager.startRunRefreshers(kovo.store, run.runId, kovo.projectId, [ada])
  while (!lab.arrived.slice(arrived).some(({ path }) => path.includes('signInWithPassword')))
    await pause(5)
  await pause(300)
  assert.equal(commits(), before, 'it waits')
  release()
  await byClock
  assert.equal(commits(), before + 1)
  assert.equal(run.marks().length, 3)
})

test("a visit that may write nothing writes nothing, and Bob's page changes nothing with Ada's token", async t => {
  const { run, app, commits, kovo, told, task } = await startRun(t, BY_HAND)
  const { labGateway } = run.grant
  assert.ok(labGateway?.kind === 'gateway')
  const asked: string[] = []
  const { page, heldBack } = await run.open('ada', {
    kind: 'admitted',
    admit: async ({ method, url }) => {
      if (method === 'GET') return
      asked.push(`${method} ${url}`)
      throw new Error('this visit only reads')
    },
    ...{ admitTunnel: async () => undefined, admitClientMessage: async () => undefined },
  })
  await page.goto(`${app.origin}/tasks`)
  await page.locator('#add').click()
  assert.deepEqual(await told(1), ['not add'])
  await page.close()
  assert.deepEqual(asked, [`POST ${labGateway.origin}/v1/${DATABASE}/documents:commit`])
  assert.match(
    heldBack.join(),
    /in kc_signed in Firestore: this visit does not allow it\. A button/,
  )

  const nonce = 'scanPagesNonce0123456789abcdefABCDEF'
  const swept = await scopedRenderSweepPort(
    ...([roundVisitsOf(run.runtime), AbortSignal.timeout(30_000), () => undefined] as const),
  ).visit({
    ...{ persona: 'ada', url: `${app.origin}/saves-at-once`, timeoutMs: 30_000 },
    attestationNonce: nonce,
    guard: { kind: 'consult', consult: ({ method }) => (method === 'GET' ? 'proceed' : 'abort') },
  })
  assert.equal(swept.kind, 'loaded', JSON.stringify(swept))

  const session = kovo.personasOf('ada').get('ada')?.session ?? assert.fail()
  const token = /eyJ[\w-]+\.[\w-]+\.[\w-]+/.exec(JSON.stringify(session))?.[0] ?? assert.fail()
  const bobs = await run.open('bob')
  await bobs.page.goto(`${app.origin}/tasks#as=${token}`)
  await bobs.page.locator('#add').click()
  assert.deepEqual((await told(2)).slice(1), ['not add'])
  await bobs.page.close()
  assert.deepEqual([commits(), task('new'), run.marks()], [0, undefined, []])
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
        universe: CANONICAL_LOGIN,
        requestGuard: UNGUARDED_REQUESTS,
        onCounter: () => undefined,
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
      const at = id => db.doc('kc_signed/' + id)
      const does = {
        add: () => at('new').set({ t: 'Buy tea' }),
        finish: () => db.runTransaction(async all => all.update(at('old'), { t: (await all.get(at('old'))).data().t + ' (done)' })),
        remove: () => at('gone').delete(),
      }
      ${code}</script>`
    : `<script type="importmap">
      {"imports":{"https://www.gstatic.com/firebasejs/${version}/firebase-app.js":"/lib/app.js"}}</script>
      <script type="module">
      import { initializeApp } from '/lib/app.js'
      import { getAuth, onAuthStateChanged, signInWithEmailAndPassword } from '/lib/auth.js'
      import { collection, deleteDoc, doc, getDocs, getFirestore, onSnapshot, query, runTransaction, setDoc, where }
        from '/lib/firestore.js'
      const app = initializeApp(${CONFIG})
      const auth = getAuth(app)
      const signIn = (email, password) => signInWithEmailAndPassword(auth, email, password)
      const onUser = then => onAuthStateChanged(auth, then)
      const db = getFirestore(app)
      const find = user => (user ? query(collection(db, 'kc_notes'), where('owner', '==', user.uid)) : collection(db, 'kc_open'))
      const once = (found, then) => getDocs(found).then(got => then(got.docs.map(one => one.data().t)))
      const watch = (found, then) => onSnapshot(found, got => then(got.docs.map(one => one.data().t)))
      const at = id => doc(db, 'kc_signed/' + id)
      const does = {
        add: () => setDoc(at('new'), { t: 'Buy tea' }),
        finish: () => runTransaction(db, async all => all.update(at('old'), { t: (await all.get(at('old'))).data().t + ' (done)' })),
        remove: () => deleteDoc(at('gone')),
      }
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

const BUTTONS = `<!doctype html>${['add', 'finish', 'remove'].map(id => `<button id="${id}">${id}</button>`).join('')}`
const ACTS = `const tell = text => fetch('/seen?' + encodeURIComponent(text))
  onUser(() => {
    for (const [id, act] of Object.entries(does))
      document.getElementById(id).onclick = () => act().then(() => tell(id), error => tell('not ' + id + ' ' + error.code))
  })`

test(
  'the pages of an app with the unchanged library show and save the same',
  { skip: SKIP },
  async t => {
    const library = await firebaseLibraries(t, VERSIONS)
    for (const version of VERSIONS)
      await t.test(`firebase ${version}`, async t => {
        const script = (body: string) => () => ({
          headers: { 'content-type': 'text/javascript' },
          body,
        })
        const page = (html: string, code: string) => () => ({ body: html + loaded(version, code) })
        const routes: AppRoutes = {
          'GET /lib/app.js': script(library[version].app),
          'GET /lib/auth.js': script(library[version].auth),
          'GET /lib/firestore.js': script(library[version].firestore),
          'GET /login': page(LIBRARY_LOGIN, SIGNS_IN),
          'GET /reads': page(LIST, `${SHOW}; onUser(user => once(find(user), show))`),
          'GET /listens': page(LIST, `${SHOW}; onUser(user => watch(find(user), show))`),
          'GET /tasks': page(BUTTONS, ACTS),
        }
        await showsToEach(t, await startScan(t, routes))
        await buttonsSave(await startRun(t, routes))
      })
  },
)
