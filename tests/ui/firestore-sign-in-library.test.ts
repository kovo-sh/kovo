/**
 * UI tier (real Chromium): Kovo's sign-in browser on an app whose page reads its user's profile from Firestore right after the
 * sign-in, with the unchanged `firebase` library in four versions. The lab is the real `kovo-firebase` program and Kovo's real
 * Firestore server, in front of a stand-in for Google's emulator (`fake-firestore-channels.ts`), and both go by a clock that the
 * test moves. In every version Ada signs in, twice: on a page that then closes and keeps its documents in the browser, and on
 * one that stays open, hears of somebody else's change, and goes on after its token ran out. She also signs in to an app that needs
 * the profile before it asks its own server for a session, however long the profile takes. And to two apps that write her own record
 * during the sign-in and wait for it, five times each. And, with Google's own emulator behind the server, to one that deletes a field of
 * her record (`deleteField()`). What a page may not do there:
 * `tests/firestore-sign-in-rules.test.ts` and `tests/ui/firestore-sign-in-pages.test.ts`.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`: the library comes from a small image with pinned npm packages.
 */
import assert from 'node:assert/strict'
import { before, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { firebaseLibraries, type FirebaseLibraries } from '../helpers/firebase-libraries.ts'
import { startRealEmulator } from '../helpers/real-firestore-emulator.ts'
import {
  ADA,
  kovoProject,
  startApp,
  startFirebaseLab,
  WEB_KEY,
  type AppRoutes,
} from '../helpers/firebase-sign-in-lab.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const SKIP =
  process.env['KOVO_REQUIRE_DOCKER_TESTS'] === '1'
    ? false
    : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'
// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  if (SKIP !== false) return
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})
const VERSIONS = ['13.5.1', '10.7.1', '9.9.0', '8.10.1'] as const
type Version = (typeof VERSIONS)[number]

const CONFIG = JSON.stringify({
  ...{ apiKey: WEB_KEY, authDomain: 'app-a.firebaseapp.com', projectId: 'app-a-lab' },
})
/** Whether the library keeps the documents in the browser, too. */
type Store = 'memory' | 'browser'
/** How the modular versions are told to keep them; 9.9.0 knows only the first way. */
const kept = (version: Version): string =>
  version === '9.9.0'
    ? 'const db = getFirestore(app); await enableIndexedDbPersistence(db)'
    : 'const db = initializeFirestore(app, { localCache: persistentLocalCache() })'
/** Loads a version. `signIn`, `onUser` and `watch`, which tells every picture of a document, are the same in all of them. */
const loaded = (version: Version, store: Store, code: string): string =>
  version === '8.10.1'
    ? `${['app', 'auth', 'firestore'].map(name => `<script src="/lib/${name}.js"></script>`).join('')}<script>
      firebase.initializeApp(${CONFIG})
      const auth = firebase.auth()
      const signIn = (email, password) => auth.signInWithEmailAndPassword(email, password)
      const onUser = then => auth.onAuthStateChanged(then)
      const db = firebase.firestore()
      ${store === 'browser' ? 'db.enablePersistence()' : ''}
      const watch = (path, then, failed) => db.doc(path).onSnapshot(got => then(got.data()), failed)
      const read = path => db.doc(path).get().then(got => got.data())
      const now = () => firebase.firestore.FieldValue.serverTimestamp()
      const gone = () => firebase.firestore.FieldValue.delete()
      const write = (path, data, how = {}) => db.doc(path).set(data, how)
      ${code}</script>`
    : `<script type="importmap">
      {"imports":{"https://www.gstatic.com/firebasejs/${version}/firebase-app.js":"/lib/app.js"}}</script>
      <script type="module">
      import { initializeApp } from '/lib/app.js'
      import { getAuth, onAuthStateChanged, signInWithEmailAndPassword } from '/lib/auth.js'
      import { deleteField, doc, enableIndexedDbPersistence, getDoc, getFirestore, initializeFirestore, onSnapshot, serverTimestamp, setDoc }
        from '/lib/firestore.js'
      ${version === '9.9.0' ? '' : "import { persistentLocalCache } from '/lib/firestore.js'"}
      const app = initializeApp(${CONFIG})
      const auth = getAuth(app)
      const signIn = (email, password) => signInWithEmailAndPassword(auth, email, password)
      const onUser = then => onAuthStateChanged(auth, then)
      ${store === 'browser' ? kept(version) : 'const db = getFirestore(app)'}
      const watch = (path, then, failed) => onSnapshot(doc(db, path), got => then(got.data()), failed)
      const read = path => getDoc(doc(db, path)).then(got => got.data())
      const now = () => serverTimestamp()
      const gone = () => deleteField()
      const write = (path, data, how = {}) => setDoc(doc(db, path), data, how)
      ${code}</script>`
/**
 * The app has one page: a form under a greeting that everybody may read, and in its place the profile of whoever is signed in. Both
 * come from Firestore, for as long as the page is open.
 */
const FORM = `<form id="login"><input name="email" type="email">
  <input name="password" type="password"><button type="submit">Go</button></form><p id="who"></p>`
const CODE = `
  const tell = text => fetch('/seen?' + encodeURIComponent(text))
  document.getElementById('login').addEventListener('submit', event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.target))
    signIn(email, password).catch(error => tell('error ' + error.code))
  })
  watch('kc_open/greeting', data => data && tell('greeting ' + data.t), error => tell('refused ' + error.code))
  onUser(user => user && watch('kc_notes/' + user.uid, async data => {
    if (data === undefined) return
    document.getElementById('who').textContent = data.t
    document.getElementById('login').hidden = true
    await tell('profile ' + data.t)
  }, error => tell('refused ' + error.code)))`

/** Another app: its server gives a session only to whoever comes with the profile, and nothing is shown meanwhile. */
const PROFILE_FIRST = `
  let asked = false
  document.getElementById('login').addEventListener('submit', event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.target))
    document.getElementById('login').hidden = true
    signIn(email, password)
  })
  onUser(user => user && watch('kc_notes/' + user.uid, async data => {
    if (data === undefined || asked) return
    asked = true
    const body = JSON.stringify({ idToken: await user.getIdToken(), profile: data.t })
    await fetch('/session', { method: 'POST', body })
  }))`

/** A page that shows who signed in only after it did `then` with the account's own record. */
const recordFirst = (then: string): string => `
  const tell = text => fetch('/seen?' + encodeURIComponent(text))
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.target))
    const { user } = await signIn(email, password)
    const record = 'kc_signed/' + user.uid
    ${then}
    document.getElementById('who').textContent = email
    document.getElementById('login').remove()
  })`
const WRITES_EACH_TIME = recordFirst(
  `await write(record, { t: email, seenAt: now() }, { merge: true })`,
)
const MAKES_IT_ONCE = recordFirst(
  `const found = await read(record)
    await tell(found ? 'found it' : 'made it')
    if (!found) await write(record, { t: email, seenAt: now() })`,
)

const DELETES_A_FIELD = recordFirst(
  `await write(record, { t: email, old: 'was there' })
    const before = Object.keys(await read(record)).sort().join()
    await write(record, { old: gone() }, { merge: true })
    await tell('had ' + before + ', has ' + Object.keys(await read(record)).sort().join())`,
)

function appWith(library: FirebaseLibraries<Version>, version: Version): AppRoutes {
  const script = (body: string) => () => ({ headers: { 'content-type': 'text/javascript' }, body })
  const page =
    (store: Store, code = CODE) =>
    () => ({ body: `<!doctype html>${FORM}${loaded(version, store, code)}` })
  return {
    'GET /lib/app.js': script(library[version].app),
    'GET /lib/auth.js': script(library[version].auth),
    'GET /lib/firestore.js': script(library[version].firestore),
    'GET /login': page('memory'),
    'GET /keeps': page('browser'),
    'GET /profile-first': page('memory', PROFILE_FIRST),
    'GET /writes-each-time': page('memory', WRITES_EACH_TIME),
    'GET /makes-it-once': page('memory', MAKES_IT_ONCE),
    'GET /deletes-a-field': page('memory', DELETES_A_FIELD),
    'POST /session': () => ({ headers: { 'set-cookie': 'sid=session-of-ada; Path=/; HttpOnly' } }),
  }
}
const profile = (t: string) => ({ owner: { stringValue: 'ada' }, t: { stringValue: t } })
const AN_HOUR = 3600
const TIME_LIMIT_MS = 5_000

/** Every time limit that a wait for the page ran into. */
function limitsHit(t: TestContext): string[] {
  const hit: string[] = []
  const warn = console.warn
  t.mock.method(console, 'warn', (line: unknown) => {
    if (String(line).includes('Timeout')) hit.push(String(line))
    warn(line)
  })
  return hit
}

test('Ada signs in to a page that shows her profile from Firestore', { skip: SKIP }, async t => {
  const library = await firebaseLibraries(t, VERSIONS)
  for (const version of VERSIONS)
    await t.test(`firebase ${version}`, async t => {
      const hit = limitsHit(t)
      const lab = await startFirebaseLab(t, 'firestore')
      const { arrived, put } = lab.firestore
      await put('kc_notes/ada', profile('Ada L.'))
      await put('kc_open/greeting', profile('Hello'))
      const app = await startApp(t, appWith(library, version))
      const kovo = kovoProject(t, lab, app, TIME_LIMIT_MS)
      const seen = async (text: string): Promise<void> => {
        while (!app.seen.includes(text)) await new Promise(done => setTimeout(done, 10))
      }
      const timed = async <T>(what: string, does: () => Promise<T>): Promise<T> => {
        const from = Date.now()
        const got = await does()
        t.diagnostic(`${what}: ${Date.now() - from} ms`)
        return got
      }

      await timed('signed in, page closed', () => kovo.signIn('closes', ADA, '/keeps'))
      const told = () => [...new Set(app.seen.splice(0))]
      assert.deepEqual(told(), ['greeting Hello', 'profile Ada L.'])
      const saved = JSON.stringify(kovo.personasOf('closes').get('closes')?.session)
      assert.ok(saved.includes('firebaseLocalStorage'), 'the session itself is saved')
      assert.ok(!saved.includes('"firestore/'), 'and no document')

      for (const newsMs of [0, 750, 2_000]) {
        lab.firestore.slow.newsMs = newsMs
        const handle = `waits-${newsMs}`
        app.writes.length = 0
        await timed(`signed in, the profile first, which takes ${newsMs} ms`, () =>
          kovo.signIn(handle, ADA, '/profile-first'),
        )
        assert.equal(app.writes.length, 1)
        assert.match(app.writes[0] ?? '', /^POST \/session .*"profile":"Ada L\."/)
        const session = JSON.stringify(kovo.personasOf(handle).get(handle)?.session)
        assert.ok(session.includes('session-of-ada'))
      }
      lab.firestore.slow.newsMs = 0

      const stop = new AbortController()
      t.after(() => stop.abort())
      const afterSignIn = { kind: 'keep_open', until: stop.signal, changedByRun: () => false }
      await timed('signed in, page open', () =>
        kovo.signIn('stays', ADA, '/login', { ...afterSignIn, kind: 'keep_open' }),
      )
      assert.deepEqual(told(), ['greeting Hello', 'profile Ada L.'])
      assert.deepEqual(hit, [])
      await put('kc_notes/ada', profile('Ada Lovelace'))
      await timed("somebody else's change arrived", () => seen('profile Ada Lovelace'))

      // The time limit of other requests does not end the one that waits for news.
      const pause = (ms: number) => new Promise(done => setTimeout(done, ms))
      await pause(500)
      const waiting = arrived.length
      await pause(TIME_LIMIT_MS + 500)
      assert.equal(arrived.length, waiting, 'the same request still waits')
      assert.equal(new URL(arrived.at(-1)?.path ?? '', 'https://lab').searchParams.get('CI'), '1')

      // The server ends a channel with its token; the library renews that and opens another.
      const isOpening = ({ path }: { path: string }) => !path.includes('SID=')
      const openings = () => arrived.filter(isOpening).length
      const opened = openings()
      lab.arrived.length = 0
      lab.rig.pass(AN_HOUR + 60)
      await timed('the token was renewed', async () => {
        while (openings() === opened) await new Promise(done => setTimeout(done, 10))
      })
      assert.deepEqual(
        lab.arrived.map(({ host, status }) => [host, status]),
        [['securetoken.googleapis.com', 200]],
      )
      await put('kc_notes/ada', profile('Ada King'))
      await timed('a change after an hour arrived', () => seen('profile Ada King'))
      assert.deepEqual(
        app.seen.filter(text => /^(?:refused|error)/.test(text)),
        [],
      )
    })
})

test('Ada signs in to an app that writes her own record', { skip: SKIP }, async t => {
  const library = await firebaseLibraries(t, VERSIONS)
  for (const version of ['13.5.1', '8.10.1'] as const)
    await t.test(`firebase ${version}`, async t => {
      const lab = await startFirebaseLab(t, 'firestore')
      const { emulator } = lab.firestore
      const app = await startApp(t, appWith(library, version))
      const kovo = kovoProject(t, lab, app, TIME_LIMIT_MS)
      const record = () => emulator.fieldsOf('kc_signed/ada')?.t.stringValue
      const signsIn = async (page: string, handle: string) => {
        const from = Date.now()
        const { heldBack } = await kovo.signIn(handle, ADA, `/${page}`)
        assert.deepEqual([heldBack, record()], [[], ADA.email])
        return Date.now() - from
      }
      for (const page of ['makes-it-once', 'writes-each-time']) {
        const took: number[] = []
        for (let i = 0; i < 5; i++) took.push(await signsIn(page, `${page}-${i}`))
        t.diagnostic(`${page}: ${took.join(', ')} ms`)
      }
      assert.deepEqual(app.seen, ['made it', ...Array(4).fill('found it')])
      const { length } = emulator.received().filter(({ path }) => path.endsWith(':commit'))
      assert.equal(length, 1 + 5)
      emulator.slow.changeMs = 2_000
      t.diagnostic(`2 s for the change: ${await signsIn('writes-each-time', 'slow')} ms`)
    })
})

test(
  "Ada signs in at Google's own emulator to an app that deletes a field of her record",
  { skip: SKIP },
  async t => {
    const versions = ['13.5.1', '8.10.1'] as const
    const [library, behind] = await Promise.all([
      firebaseLibraries(t, VERSIONS),
      startRealEmulator(t),
    ])
    const lab = await startFirebaseLab(t, 'firestore', behind)
    for (const version of versions)
      await t.test(`firebase ${version}`, async t => {
        const app = await startApp(t, appWith(library, version))
        const kovo = kovoProject(t, lab, app, TIME_LIMIT_MS)
        const from = Date.now()
        const { heldBack } = await kovo.signIn(`deletes-${version}`, ADA, '/deletes-a-field')
        t.diagnostic(`signed in: ${Date.now() - from} ms`)
        assert.deepEqual([heldBack, app.seen], [[], ['had old,t, has t']])
        assert.deepEqual(await lab.firestore.fieldsAt('kc_signed/ada'), {
          t: { stringValue: ADA.email },
        })
      })
    assert.deepEqual(lab.firestore.emulator.received(), [], 'the stand-in was not asked')
  },
)
