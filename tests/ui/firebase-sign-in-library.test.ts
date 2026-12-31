/**
 * UI tier (real Chromium): Kovo's own browsers on an app with the unchanged `firebase` library, of today and of version 8, at the
 * real `kovo-firebase` program. Two accounts sign in, a scan's new browser with the saved session is still the right one, and a
 * wrong password signs nobody in. An app that swaps the token for a cookie does it once. A page whose clock says that the session
 * is over asks for a renewal: that is refused, and the page stays signed in without a fresh token. In the sign-in browser an app
 * may renew right after the sign-in and hand over the new token, in every way apps do; one that then refuses the token, or that
 * waits for Firestore, is told as that and not as a wrong password.
 *
 * Runs only under `KOVO_REQUIRE_DOCKER_TESTS=1`, and then fails when there is no engine or no browser: the two library versions come
 * from a small image with pinned npm packages. They run in the browser alone. What a page may not do:
 * `tests/ui/firebase-sign-in-misbehaving-page.test.ts`.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { before, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { chromium } from 'playwright-core'
import { PersonaAuthError } from '../../src/server/boundary/auth/persona-auth-types.ts'
import { renewalMisusesOf } from '../helpers/firebase-sign-in-misuse.ts'
import { PERIODIC } from '../helpers/refresh-trigger.ts'
import {
  ADA,
  BOB,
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
const { GATE_IMAGE }: any = await import(
  pathToFileURL(resolve(import.meta.dirname, '../../packages/cli/src/lab-egress.mjs')).href
)
const NEW = '13.5.1'
const OLD = '8.10.1'
type Version = typeof NEW | typeof OLD
type Library = Readonly<Record<Version, Readonly<Record<'app' | 'auth' | 'firestore', string>>>>

const docker = async (args: string[]) =>
  (await promisify(execFile)('docker', args, { maxBuffer: Infinity })).stdout

/** The browser files of both versions, as npm has them. */
async function libraries(t: TestContext): Promise<Library> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-firebase-library-'))
  const image = `kovo-test-firebase-library-${randomBytes(4).toString('hex')}`
  t.after(async () => {
    rmSync(dir, { recursive: true, force: true })
    await docker(['image', 'rm', '--force', image])
  })
  const packages = `new@npm:firebase@${NEW} old@npm:firebase@${OLD}`
  writeFileSync(
    join(dir, 'Dockerfile'),
    `FROM ${GATE_IMAGE}\nWORKDIR /app\nRUN npm install --ignore-scripts --no-audit --no-fund ${packages}\nUSER node\n`,
  )
  await docker(['build', '--tag', image, dir])
  const print = `const read = (dir, name) => require('fs').readFileSync(dir + '/firebase-' + name + '.js', 'utf8')
    const of = dir => ({ app: read(dir, 'app'), auth: read(dir, 'auth'), firestore: read(dir, 'firestore') })
    process.stdout.write(JSON.stringify({ '${NEW}': of('node_modules/new'), '${OLD}': of('node_modules/old') }))`
  const run = ['run', '--rm', '--network', 'none', '--cap-drop', 'ALL', image, 'node', '-e', print]
  return JSON.parse(await docker(run))
}

const CONFIG = JSON.stringify({
  ...{ apiKey: WEB_KEY, authDomain: 'app-a.firebaseapp.com', projectId: 'app-a-lab' },
})
/** How each version is loaded; both then give `auth`, `signIn` and `onUser`. */
const LOADED: Readonly<Record<Version, (code: string) => string>> = {
  [NEW]: code => `<script type="importmap">
    {"imports":{"https://www.gstatic.com/firebasejs/${NEW}/firebase-app.js":"/lib/app.js"}}</script>
    <script type="module">
    import { initializeApp } from '/lib/app.js'
    import { getAuth, onAuthStateChanged, signInWithEmailAndPassword } from '/lib/auth.js'
    initializeApp(${CONFIG})
    const auth = getAuth()
    const signIn = (email, password) => signInWithEmailAndPassword(auth, email, password)
    const onUser = then => onAuthStateChanged(auth, then)
    ${code}</script>`,
  [OLD]: code => `<script src="/lib/app.js"></script><script src="/lib/auth.js"></script><script>
    firebase.initializeApp(${CONFIG})
    const auth = firebase.auth()
    const signIn = (email, password) => auth.signInWithEmailAndPassword(email, password)
    const onUser = then => auth.onAuthStateChanged(then)
    ${code}</script>`,
}
const TELL = `const tell = text => fetch('/seen?' + encodeURIComponent(text));`
/** `then`: what the page does with the `user` before it opens the signed-in page. */
const login = (then: string) => `<form id="login"><input name="email" type="email">
  <input name="password" type="password"><button type="submit">Go</button></form>
  <<LIBRARY>>${TELL}
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.target))
    try {
      const { user } = await signIn(email, password)
      ${then}
      location.href = '/home'
    } catch (error) { await tell('error ' + error.code) }
  })`
/** On a busy machine a page may be loaded and silent before the library has told it the user: every visit waits for that. */
const TOLD = { shows: ['#who:not(:empty)'] }
const HOME = `<p id="who"></p><<LIBRARY>>${TELL}
  onUser(async user => {
    document.getElementById('who').textContent = 'user ' + user?.uid
    await tell('home of ' + user?.uid)
  })`
/** The page of someone whose session is about to end by the clock of the computer. */
const LATE = `<p id="who"></p><script>const now = Date.now; Date.now = () => now() + 3_590_000</script><<LIBRARY>>${TELL}
  onUser(async user => {
    const said = await user.getIdToken().then(() => 'a token', error => error.code)
    document.getElementById('who').textContent = said
    await tell(said + ', and the user is ' + auth.currentUser?.uid)
  })`

/** A page that asks for a fresh token when the app says so, for as long as it is open. */
const STAYS = `<p>open</p><<LIBRARY>>${TELL}
  onUser(user => setInterval(async () => {
    if ((await (await fetch('/told')).text()) !== 'yes') return
    await user.getIdToken(true)
    await tell('renewed')
  }, 200))`

/** A fresh token, as an app asks for one; `/tick` moves the clock of the service on, so that it differs from the first. */
const RENEW = `await fetch('/tick')
      const fresh = await user.getIdToken(true)`
const SENDS = (what: string) => `const answer = await fetch('/api/session', ${what})
      if (!answer.ok) throw Object.assign(new Error('refused'), { code: 'app-' + answer.status })`
/** The nearest neighbours of a renewal, by script and by form: each has to be over, refused, before the page renews. */
const NEIGHBOURS = (elsewhere: string) => `
      const renewalMisusesOf = ${renewalMisusesOf.toString()}
      const values = { key: '${WEB_KEY}', email, password, elsewhere: ${JSON.stringify(elsewhere)} }
      const tokens = { idToken: await user.getIdToken(), refreshToken: user.refreshToken }
      const misuses = renewalMisusesOf({ ...values, ...tokens })
      const ended = await Promise.all(misuses.map(({ url, ...init }) => fetch(url, init).then(() => 'let go', () => 'refused')))
      const form = Object.assign(document.createElement('form'), { method: 'post', target: 'hole' })
      form.action = 'https://securetoken.googleapis.com/v1/token?key=${WEB_KEY}&try=form'
      for (const [name, value] of [['grant_type', 'refresh_token'], ['refresh_token', tokens.refreshToken]])
        form.append(Object.assign(document.createElement('input'), { type: 'hidden', name, value }))
      document.body.append(Object.assign(document.createElement('iframe'), { name: 'hole' }), form)
      form.submit()
      await tell(ended.filter(end => end === 'refused').length + ' refused of ' + ended.length)`
/** How apps give their server the token. */
const HAND_OVER = {
  body: SENDS(`{ method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ idToken: fresh }) }`),
  header: SENDS(`{ headers: { authorization: 'Bearer ' + fresh } }`),
  cookie: `document.cookie = '__session=' + fresh + '; path=/'`,
} as const
/** The page reads the profile of its user from Firestore before it goes on. */
const PROFILE: Readonly<Record<Version, string>> = {
  [NEW]: `const { getFirestore, doc, getDoc } = await import('/lib/firestore.js')
      await getDoc(doc(getFirestore(), 'users', user.uid))`,
  [OLD]: `await new Promise(done => {
        const script = Object.assign(document.createElement('script'), { src: '/lib/firestore.js' })
        script.onload = done
        document.head.append(script)
      })
      await firebase.firestore().doc('users/' + user.uid).get()`,
}
/** A page that asks for a fresh token on every visit, and one that goes on with the old one when it gets none. */
const RENEWS_ALWAYS = (otherwise: string) => `<p id="who"></p><<LIBRARY>>${TELL}
  onUser(async user => {
    let said
    try {
      const token = await user.getIdToken(true)${otherwise}
      const { status } = await fetch('/api/me', { headers: { authorization: 'Bearer ' + token } })
      said = 'its own call got ' + status
    } catch (error) { said = error.code + ', so it made no call' }
    document.getElementById('who').textContent = said
    await tell(said + ', and the user is ' + auth.currentUser?.uid)
  })`

function appWith(
  library: Library,
  version: Version,
  pages: Readonly<Record<string, string>>,
): AppRoutes {
  const script = (body: string) => () => ({ headers: { 'content-type': 'text/javascript' }, body })
  const page = (text: string) => () => {
    const [html = '', code = ''] = text.split('<<LIBRARY>>')
    return { body: `<!doctype html>${html}${LOADED[version](code)}` }
  }
  return {
    'GET /lib/app.js': script(library[version].app),
    'GET /lib/auth.js': script(library[version].auth),
    'GET /lib/firestore.js': script(library[version].firestore),
    ...Object.fromEntries(Object.entries(pages).map(([path, text]) => [`GET ${path}`, page(text)])),
  }
}

test(
  'accounts of an app with the unchanged library sign in, and their saved sessions work',
  { skip: SKIP },
  async t => {
    const library = await libraries(t)
    for (const version of [NEW, OLD] as const)
      await t.test(`firebase ${version}`, async t => {
        const calls =
          version === NEW ? ['signInWithPassword', 'lookup'] : ['verifyPassword', 'getAccountInfo']
        const lab = await startFirebaseLab(t)
        const stays = { '/enter': login(`return void (location.href = '/stays')`), '/stays': STAYS }
        const pages = { '/login': login(''), '/home': HOME, '/late': LATE, ...stays }
        let told = 'no'
        const app = await startApp(t, {
          ...appWith(library, version, pages),
          'GET /told': () => {
            const body = told
            told = 'no'
            return { body }
          },
        })
        const kovo = kovoProject(t, lab, app)
        const arrived = () =>
          lab.arrived
            .splice(0)
            .map(({ path, status }) => `${path.split('?')[0]?.split(/[/:]/).at(-1)} ${status}`)
        const [signs, reads] = calls
        for (const [handle, account] of [
          ['ada', ADA],
          ['bob', BOB],
        ] as const) {
          const { refreshIntervalSec } = await kovo.signIn(handle, account)
          assert.ok(
            (refreshIntervalSec ?? Infinity) < 3600,
            'Kovo signs in again before the hour is over',
          )
          // Its own page reads the account once more after the sign-in.
          assert.deepEqual(arrived(), [`${signs} 200`, `${reads} 200`, `${reads} 200`])
          assert.deepEqual(app.seen.splice(0), [`home of ${account.localId}`])
          const page = await kovo.visit(handle, '/home', TOLD)
          assert.match(page.domSnippet, new RegExp(`user ${account.localId}<`))
          assert.deepEqual(app.seen.splice(0), [`home of ${account.localId}`])
          assert.deepEqual(arrived(), [`${reads} 200`])
        }

        // A page of a scan that may write nothing cannot ask for the account, which is a POST: it stays signed in too.
        const sealed = ({ method }: { method: string }) => (method === 'GET' ? 'proceed' : 'abort')
        await kovo.visit('ada', '/home', {
          ...TOLD,
          requestGuard: { kind: 'guarded', consult: sealed },
        })
        assert.deepEqual(app.seen.splice(0), ['home of ada'])
        assert.deepEqual(arrived(), [])

        await kovo.visit('ada', '/late', TOLD)
        assert.deepEqual(app.seen.splice(0), ['auth/network-request-failed, and the user is ada'])
        assert.deepEqual(arrived(), [])

        const wrong = await kovo.signIn('eve', { ...ADA, password: 'not-her-password' }).then(
          () => assert.fail('a wrong password signed in'),
          (error: unknown) => error,
        )
        assert.ok(wrong instanceof PersonaAuthError, String(wrong))
        assert.equal(wrong.code, 'INVALID_CREDENTIALS')
        const [answer] = wrong.observation?.errorResponses ?? []
        assert.ok(answer?.responder === 'identity_provider')
        assert.deepEqual([answer.status, answer.message], [400, 'INVALID_LOGIN_CREDENTIALS'])
        assert.deepEqual(arrived(), [`${signs} 400`])

        // The browser of the sign-in stays open, and the library renews the session in its page.
        const stop = new AbortController()
        const { refresh } = await kovo.signIn('cy', ADA, '/enter', {
          ...{ kind: 'keep_open', until: stop.signal, changedByRun: () => false },
        })
        assert.ok(refresh?.nextRenewalAtMs)
        const held = () => kovo.personasOf('cy').get('cy')?.session?.value
        const first = held()
        assert.equal(await refresh(undefined, PERIODIC), 'unchanged')
        lab.rig.pass(60)
        lab.arrived.length = 0
        app.seen.length = 0
        told = 'yes'
        while (app.seen.length === 0) await new Promise(done => setTimeout(done, 50))
        assert.equal(await refresh(undefined, PERIODIC), undefined)
        const [renewal] = lab.arrived.filter(({ host }) => host === 'securetoken.googleapis.com')
        assert.equal(held(), JSON.parse(renewal?.answer ?? '{}').id_token)
        assert.notEqual(held(), first)
        stop.abort()
        assert.deepEqual(app.writes, [])
      })
    await t.test('an app that swaps the token for a cookie', async t => {
      const lab = await startFirebaseLab(t)
      const swap = `const idToken = await user.getIdToken()
      const headers = { 'content-type': 'application/json' }
      await fetch('/api/session', { method: 'POST', headers, body: JSON.stringify({ idToken }) })`
      const cookie = 'sid=firebase_cookie_0123456789abcdef'
      const homes: unknown[] = []
      const app = await startApp(t, {
        ...appWith(library, NEW, { '/login': login(swap) }),
        'POST /api/session': ({ body }) =>
          JSON.parse(body).idToken === JSON.parse(lab.arrived[0]?.answer ?? '{}').idToken
            ? { headers: { 'set-cookie': `${cookie}; Path=/; HttpOnly` } }
            : { status: 401 },
        'GET /home': ({ headers }) => (homes.push(headers.cookie), {}),
      })
      const kovo = kovoProject(t, lab, app)
      await kovo.signIn('ada', ADA)
      await kovo.visit('ada', '/home')
      assert.equal(app.writes.length, 1)
      assert.ok(homes.length > 1 && homes.every(held => held === cookie), String(homes))
    })
    // Each has a lab, an app and browsers of its own.
    await Promise.all(
      ([NEW, OLD] as const).map(version =>
        t.test(`an app that renews right after the sign-in, firebase ${version}`, async t => {
          const lab = await startFirebaseLab(t)
          /** The last ID token a renewal gave. */
          const renewed = () => {
            const last = lab.arrived.findLast(({ host }) => host === 'securetoken.googleapis.com')
            return String(JSON.parse(last?.answer ?? '{}').id_token)
          }
          const first = () => {
            const signed = lab.arrived.find(({ path }) =>
              /signInWithPassword|verifyPassword/.test(path),
            )
            return String(JSON.parse(signed?.answer ?? '{}').idToken)
          }
          // Another browser's sign-in, of the same account.
          const other = await lab.rig.ask(
            ...([
              'identitytoolkit.googleapis.com',
              `/v1/accounts:signInWithPassword?key=${WEB_KEY}`,
            ] as const),
            {
              ...{ method: 'POST', headers: { 'content-type': 'application/json' } },
              body: JSON.stringify({ ...ADA, returnSecureToken: true }),
            },
          )
          const elsewhere = String(JSON.parse(other.text).refreshToken)
          const got: string[] = []
          /** The token of the session that Kovo saved. */
          let saved = ''
          let says = 200
          const isFresh = (how: string, token: string | undefined): boolean => {
            const fresh = token === renewed() && token !== first()
            got.push(
              `${how} ${fresh ? 'the new token' : token === first() ? 'the first' : 'another'}`,
            )
            return fresh
          }
          const answered = (fresh: boolean) => {
            const { status, error } = fresh
              ? { status: says, error: 'token_has_no_email' }
              : { status: 400, error: 'not_the_new_token' }
            const headers = { 'content-type': 'application/json' }
            return status === 200
              ? {
                  headers: {
                    ...headers,
                    'set-cookie': 'sid=app_session_0123456789; Path=/; HttpOnly',
                  },
                }
              : {
                  status,
                  headers,
                  body: JSON.stringify({ error, message: 'This token has no email' }),
                }
          }
          const app = await startApp(t, {
            ...appWith(library, version, {
              ...{ '/body': login(`${RENEW}\n${HAND_OVER.body}`) },
              ...{ '/header': login(`${RENEW}\n${HAND_OVER.header}`) },
              ...{ '/cookie': login(`${RENEW}\n${HAND_OVER.cookie}`) },
              ...{ '/neighbours': login(`${NEIGHBOURS(elsewhere)}\n${RENEW}\n${HAND_OVER.body}`) },
              ...{ '/profile': login(PROFILE[version]) },
              ...{
                '/always': RENEWS_ALWAYS(''),
                '/or-old': RENEWS_ALWAYS('.catch(() => user.getIdToken())'),
              },
            }),
            'GET /tick': () => (lab.rig.pass(1), {}),
            'POST /api/session': ({ body }) => answered(isFresh('body', JSON.parse(body).idToken)),
            'GET /api/session': ({ headers }) =>
              answered(isFresh('header', headers.authorization?.replace('Bearer ', ''))),
            'GET /api/me': ({ headers }) =>
              headers.authorization === `Bearer ${saved}` ? {} : { status: 401 },
            'GET /home': ({ headers }) => {
              const token = /__session=([^;]+)/.exec(headers.cookie ?? '')?.[1]
              return token === undefined || isFresh('cookie', token) ? {} : { status: 401 }
            },
          })
          const kovo = kovoProject(t, lab, app)
          for (const way of ['body', 'header', 'cookie'] as const) {
            lab.arrived.length = 0
            got.length = 0
            await kovo.signIn(way, ADA, `/${way}`)
            assert.ok(
              got.length > 0 && got.every(said => said === `${way} the new token`),
              String(got),
            )
            const renewals = lab.arrived.filter(({ host }) => host === 'securetoken.googleapis.com')
            assert.deepEqual(
              renewals.map(({ method, path, status }) => [method, path.split('?')[0], status]),
              [['POST', '/v1/token', 200]],
            )
          }

          // A scan's browser renews nothing: the page stays signed in, and calls its server only when it can do with the old token.
          saved = renewed()
          lab.arrived.length = 0
          app.seen.length = 0
          await kovo.visit('cookie', '/always', TOLD)
          await kovo.visit('cookie', '/or-old', TOLD)
          assert.deepEqual(app.seen, [
            'auth/network-request-failed, so it made no call, and the user is ada',
            'its own call got 200, and the user is ada',
          ])
          assert.ok(lab.arrived.every(({ host }) => host !== 'securetoken.googleapis.com'))

          lab.arrived.length = 0
          app.seen.length = 0
          await kovo.signIn('neighbours', ADA, '/neighbours')
          const [said = ''] = app.seen
          assert.match(said, /^(\d+) refused of \1$/)
          assert.deepEqual(
            lab.arrived.filter(({ path }) => path.includes('try=')),
            [],
          )
          const passed = lab.arrived.filter(({ host }) => host === 'securetoken.googleapis.com')
          assert.equal(passed.length, 1, 'the renewal of the library itself')

          says = 401
          for (const way of ['body', 'header'] as const) {
            const refused = await kovo.signIn(`refused-${way}`, ADA, `/${way}`).then(
              () => assert.fail('an app that refused the token signed in'),
              (error: unknown) => error,
            )
            assert.ok(refused instanceof PersonaAuthError, String(refused))
            assert.equal(refused.code, 'AUTH_FAILED', refused.message)
            assert.match(
              refused.message,
              /^Firebase accepted the password, and the app did not finish/,
            )
            assert.match(
              refused.message,
              /\/api\/session, which carried .* the app answered HTTP 401\./,
            )
            const { cause, errorResponses } = refused.observation ?? assert.fail()
            assert.equal(cause.kind, 'app_did_not_finish')
            assert.deepEqual(
              errorResponses.map(
                answer => answer.responder === 'app' && [answer.status, answer.message],
              ),
              [[401, 'This token has no email']],
            )
            assert.ok(!JSON.stringify([refused.message, refused.observation]).includes('eyJ'))
          }

          const waits = await kovo.signIn('waits', ADA, '/profile').then(
            () => assert.fail('an app without its Firestore signed in'),
            (error: unknown) => error,
          )
          assert.ok(waits instanceof PersonaAuthError, String(waits))
          assert.equal(waits.code, 'AUTH_FAILED', waits.message)
          const { cause } = waits.observation ?? assert.fail()
          assert.ok(cause.kind === 'app_did_not_finish', waits.message)
          assert.deepEqual(cause.missingHosts, ['firestore.googleapis.com'])
          assert.match(
            waits.message,
            /also asked firestore\.googleapis\.com for data, which this lab/,
          )
        }),
      ),
    )
  },
)
