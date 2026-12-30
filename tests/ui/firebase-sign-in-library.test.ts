/**
 * UI tier (real Chromium): Kovo's own browsers on an app with the unchanged `firebase` library, of today and of version 8, at the
 * real `kovo-firebase` program. Two accounts sign in, a scan's new browser with the saved session is still the right one, and a
 * wrong password signs nobody in. An app that swaps the token for a cookie does it once. A page whose clock says that the session
 * is over asks for a renewal: that is refused, and the page stays signed in without a fresh token.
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
type Library = Readonly<Record<Version, Readonly<Record<'app' | 'auth', string>>>>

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
    const of = dir => ({ app: read(dir, 'app'), auth: read(dir, 'auth') })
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
        const pages = { '/login': login(''), '/home': HOME, '/late': LATE }
        const app = await startApp(t, appWith(library, version, pages))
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
  },
)
