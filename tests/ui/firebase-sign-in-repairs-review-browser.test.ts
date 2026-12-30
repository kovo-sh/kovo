/**
 * UI tier (real Chromium): a second review of Kovo's Firebase sign-in, of its repairs alone. The app's page and the service are
 * programs of the test. Counted is what arrived, and read is what Kovo printed. A test marked `expectFailure` shows a point that
 * does not hold today. Without a browser: `tests/firebase-sign-in-repairs-review.test.ts`.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { before, describe, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { ADA, kovoProject, startApp, type AppRoutes } from '../helpers/firebase-sign-in-lab.ts'
import {
  asProjectLab,
  holding,
  ID_TOKEN,
  RENEWAL,
  SIGN_IN_URL,
  startReviewLab,
} from '../helpers/firebase-sign-in-review-lab.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

const OAUTH2 = 'https://oauth2.googleapis.com/token'
const SESSION = 'app-session-of-ada_0123456789abcdef'
/** A page that signs in at the service, hands its token over and does `then` before it goes on. */
const login = (then: string) => `<!doctype html><form id="login"><input name="email" type="email">
  <input name="password" type="password"><button type="submit">Go</button></form><script>
  const post = (url, value, headers) => fetch(url, { method: 'POST', body: JSON.stringify(value),
    headers: { 'content-type': 'application/json', ...headers } })
  const tried = asked => asked.then(({ status }) => status, () => 'refused')
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const ada = Object.fromEntries(new FormData(event.target))
    const tokens = await post(${JSON.stringify(SIGN_IN_URL)}, { ...ada, returnSecureToken: true }).then(res => res.json())
    const { session } = await post('/api/session', { idToken: tokens.idToken }).then(res => res.json())
    ${then}
    location.href = '/home'
  })
</script>`

async function signIn(t: TestContext, then: string) {
  const lab = await startReviewLab(t)
  const routes: AppRoutes = {
    'GET /login': () => ({ body: login(then) }),
    'POST /api/session': () => ({
      headers: { 'set-cookie': `sid=${SESSION}; Path=/; HttpOnly` },
      body: JSON.stringify({ session: SESSION }),
    }),
  }
  const app = await startApp(t, routes)
  const printed: string[] = []
  for (const name of ['log', 'info', 'warn', 'error'] as const) {
    const said = console[name].bind(console)
    t.mock.method(console, name, (...words: unknown[]) => {
      printed.push(words.map(String).join(' '))
      said(...words)
    })
  }
  await kovoProject(t, asProjectLab(lab), app, 10_000).signIn('ada', ADA)
  const refused = printed.filter(line => line.includes('auth.sign_in_write.refused'))
  return { lab, app, refused }
}

describe("Kovo's sign-in browser", () => {
  const NAMES =
    'before the repairs a browser reached this host with nothing at all; now it does, and the name of a header is not searched ' +
    '(secret-search.ts, `searchSecrets`)'
  test(
    "the lab's Google at `oauth2.googleapis.com` gets no password as the name of a header",
    { expectFailure: NAMES },
    async t => {
      const { lab, app } = await signIn(
        t,
        `const named = await tried(fetch('${OAUTH2}', { headers: { ['x-' + ada.password]: '1' } }))
         await fetch('/seen?' + named)`,
      )
      assert.equal(app.seen.length, 1)
      const there = lab.came.filter(({ host }) => host === new URL(OAUTH2).hostname)
      assert.deepEqual(holding({ came: there }, ADA.password), [])
    },
  )

  test("the lab's Google gets no token of the service from a page", async t => {
    const { lab, app } = await signIn(
      t,
      `const asks = [tokens.idToken, tokens.refreshToken, ada.password].flatMap(secret => [
         post('${OAUTH2}', { secret }), post('${OAUTH2}?t=' + secret, {}), fetch('${OAUTH2}/' + secret),
         fetch('${OAUTH2}', { headers: { 'x-client-version': secret } }),
         fetch('${OAUTH2}', { method: 'POST', body: new URLSearchParams({ refresh_token: secret }) })])
       await fetch('/seen?' + (await Promise.all(asks.map(tried))).join())`,
    )
    assert.deepEqual(app.seen, [Array(15).fill('refused').join()])
    const there = lab.came.filter(({ host }) => host === new URL(OAUTH2).hostname)
    assert.deepEqual(there, [])
  })

  test('a refused write with a token in its path is logged without it, however it is written', async t => {
    for (const spelled of [
      'tokens.idToken',
      'tokens.refreshToken',
      `tokens.refreshToken.replaceAll('r', '%72')`,
      'ada.password',
    ]) {
      const { refused } = await signIn(t, `await tried(post('/api/next/' + ${spelled}, {}))`)
      assert.equal(refused.length, 1)
      const read = decodeURIComponent(refused.join())
      for (const secret of [ID_TOKEN, RENEWAL, ADA.password])
        assert.ok(!read.includes(secret), read)
    }
  })

  const UNKNOWN =
    'a session value the app issued in this sign-in is not known when the line is printed; before the repairs the whole path ' +
    'was printed too (persona-auth-login.ts, `hidden`)'
  test(
    "a refused write with the app's new session in its path is logged without it",
    { expectFailure: UNKNOWN },
    async t => {
      const { refused } = await signIn(t, `await tried(post('/api/next/' + session, {}))`)
      assert.equal(refused.length, 1)
      assert.ok(!refused.join().includes(SESSION), refused.join())
    },
  )
})
