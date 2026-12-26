/**
 * UI tier (real Chromium): a client-rendered sign-in page whose inputs no `<form>` owns ignores Enter, so the production
 * driver presses the one visible, enabled submit button that belongs to no form either. Another form's button (a search
 * box) is never pressed, and a field tied to its form by a `form=` attribute still submits with that form's own button.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import type { AuthBrowserDriver } from '../../src/server/boundary/auth/auth-browser-driver.ts'
import { launchDefaultChromium } from '../../src/server/boundary/auth/persona-auth.ts'
import { listenDisposable } from '../helpers/disposable.ts'
import { ACCOUNT, signInAt } from '../helpers/form-login-driver.ts'
import { withEnv } from '../helpers/with-env.ts'

const SESSION = 'sid=formless_session_0123456789abcdef'
/** Why Playwright's Chromium cannot start with the production sign-in launch options here; null when it can. */
const SKIP = await launchDefaultChromium(undefined, {
  launch: async options => (await chromium.launch(options)) as unknown as AuthBrowserDriver,
}).then(
  async browser => {
    await browser.close()
    return null
  },
  (error: unknown) => `no Playwright Chromium on this node: ${String(error)}`,
)

const SEARCH = '<form action="/search"><input name="q"><button>Find</button></form>'
const FIELDS = '<input name="email" type="email"><input name="password" type="password">'
const DECOYS = '<button hidden>Old</button><button disabled>Wait</button>'
const SCRIPT = `<script>
  const value = name => document.querySelector('[name=' + name + ']').value
  document.getElementById('go').addEventListener('click', async () => {
    const body = JSON.stringify({ email: value('email'), password: value('password') })
    const answer = await fetch('/api/login', { method: 'POST', body, headers: { 'content-type': 'application/json' } })
    if (answer.ok) location.href = '/home'
  })
</script>`

async function signIn(t: TestContext, loginPage: string) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const paths: string[] = []
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const path = new URL(req.url ?? '/', 'http://lab').pathname
    paths.push(path)
    const cookie = { 'set-cookie': `${SESSION}; Path=/` }
    const known = raw.includes(ACCOUNT.password)
    if (path === '/api/login')
      return void res.writeHead(known ? 200 : 401, known ? cookie : {}).end()
    if (path === '/form-login')
      return void res.writeHead(303, { location: '/home', ...(known ? cookie : {}) }).end()
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
    res.end(`<!doctype html>${path === '/login' ? loginPage : '<p>ok</p>'}`)
  })
  const session = await signInAt(origin, { timeoutMs: 3_000 })
  return { session, paths }
}

const valueOf = (session: Awaited<ReturnType<typeof signInAt>>) => {
  if (session instanceof Error) throw session
  return session.value
}

test('a page without a form is submitted by its one button, never by the search form beside it', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { session, paths } = await signIn(
    t,
    `${SEARCH}<div>${FIELDS}<button id="go">Go</button></div>${DECOYS}${SCRIPT}`,
  )
  assert.equal(valueOf(session), SESSION)
  assert.ok(!paths.includes('/search'))
})

test('two buttons without a form are ambiguous: neither is pressed', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { session, paths } = await signIn(
    t,
    `${FIELDS}<button id="go">Go</button><button>Other</button>${SCRIPT}`,
  )
  assert.ok(session instanceof Error)
  assert.ok(!paths.includes('/api/login'))
})

test('fields tied to a form elsewhere by their form attribute submit with its untyped button', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { session } = await signIn(
    t,
    `${FIELDS.replaceAll('<input', '<input form="login"')}<button>Theme</button>
     <form id="login" method="post" action="/form-login"><button>Go</button></form>`,
  )
  assert.equal(valueOf(session), SESSION)
})
