/**
 * UI tier (real Chromium): a persona signs in, through the production launcher and egress proxy, to an app whose script
 * keeps the token headers its sign-in answered with and sends them on every API call. The API ignores cookies, so the
 * persona tests ok only when Kovo's session carries the one that names the account (a second account signed in before); the second test reuses that session. Nobody names a
 * check page and every page is public, so the check finds the page's own API request and saves it.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { chromium } from 'playwright-core'
import {
  launchDefaultChromium,
  PersonaAuthManager,
} from '../../src/server/boundary/auth/persona-auth.ts'
import type { PlaywrightFormBrowserLike } from '../../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../../src/server/boundary/auth/persona-auth-probe.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  resolveRunPersonas,
} from '../../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { Store } from '../../src/server/store.ts'
import { listenDisposable } from '../helpers/disposable.ts'
import { PEER_EMAIL, signInPeer } from '../helpers/peer-sign-in.ts'
import { withEnv } from '../helpers/with-env.ts'

const EMAIL = 'ada@app-a.test'
const PASSWORD = 'real-token-header-pass-2b7e'
const TOKENS = {
  'access-token': 'Rk7vQ2sLw9Xn4Tb6Yc1ZpA',
  client: 'Hs8Pd3Kf6Gj1QaVx5Lm2Rz',
  uid: EMAIL,
}
const PEER_TOKEN = 'Pq3nHs8Pd3Kf6Gj1QaVx5L'
/** The API reads `access-token` alone. */
const ACCOUNTS = new Map([
  [TOKENS['access-token'], { id: 4, name: 'Ada', email: EMAIL }],
  [PEER_TOKEN, { id: 5, name: 'Bea', email: PEER_EMAIL }],
])

/** Returned by the sign-in and sent on every call, but the API answers without it: a selector, not a credential. */
const PROJECT = 'proj-9f8e7d6c5b4a3210'

/** Why Playwright's Chromium cannot start with the production sign-in launch options here; null when it can. */
const chromiumGap = await launchDefaultChromium(undefined, {
  launch: async options => (await chromium.launch(options)) as unknown as PlaywrightFormBrowserLike,
}).then(
  async browser => {
    await browser.close()
    return null
  },
  (error: unknown) => `no Playwright Chromium on this node: ${String(error)}`,
)

const SIGN_IN_PAGE = `<!doctype html><form id="f">
<input name="email" type="email"><input name="password" type="password"><button type="submit">Sign in</button></form>
<script>
  fetch('/api/config', { headers: { 'x-build': 'b-19Fk3Qz8Wm' } })
  document.getElementById('f').addEventListener('submit', async event => {
    event.preventDefault()
    const { email, password } = Object.fromEntries(new FormData(event.target))
    const res = await fetch('/auth/sign_in', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email, password }),
    })
    if (!res.ok) return
    const kept = ['access-token', 'client', 'uid'].map(name => [name, res.headers.get(name)])
    localStorage.setItem('session', JSON.stringify(Object.fromEntries(kept)))
    localStorage.setItem('project', (await res.json()).projectId)
    location.href = '/app'
  })
</script>`
const APP_PAGE = `<!doctype html><p id="who"></p><script>
  const session = JSON.parse(localStorage.getItem('session'))
  const page = { 'x-build': 'b-19Fk3Qz8Wm', 'x-project-id': localStorage.getItem('project') }
  fetch('/api/profile', { headers: { ...session, ...page, 'x-csrf-token': session.client } })
    .then(res => res.json()).then(user => { document.getElementById('who').textContent = user.name })
</script>`

test('a persona of an app that reads only its own token headers tests ok, twice, with one sign-in', async t => {
  if (chromiumGap !== null) return t.skip(chromiumGap)
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  let signIns = 0
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const json = (status: number, body: unknown, headers = {}) =>
      res
        .writeHead(status, { 'content-type': 'application/json', ...headers })
        .end(JSON.stringify(body))
    if (req.method === 'POST' && req.url === '/auth/sign_in') {
      const body = JSON.parse(raw) as Record<string, string>
      if (body.email === PEER_EMAIL) return json(200, {}, { 'access-token': PEER_TOKEN })
      signIns += 1
      return body.email === EMAIL && body.password === PASSWORD
        ? json(
            200,
            { data: { id: 4 }, projectId: PROJECT },
            { ...TOKENS, 'set-cookie': 'theme=dark; Path=/' },
          )
        : json(401, {})
    }
    if (req.url === '/api/config') return json(200, {})
    if (req.url?.startsWith('/api/')) {
      const user = ACCOUNTS.get(String(req.headers['access-token']))
      return user ? json(200, user) : json(401, { error: 'unauthenticated' })
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
    res.end(req.url === '/app' ? APP_PAGE : SIGN_IN_PAGE)
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-token-headers-ui-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Token headers',
    seeds: [origin],
    environment: 'local-lab',
  })
  const { id: personaId } = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'ada',
    roleLabel: 'Member',
    originAllowlist: [origin],
    authKind: 'login',
    loginConfig: { adapter: 'browser_session', email: EMAIL },
    secret: PASSWORD,
    canaryMarkers: [],
  })
  await signInPeer({
    ...{ storage, projectId, origin, password: PASSWORD },
    signedIn: send => send('GET', '/api/profile', { 'access-token': PEER_TOKEN }),
  })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const manager = new PersonaAuthManager()
  for (const attempt of [1, 2]) {
    const check = await testPersonaAuth(storage, broker, { projectId, personaId }, manager)
    assert.equal(check.outcome, 'ok', `test ${attempt}: ${check.authHint}`)
    assert.equal(check.path, '/api/profile')
    assert.equal(signIns, 1)
  }
  const persona = resolveRunPersonas(storage, projectId, [personaId]).get('ada')!
  // The headers the page also sent, and the API answers without, are not part of the session.
  assert.deepEqual(buildPersonaHeader(persona, origin), {
    'access-token': TOKENS['access-token'],
    Cookie: 'theme=dark',
  })
})
