/**
 * A persona test asked at the app's API address (the dashboard sends the persona's `verifyOrigin`), over an in-memory app
 * without Chromium. The project lists only the app's first address; the API is a same-site sibling the persona may use. The
 * API root answers everybody alike, so the signed-in page's own `GET` at that very address has to decide: it does when the
 * API tells the session from a signed-out request, and the test stays inconclusive when the API answers both alike.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { scriptedSignInBrowser } from './helpers/scripted-sign-in-browser.ts'

const APP = 'https://app.site-a.localhost'
const API = 'https://api.site-a.localhost'
const EMAIL = 'ada@example.com'
const ACCOUNT_READ = '/v1/me'
const SESSION = 'Tk7qVx7Lm2Rz9Wb4Yc'
const JSON_TYPE = { 'content-type': 'application/json' }

/** Test the persona at the API address. `tellsApart`: whether the account read refuses a request without the session. */
async function checkAtApi(
  t: TestContext,
  { tellsApart, listed }: { readonly tellsApart: boolean; readonly listed: boolean },
) {
  /** The app, at both of its addresses. */
  const answer = (method: string, url: URL, headers: Record<string, string | undefined>) => {
    if (method === 'POST') return { status: 200, headers: JSON_TYPE, body: '{}' }
    if (url.href !== `${API}${ACCOUNT_READ}`)
      return { status: 200, headers: JSON_TYPE, body: '{"service":"api"}' }
    const allowed = !tellsApart || headers.cookie === `sid=${SESSION}`
    const body = JSON.stringify(allowed ? { id: 7, email: EMAIL } : {})
    return { status: allowed ? 200 : 401, headers: JSON_TYPE, body }
  }
  // The page sends its requests with the global `fetch`, and Kovo its own through the broker's transport.
  t.mock.method(globalThis, 'fetch', async (input: string, init: RequestInit = {}) => {
    const sent = Object.fromEntries(new Headers(init.headers))
    const { body, ...head } = answer(init.method ?? 'GET', new URL(input), sent)
    return new Response(body, head)
  })
  const replayed: string[] = []
  const broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    transport: async (url, _address, _signal, { method = 'GET', headers = {} } = {}) => {
      replayed.push(url.href)
      const sent = Object.fromEntries(new Headers(headers))
      const answered = answer(method, url, sent)
      return { ...answered, bodyBytes: Buffer.byteLength(answered.body) }
    },
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-asked-sibling-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())

  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Asked sibling', seeds: listed ? [APP, API] : [APP] },
    environment: 'local-lab',
  })
  const { id: personaId } = createProjectPersona(storage, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'Member' },
    ...{ originAllowlist: [APP, API], authKind: 'login', secret: '[redacted]' },
    canaryMarkers: [],
    loginConfig: { adapter: 'browser_session', email: EMAIL, verifyOrigin: API },
  })
  const launch = scriptedSignInBrowser(APP, {
    signedIn: send => send('GET', `${API}${ACCOUNT_READ}`, { cookie: `sid=${SESSION}` }),
    cookies: [{ name: 'sid', value: SESSION }],
  })
  const manager = new PersonaAuthManager({
    launchBrowser: async () => {
      const browser = await launch()
      const newContext: typeof browser.newContext = async options => {
        const context = await browser.newContext(options)
        const held = await context.cookies()
        // The app sets its session for the whole site (`Domain=site-a.localhost`), so that its API gets it too.
        return {
          ...context,
          cookies: async () => held.map(c => ({ ...c, domain: '.site-a.localhost' })),
        }
      }
      return { ...browser, newContext }
    },
    timeoutMs: 2_000,
    resolveHost: async () => ['127.0.0.1'],
  })
  const input = { projectId, personaId, origin: API }
  const result = await testPersonaAuth(storage, broker, input, manager)
  const { outcome, origin, path, authHint } = result
  return {
    verdict: [outcome, origin === API ? 'api' : origin, path],
    authHint,
    accountReads: replayed.filter(url => url === `${API}${ACCOUNT_READ}`).length,
  }
}

test('the page read at the asked sibling address decides the check, though the project does not list it', async t => {
  const { verdict, authHint } = await checkAtApi(t, { tellsApart: true, listed: false })
  assert.deepEqual(verdict, ['ok', 'api', ACCOUNT_READ], authHint)
})

test('the same check passes when the project lists the sibling address', async t => {
  const { verdict, authHint } = await checkAtApi(t, { tellsApart: true, listed: true })
  assert.deepEqual(verdict, ['ok', 'api', ACCOUNT_READ], authHint)
})

test('a read answered alike without the session leaves the check inconclusive', async t => {
  for (const listed of [false, true]) {
    const { verdict, authHint, accountReads } = await checkAtApi(t, { tellsApart: false, listed })
    assert.deepEqual(verdict, ['inconclusive', 'api', '/'], authHint)
    if (listed) assert.ok(accountReads >= 2, 'the read was replayed and compared')
  }
})
