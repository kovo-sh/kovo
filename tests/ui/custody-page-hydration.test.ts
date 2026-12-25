/**
 * A persona's page opens signed in, over real Chromium: the browser state one context signed in to (cookies,
 * localStorage, sessionStorage, IndexedDB) goes through the vault and hydrates a scoped visit. Vault and broker halves:
 * `tests/custody-end-to-end-roundtrip.test.ts`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { chromium } from 'playwright-core'
import type { PlaywrightContextLike } from '../../src/server/boundary/auth/browser-session-auth-types.ts'
import { readContextStorageState } from '../../src/server/boundary/auth/context-storage-state.ts'
import {
  type PlaywrightBrowserLike,
  ScopedBrowser,
} from '../../src/server/boundary/browser/scoped-browser.ts'
import {
  createBrowserSessionPersona,
  resolveRunPersonas,
} from '../../src/server/boundary/custody/vault.ts'
import { Store } from '../../src/server/store.ts'
import { SealedRunBroker } from '../helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from '../helpers/unguarded-requests.ts'

const SID = 'sid-0123456789abcdef-first'

/** `/login` signs in to every plane a page can write; any other page reports what it finds there. */
const SPA = `<body><pre></pre><script>
const users = mode => new Promise(resolve => {
  const open = indexedDB.open('auth', 1)
  open.onupgradeneeded = () => open.result.createObjectStore('users')
  open.onsuccess = () => resolve(open.result.transaction('users', mode).objectStore('users'))
})
const settled = request => new Promise(resolve => (request.onsuccess = () => resolve(request.result)))
void (async () => {
  if (location.pathname === '/login') {
    localStorage.plane = 'local'
    sessionStorage.plane = 'tab'
    document.cookie = 'plane=cookie; path=/'
    await settled((await users('readwrite')).put('database', 'plane'))
  } else {
    const database = await settled((await users('readonly')).get('plane'))
    const planes = [localStorage.plane, sessionStorage.plane, database, document.cookie]
    document.querySelector('pre').textContent = planes.join('|')
  }
  document.title = 'ready'
})()
</script></body>`

const homeCookies: string[] = []
const server = createServer((req, res) => {
  if (req.url === '/home') homeCookies.push(req.headers.cookie ?? '')
  const issued = req.url === '/login' ? { 'set-cookie': `sid=${SID}; Path=/; HttpOnly` } : {}
  res.writeHead(200, { 'content-type': 'text/html', ...issued })
  res.end(SPA)
})
let origin = ''
before(async () => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1' // this test file's own process: a loopback app is a lab app
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise(resolve => server.close(resolve))
})

test('real Chromium: a page of the persona opens signed in on every client-readable plane', async t => {
  const browser = await chromium.launch().catch((err: unknown) => String(err))
  if (typeof browser === 'string') return t.skip(browser)
  t.after(() => browser.close())
  const context = await browser.newContext()
  const login = await context.newPage()
  await login.goto(`${origin}/login`)
  await login.waitForFunction(() => document.title === 'ready')
  const state = await readContextStorageState(context as unknown as PlaywrightContextLike, login)
  const dir = mkdtempSync(join(tmpdir(), 'kovo-custody-ui-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject({
    ...{ requestId: randomUUID(), name: 'Custody', seeds: [origin], environment: 'local-lab' },
  })
  const { id } = createBrowserSessionPersona(store, {
    ...{ requestId: randomUUID(), projectId, handle: 'ada', roleLabel: 'member' },
    ...{ originAllowlist: [origin], storageState: state },
  })
  const personas = resolveRunPersonas(store, projectId, [id])
  const scoped = new ScopedBrowser(new SealedRunBroker(), {
    launchBrowser: async () => browser as unknown as PlaywrightBrowserLike,
  })
  const page = await scoped.visitPage(
    {
      ...{
        origin,
        pathAndQuery: '/home',
        persona: 'ada',
        runId: 'run-custody-ui',
        assignmentId: 'w1',
      },
      requestGuard: UNGUARDED_REQUESTS,
    },
    {
      ...{ origin, tier: 3, maxRpsPerOrigin: 1000, personas },
      canRead: o => o === origin,
      audit: () => undefined,
      isStateChangeApproved: () => ({ kind: 'approved' as const }),
    },
    AbortSignal.timeout(20_000),
  )
  assert.deepEqual(page.sessionStorageKeys, ['plane'], "Kovo's own mark is not reported")
  assert.match(page.domSnippet, /local\|tab\|database\|plane=cookie</, 'no HttpOnly cookie either')
  assert.ok(homeCookies.some(cookie => cookie.includes(SID)))
})
