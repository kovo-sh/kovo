/**
 * A refresh keeps the stored IndexedDB of every persona origin, over real Chromium. Playwright refuses the whole
 * IndexedDB snapshot when any origin holds an unnamed database, so one origin's odd database must not cost a sibling
 * origin its stored session. Stubbed-context halves: `tests/nkts-w5-04-auth-json-standing-origin-idb.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import type { PlaywrightStorageState } from '../../src/server/boundary/custody/vault-types.ts'
import { readPersonaCapture } from '../../src/server/boundary/custody/vault.ts'
import { refreshBrowserSessionForTest } from '../helpers/browser-session-test-factory.ts'
import { writeCaptureCredential } from '../helpers/persona-capture-file.ts'

/** `/unnamed` opens the database Playwright refuses to serialize; `/forget` deletes the app's own stored one. */
const PAGE = `<body><main>Signed in as ada</main><script>
if (location.pathname === '/unnamed') indexedDB.open('', 1)
if (location.pathname === '/forget') indexedDB.deleteDatabase('auth')
</script></body>`

const listen = async (): Promise<{ server: Server; origin: string }> => {
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(PAGE)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return { server, origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}` }
}

const authDatabase = (value: string) => [
  {
    ...{ name: 'auth', version: 1 },
    stores: [
      { name: 'users', autoIncrement: false, indexes: [], records: [{ key: 'session', value }] },
    ],
  },
]

const servers: Server[] = []
let app = ''
let sibling = ''
let unavailable: string | null = null
before(async () => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1' // this test file's own process: a loopback app is a lab app
  const [first, second] = await Promise.all([listen(), listen()])
  servers.push(first.server, second.server)
  app = first.origin
  sibling = second.origin
  unavailable = await chromium.launch().then(
    async browser => (await browser.close(), null),
    (err: unknown) => String(err),
  )
})
after(async () => {
  for (const server of servers) {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  }
})

/** The IndexedDB each origin holds on disk after a refresh that settles on `verifyPath`. */
async function persistedDatabases(t: TestContext, verifyPath: string) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-refresh-idb-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storageState: PlaywrightStorageState = {
    cookies: [],
    origins: [
      { origin: app, localStorage: [], indexedDB: authDatabase('app-session') },
      { origin: sibling, localStorage: [], indexedDB: authDatabase('sibling-session') },
    ],
  }
  const persistCredentialPath = join(dir, 'persona.json')
  writeCaptureCredential(persistCredentialPath, storageState, app)
  await refreshBrowserSessionForTest({
    ...{ storageState, targetOrigin: app, originAllowlist: [app, sibling], verifyPath },
    ...{ allowLocalLab: true, settleMs: 200, persistCredentialPath },
  })
  const { capture } = readPersonaCapture(persistCredentialPath)
  return new Map(
    Object.entries(capture.origins).map(([origin, { indexedDB }]) => [origin, indexedDB]),
  )
}

describe('a refresh of a persona with two origins', { concurrency: true }, () => {
  test('a refused IndexedDB snapshot keeps the stored databases of both', async t => {
    if (unavailable !== null) return t.skip(unavailable)
    const warn = t.mock.method(console, 'warn', () => undefined)
    const held = await persistedDatabases(t, '/unnamed')
    const warned = warn.mock.calls.map(call => String(call.arguments[0]))
    assert.ok(
      warned.some(line => line.includes('auth.indexeddb.unread')),
      'Playwright refused the snapshot',
    )
    assert.deepEqual(held.get(app), authDatabase('app-session'))
    assert.deepEqual(held.get(sibling), authDatabase('sibling-session'))
  })

  test('clean twin: a database the app deleted stays deleted', async t => {
    if (unavailable !== null) return t.skip(unavailable)
    const held = await persistedDatabases(t, '/forget')
    assert.equal(held.get(app)?.length ?? 0, 0)
    assert.deepEqual(held.get(sibling), authDatabase('sibling-session'))
  })
})
