// A key the provider accepts but cannot bill (HTTP 402) is still saved: the user adds credit instead of signing in
// again (`kovo setup` keeps an unfunded OpenRouter key). Any other connection failure still rejects the save.
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

// Explicitly allow the loopback fake provider (plaintext HTTP to 127.0.0.1 is otherwise denied by egress policy).
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
const { listModelProfiles, saveModelProfile } =
  await import('../src/server/runtime/llm/model-settings.ts')
const { Store } = await import('../src/server/store.ts')

async function fakeProvider(t: test.TestContext, status: number) {
  const server = createServer((req, res) => {
    req.resume()
    req.on('end', () => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: { code: status, message: `fake ${status}` } }))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(
    () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  )
  return `http://127.0.0.1:${(server.address() as { port: number }).port}/v1`
}

function store(t: test.TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-quota-save-'))
  const storage = new Store(dir, { autoRecover: false })
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return storage
}

const profile = (endpoint: string) => ({
  name: 'Unfunded',
  endpoint,
  model: 'deepseek/deepseek-v4.1-flash-1017',
  protocol: 'responses' as const,
  key: 'sk-or-v1-valid-but-unfunded-0001',
  contextWindow: 128_000,
})

test('a 402 quota failure during the connection check still saves the key', async t => {
  const storage = store(t)
  const saved = await saveModelProfile(profile(await fakeProvider(t, 402)), storage)
  assert.equal(typeof saved.id, 'string')
  assert.deepEqual(
    listModelProfiles(storage).map(p => p.id),
    [saved.id],
  )
})

test('a rejected key (401) is still not saved', async t => {
  const storage = store(t)
  await assert.rejects(
    saveModelProfile(profile(await fakeProvider(t, 401)), storage),
    (error: Error) => {
      assert.doesNotMatch(
        error.message,
        /egress/i,
        'rejected by the provider, not by egress policy',
      )
      return true
    },
  )
  assert.deepEqual(listModelProfiles(storage), [])
})
