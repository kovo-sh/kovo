// Provider save / rotate checks the key (authenticated `GET <endpoint>/models`) and records its health on the provider:
// a rejected or no-credit key is still saved but the provider row shows it; a network failure records nothing new.
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { ProviderKeyCheck } from '../src/domain.ts'
import { readProviderAccountId } from '../src/server/core/ids/provider-account-id.ts'
import { listModelProviders } from '../src/server/runtime/llm/model-providers.ts'
import {
  checkModelConnection,
  recordProfileFailure,
  saveModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import {
  probeProviderKey,
  rotateProviderKeyCheckingKey,
  saveProviderCheckingKey,
  type ProviderKeyProbe,
  type ProviderKeyTarget,
} from '../src/server/runtime/llm/provider-key-check.ts'
import { Store } from '../src/server/store.ts'

const ENDPOINT = 'https://api.provider-a.example/v1'
const K1 = 'sk-test-provider-key-one-111111'
const K2 = 'sk-test-provider-key-two-222222'

function openStore(t: test.TestContext): Store {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-provider-key-check-'))
  const storage = new Store(dir, { autoRecover: false })
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return storage
}

function fakeProbe(check: ProviderKeyCheck): {
  probe: ProviderKeyProbe
  targets: ProviderKeyTarget[]
} {
  const targets: ProviderKeyTarget[] = []
  return {
    targets,
    probe: async target => {
      targets.push(target)
      return check
    },
  }
}

const healthOf = (storage: Store, providerId: string) =>
  listModelProviders(storage).find(provider => provider.id === providerId)?.keyHealth

const add = { name: 'Provider A', endpoint: ENDPOINT, protocol: 'responses' as const, key: K1 }

test('saving a provider records the checked key health; a rejected or no-credit key is still saved', async t => {
  const cases: Array<[ProviderKeyCheck, string]> = [
    [{ kind: 'ok' }, 'ok'],
    [{ kind: 'rejected', error: 'The provider rejected the API key. (HTTP 401)' }, 'rejected'],
    [
      {
        kind: 'no_credit',
        error: 'The provider quota or credit balance was exhausted. (HTTP 402)',
      },
      'no_credit',
    ],
  ]
  for (const [check, state] of cases) {
    const storage = openStore(t)
    const { probe, targets } = fakeProbe(check)
    const result = await saveProviderCheckingKey(add, storage, probe)
    assert.equal(result.kind, 'created')
    assert.deepEqual(result.keyCheck, check)
    assert.deepEqual(targets, [{ endpoint: ENDPOINT, protocol: 'responses', key: K1 }])
    const health = healthOf(storage, result.providerId)
    assert.equal(health?.state, state)
    if (check.kind === 'rejected' || check.kind === 'no_credit') {
      assert.ok(health && health.state !== 'ok')
      assert.equal(health.error, check.error)
    }
    assert.ok(
      storage.modelProviderRows.find(readProviderAccountId(result.providerId))?.credentialId,
      'the key is saved either way',
    )
  }
})

test('a key check that cannot reach the provider records nothing new', async t => {
  const storage = openStore(t)
  const rejected = fakeProbe({
    kind: 'rejected',
    error: 'The provider rejected the API key. (HTTP 401)',
  })
  const created = await saveProviderCheckingKey(add, storage, rejected.probe)
  assert.equal(healthOf(storage, created.providerId)?.state, 'rejected')

  // Renaming (no key) runs no check and keeps the health.
  const renamed = await saveProviderCheckingKey(
    { ...add, id: created.providerId, name: 'Renamed', key: '' },
    storage,
    fakeProbe({ kind: 'ok' }).probe,
  )
  assert.equal(renamed.kind, 'renamed')
  assert.equal(healthOf(storage, created.providerId)?.state, 'rejected')

  const offline = fakeProbe({ kind: 'unchecked', reason: 'connect ECONNREFUSED' })
  const before = storage.modelProviderRows.find(readProviderAccountId(created.providerId))
  const rotated = await rotateProviderKeyCheckingKey(
    { providerId: created.providerId, key: K2 },
    storage,
    offline.probe,
  )
  assert.deepEqual(rotated.keyCheck, { kind: 'unchecked', reason: 'connect ECONNREFUSED' })
  assert.deepEqual(offline.targets, [{ endpoint: ENDPOINT, protocol: 'responses', key: K2 }])
  const after = storage.modelProviderRows.find(readProviderAccountId(created.providerId))
  // The rotation itself resets the (old key's) health; the unreachable check adds no verdict on the new key.
  assert.equal(after?.keyHealth, 'ok')
  assert.equal(after?.keyHealthAt, null)
  assert.notEqual(after?.credentialId, before?.credentialId)
})

test('a rotation that lands while a check runs keeps its own health (the verdict is pinned to the checked key)', async t => {
  const storage = openStore(t)
  const created = await saveProviderCheckingKey(add, storage, fakeProbe({ kind: 'ok' }).probe)
  const racing: ProviderKeyProbe = async () => {
    await rotateProviderKeyCheckingKey(
      { providerId: created.providerId, key: K1 },
      storage,
      fakeProbe({ kind: 'ok' }).probe,
    )
    return { kind: 'rejected', error: 'stale verdict for the replaced key' }
  }
  await rotateProviderKeyCheckingKey({ providerId: created.providerId, key: K2 }, storage, racing)
  assert.equal(healthOf(storage, created.providerId)?.state, 'ok')
})

test('probeProviderKey maps GET /models statuses through the failure policy (loopback provider)', async t => {
  const previous = process.env.KOVO_ALLOW_LOCAL_MODEL
  process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
  const statusByKey: Record<string, number> = {
    'sk-ok-key-000000': 200,
    'sk-bad-key-00000': 401,
    'sk-broke-key-000': 402,
  }
  const seen: Array<{ url: string | undefined; auth: string | undefined }> = []
  const server = createServer((req, res) => {
    const auth = req.headers.authorization
    seen.push({ url: req.url, auth })
    const status = statusByKey[String(auth).replace('Bearer ', '')] ?? 500
    res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify({ data: [] }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
    if (previous === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
    else process.env.KOVO_ALLOW_LOCAL_MODEL = previous
  })
  const address = server.address()
  assert.ok(address && typeof address !== 'string')
  const endpoint = `http://127.0.0.1:${address.port}/v1/`
  const probe = (key: string) => probeProviderKey({ endpoint, protocol: 'chat-completions', key })

  assert.deepEqual(await probe('sk-ok-key-000000'), { kind: 'ok' })
  assert.deepEqual(await probe('sk-bad-key-00000'), {
    kind: 'rejected',
    error: 'The provider rejected the API key. (HTTP 401)',
  })
  assert.deepEqual(await probe('sk-broke-key-000'), {
    kind: 'no_credit',
    error: 'The provider quota or credit balance was exhausted. (HTTP 402)',
  })
  assert.deepEqual(await probe('sk-other-key-000'), {
    kind: 'unchecked',
    reason: 'GET /models returned HTTP 500',
  })
  assert.deepEqual(seen[0], { url: '/v1/models', auth: 'Bearer sk-ok-key-000000' })

  server.closeAllConnections()
  server.close()
  await once(server, 'close')
  const offline = await probe('sk-ok-key-000000')
  assert.equal(offline.kind, 'unchecked')
  assert.ok(offline.kind === 'unchecked' && !offline.reason.includes('sk-ok-key-000000'))
})

test('a model connection test that the provider rejects marks the provider key, not just the sheet', async t => {
  const previous = process.env.KOVO_ALLOW_LOCAL_MODEL
  process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
  const server = createServer((req, res) => {
    req.resume()
    res
      .writeHead(401, { 'content-type': 'application/json' })
      .end(JSON.stringify({ error: { message: 'bad key' } }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
    if (previous === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
    else process.env.KOVO_ALLOW_LOCAL_MODEL = previous
  })
  const address = server.address()
  assert.ok(address && typeof address !== 'string')
  const storage = openStore(t)
  const created = await saveProviderCheckingKey(
    { ...add, endpoint: `http://127.0.0.1:${address.port}/v1` },
    storage,
    fakeProbe({ kind: 'ok' }).probe,
  )
  assert.equal(healthOf(storage, created.providerId)?.state, 'ok')
  await assert.rejects(
    checkModelConnection(
      {
        providerId: created.providerId,
        name: 'Model one',
        model: 'vendor/model-x',
        contextWindow: 128_000,
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
    ),
    /rejected the API key/,
  )
  assert.equal(healthOf(storage, created.providerId)?.state, 'rejected')
})

test('a save forgets a refusal only when its own test call passed', async t => {
  const previous = process.env.KOVO_ALLOW_LOCAL_MODEL
  process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
  let status = 200
  let calls = 0
  const server = createServer(async (req, res) => {
    let text = ''
    for await (const chunk of req) text += String(chunk)
    calls += 1
    if (status !== 200) return res.writeHead(status).end('{"error":{"message":"not now"}}')
    const [tool] = JSON.parse(text).tools as [{ function: { name: string } }]
    const call = { name: tool.function.name, arguments: '{"status":"ready"}' }
    const delta = { tool_calls: [{ index: 0, id: 'call_1', type: 'function', function: call }] }
    const choices = [{ index: 0, delta, finish_reason: 'tool_calls' }]
    res
      .writeHead(200, { 'content-type': 'text/event-stream' })
      .end(`data: ${JSON.stringify({ id: 'c', choices })}\n\ndata: [DONE]\n\n`)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
    if (previous === undefined) delete process.env.KOVO_ALLOW_LOCAL_MODEL
    else process.env.KOVO_ALLOW_LOCAL_MODEL = previous
  })
  const { port } = server.address() as { port: number }
  const storage = openStore(t)
  const model = {
    ...{ name: 'One', model: 'vendor/model-x', contextWindow: 128_000, key: K1 },
    ...{ endpoint: `http://127.0.0.1:${port}/v1`, protocol: 'chat-completions' as const },
    ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
  }
  const first = await saveModelProfile(model, storage)
  const { providerId } = first.provider
  const state = () => healthOf(storage, providerId)?.state
  const refuse = () =>
    recordProfileFailure(first.id, 'refused', true, storage, { kind: 'auth' } as never)
  refuse()
  assert.equal(state(), 'rejected')

  // Without a test call: the caller wants none, or nothing about the connection changes.
  calls = 0
  await saveModelProfile(model, storage, { skipConnectionCheck: true })
  await saveModelProfile({ ...model, id: first.id, key: '', name: 'Two' }, storage)
  assert.deepEqual([calls, state()], [0, 'rejected'])

  // The test call fails.
  status = 401
  await assert.rejects(saveModelProfile(model, storage), /rejected the API key/)
  assert.equal(state(), 'rejected')

  // It passes. The one that passed before the refusal does not count for it.
  status = 200
  calls = 0
  assert.equal((await saveModelProfile(model, storage)).provider.kind, 'matched')
  assert.deepEqual([calls, state()], [1, 'ok'])
  refuse()
  await saveModelProfile(model, storage)
  assert.deepEqual([calls, state()], [2, 'ok'])
  await saveModelProfile(model, storage)
  assert.equal(calls, 2, 'nothing was refused since the last test')
})
