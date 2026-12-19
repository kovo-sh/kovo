/**
 * Context-window discovery: live `<endpoint>/models` probe over a 127.0.0.1 HTTP server (Vercel-style
 * `context_window`, OpenRouter-style `context_length`), pi-ai catalog fallback, the 200K unknown-model default, and
 * persistence of the discovered window on profile save.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingHttpHeaders, type Server } from 'node:http'
import { once } from 'node:events'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { getBuiltinModels } from '@earendil-works/pi-ai/providers/all'
import { CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW } from '../src/domain.ts'
import { resolveProfileContextWindow } from '../src/server/provider-runtime-policy.ts'
import { discoverContextWindow } from '../src/server/runtime/llm/discover-context-window.ts'
import { listModelProfiles, saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

const KEY = 'sk-fixture-models-probe-1234'

function catalogWindow(provider: 'openai', id: string): number {
  const entry = getBuiltinModels(provider).find(model => model.id === id)
  assert.ok(entry, `pi-ai catalog lists ${provider}/${id}`)
  return entry.contextWindow
}

describe('discoverContextWindow', () => {
  let server: Server
  let base = ''
  const seenHeaders: IncomingHttpHeaders[] = []
  const catalogs: Record<string, unknown> = {
    '/vercel/v1/models': {
      data: [
        { id: 'other/model', context_window: 8_192 },
        { id: 'amazon/ergo-1.0', context_window: 1_048_576 },
      ],
    },
    '/openrouter/v1/models': { data: [{ id: 'qwen/qwen3-coder', context_length: 131_072 }] },
    '/bare/v1/models': {
      data: [
        { id: 'gpt-4.1', object: 'model' },
        { id: 'brand-new/model-x', object: 'model' },
      ],
    },
  }

  before(async () => {
    server = createServer((req, res) => {
      seenHeaders.push(req.headers)
      const body = catalogs[req.url ?? '']
      res.writeHead(body ? 200 : 404, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body ?? { error: 'not found' }))
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    assert.ok(address && typeof address !== 'string')
    base = `http://127.0.0.1:${address.port}`
  })
  after(() => server.close())

  const live = (path: string, model: string) => ({
    endpoint: `${base}/${path}/v1`,
    model,
    protocol: 'chat-completions' as const,
    key: KEY,
    allowNetwork: true,
  })

  test('tier 1 reads the Vercel `context_window` shape (vendor-prefix-insensitive id match)', async () => {
    using _env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
    const exact = await discoverContextWindow(live('vercel', 'amazon/ergo-1.0'))
    assert.deepEqual(exact, {
      contextWindow: 1_048_576,
      source: 'live_models_endpoint',
      liveProbeError: null,
    })
    const suffix = await discoverContextWindow(live('vercel', 'ergo-1.0'))
    assert.equal(suffix.contextWindow, 1_048_576)
    assert.equal(seenHeaders.at(-1)?.authorization, `Bearer ${KEY}`)
  })

  test('tier 1 reads the OpenRouter `context_length` shape', async () => {
    using _env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
    const found = await discoverContextWindow(live('openrouter', 'qwen/qwen3-coder'))
    assert.deepEqual(found, {
      contextWindow: 131_072,
      source: 'live_models_endpoint',
      liveProbeError: null,
    })
  })

  test('tier 2 resolves from the pi-ai catalog when /models lists the model without a window', async () => {
    using _env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
    const found = await discoverContextWindow(live('bare', 'gpt-4.1'))
    assert.deepEqual(found, {
      contextWindow: catalogWindow('openai', 'gpt-4.1'),
      source: 'pi_ai_catalog',
      liveProbeError: null,
    })
  })

  test('tier 2 prefers catalog entries served from the endpoint origin', async () => {
    const found = await discoverContextWindow({
      endpoint: 'https://api.openai.com/v1',
      model: 'gpt-5',
      protocol: 'responses',
      key: KEY,
      allowNetwork: false,
    })
    assert.equal(found.source, 'pi_ai_catalog')
    assert.equal(found.contextWindow, catalogWindow('openai', 'gpt-5'))
  })

  test('tier 3 falls back to 200_000 (never 32_768) when /models is unreachable and the model is unknown', async () => {
    using _env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
    const missing = await discoverContextWindow(live('missing', 'brand-new/model-x'))
    assert.equal(missing.contextWindow, 200_000)
    assert.equal(missing.source, 'default_200k')
    assert.match(missing.liveProbeError ?? '', /HTTP 404/)

    const refused = await discoverContextWindow({
      ...live('x', 'brand-new/model-x'),
      endpoint: 'http://127.0.0.1:9/v1',
    })
    assert.equal(refused.contextWindow, 200_000)
    assert.equal(refused.source, 'default_200k')
    assert.ok(refused.liveProbeError, 'connection failure is surfaced, not swallowed')
    assert.ok(!refused.liveProbeError.includes(KEY))

    const listedNoWindow = await discoverContextWindow(live('bare', 'brand-new/model-x'))
    assert.deepEqual(listedNoWindow, {
      contextWindow: 200_000,
      source: 'default_200k',
      liveProbeError: null,
    })
  })

  test('resolveProfileContextWindow() with a null / unset window returns 200_000', () => {
    assert.equal(CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW, 200_000)
    assert.equal(
      resolveProfileContextWindow({ model: 'brand-new/model-x', contextWindow: null }),
      200_000,
    )
    assert.equal(resolveProfileContextWindow({ model: 'brand-new/model-x' }), 200_000)
    assert.equal(resolveProfileContextWindow({}), 200_000)
  })
})

describe('saveModelProfile persists the discovered window', () => {
  test('unset contextWindow stores the catalog window or the 200K default; explicit windows are untouched', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-ctx-discovery-'))
    const storage = new Store(dir, { autoRecover: false })
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const base = { endpoint: 'https://api.openai.com/v1', protocol: 'responses' as const, key: KEY }
    const catalog = await saveModelProfile(
      { ...base, name: 'Catalog', model: 'gpt-4.1' },
      storage,
      {
        skipConnectionCheck: true,
      },
    )
    const unknown = await saveModelProfile(
      { ...base, name: 'Unknown', model: 'brand-new/model-x' },
      storage,
      {
        skipConnectionCheck: true,
      },
    )
    const explicit = await saveModelProfile(
      { ...base, name: 'Explicit', model: 'gpt-4.1', contextWindow: 64_000 },
      storage,
      { skipConnectionCheck: true },
    )
    const windows = new Map(listModelProfiles(storage).map(p => [p.id, p.contextWindow]))
    assert.equal(windows.get(catalog.id), catalogWindow('openai', 'gpt-4.1'))
    assert.equal(windows.get(unknown.id), 200_000)
    assert.equal(windows.get(explicit.id), 64_000)
  })
})
