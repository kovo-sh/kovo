/**
 * Priority model-profile pool for `createKovoScanRuntime` + the arena / benchmark scripts: the default is
 * the full enabled pool (`priority DESC`, breaker-`open` skipped), an explicit `--profile-filter` narrows
 * it, and provider account/capacity failures (402 / 429 / 5xx) fail over to the next enabled profile.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { after, describe, test } from 'node:test'
import { buildArenaPlan, parseArenaArgs } from '../scripts/arena-race.ts'
import { parseSmokeArgs } from '../scripts/experiment-smoke.ts'
import {
  createKovoScanRuntime,
  resolveEnabledProfilesFromDataDir,
  type RuntimeLlmPort,
  type RuntimeLlmProfileConfig,
  type RuntimeLlmResponse,
} from '../src/server/app/kovo-scan-runtime-adapter.ts'
import {
  createFailoverLlmPort,
  selectProfilePool,
} from '../src/server/app/kovo-scan-runtime-llm-pool.ts'
import { LlmUpstreamHttpError } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  privateModelProfiles,
  saveModelProfile,
  setModelProfileEnabled,
} from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'

const topProfile = (dir: string, filter?: string) =>
  resolveEnabledProfilesFromDataDir(dir, filter)[0] ?? null
const ROOT = resolve(import.meta.dirname, '..')
const scriptUrl = (name: string) => pathToFileURL(join(ROOT, 'scripts', name)).href
type PinLoopPlanFn = (
  opts: Record<string, unknown>,
  env: Record<string, string>,
) => ReadonlyArray<{ benchCmd: string[] }>
const { buildPlan } = (await import(scriptUrl('core3-pin-loop.mjs'))) as {
  buildPlan: PinLoopPlanFn
}
const { liftCommands } = (await import(scriptUrl('recall-factory.mjs'))) as {
  liftCommands: (opts: Record<string, unknown>) => { record: string }
}
const tempDirs: string[] = []
after(() => {
  for (const dir of tempDirs) rmSync(dir, { recursive: true, force: true })
})

const AZURE_ENDPOINT = 'https://pool-azure.invalid/openai/v1'
const OPENROUTER_ENDPOINT = 'https://pool-openrouter.invalid/api/v1'

const baseProfile = {
  protocol: 'responses' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
}

/** Data dir with Azure (400), OpenRouter (200), a disabled 500 and a breaker-open 450 profile. */
async function seedPoolDataDir(): Promise<string> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-priority-pool-'))
  tempDirs.push(dir)
  const storage = new Store(dir, { autoRecover: false })
  try {
    const save = (name: string, endpoint: string, model: string, priority: number) =>
      saveModelProfile(
        { ...baseProfile, name, endpoint, model, priority, key: `sk-${priority}-pool-test` },
        storage,
        { skipConnectionCheck: true },
      )
    await save('Azure GPT Pool', AZURE_ENDPOINT, 'azure-model', 400)
    await save('OpenRouter Pool', OPENROUTER_ENDPOINT, 'or/model', 200)
    const disabled = await save('Disabled Pool', 'https://pool-disabled.invalid/v1', 'off', 500)
    setModelProfileEnabled(disabled.id, false, storage)
    const open = await save('Breaker Open Pool', 'https://pool-open.invalid/v1', 'tripped', 450)
    storage.modelProfileRows.setHealth(open.id, {
      healthState: 'open',
      cooldownUntil: Date.now() + 3_600_000,
    })
  } finally {
    storage.close()
  }
  return dir
}

describe('resolveEnabledProfilesFromDataDir priority pool', () => {
  test('defaults to the highest-priority enabled healthy profile; explicit filter narrows', async () => {
    const dir = await seedPoolDataDir()
    const pool = resolveEnabledProfilesFromDataDir(dir)
    assert.deepEqual(
      pool.map(p => p.model),
      ['azure-model', 'or/model'],
      'disabled (500) and breaker-open (450) profiles are skipped; order is priority DESC',
    )
    assert.equal(topProfile(dir)?.endpoint, AZURE_ENDPOINT)
    assert.equal(topProfile(dir, '')?.model, 'azure-model')
    assert.equal(topProfile(dir, 'OpenRouter')?.model, 'or/model')
    assert.equal(
      topProfile(dir, 'no-such-provider'),
      null,
      'an explicit filter that matches nothing fails closed instead of binding another provider',
    )
  })

  test('selectProfilePool orders loaded profiles and drops enabled=0 / health_state=open', async () => {
    const dir = await seedPoolDataDir()
    const storage = new Store(dir, { autoRecover: false })
    try {
      const loaded = privateModelProfiles(storage)
      const withDisabled = [
        ...loaded,
        { ...loaded[0]!, name: 'Forced Off', priority: 999, enabled: false },
      ]
      const shuffled = [...withDisabled].reverse()
      assert.deepEqual(
        selectProfilePool(shuffled).map(p => p.name),
        ['Azure GPT Pool', 'OpenRouter Pool'],
      )
      assert.deepEqual(
        selectProfilePool(shuffled, 'openrouter').map(p => p.name),
        ['OpenRouter Pool'],
      )
    } finally {
      storage.close()
    }
  })

  test('missing kovo.sqlite yields an empty pool', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-priority-pool-empty-'))
    tempDirs.push(dir)
    assert.deepEqual(resolveEnabledProfilesFromDataDir(dir), [])
    assert.equal(topProfile(dir), null)
  })
})

function okResponse(model: string): RuntimeLlmResponse {
  return {
    text: 'ok',
    toolCalls: [],
    finishReason: 'completed',
    usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0.5 },
    model,
  }
}

function fakeConfig(model: string): RuntimeLlmProfileConfig {
  return { ...baseProfile, endpoint: 'https://x.invalid', model, apiKey: 'k' }
}

/** Fake per-profile ports; `failWith[model]` makes that profile throw the given status. */
function fakePorts(failWith: Record<string, number>) {
  const hits: string[] = []
  const create = (config: RuntimeLlmProfileConfig): RuntimeLlmPort => {
    let calls = 0
    let spend = 0
    return {
      model: config.model,
      calls: () => calls,
      spendUsd: () => spend,
      async complete() {
        hits.push(config.model)
        const status = failWith[config.model]
        if (status !== undefined) throw new LlmUpstreamHttpError(status, `HTTP ${status}`)
        calls += 1
        spend += 0.5
        return okResponse(config.model)
      },
    }
  }
  return { hits, create }
}

describe('createFailoverLlmPort', () => {
  const req = { messages: [{ role: 'user' as const, content: 'hi' }] }

  test('HTTP 402 (account exhaustion) on the top profile demotes it run-wide at once', async () => {
    const { hits, create } = fakePorts({ a: 402 })
    const hops: number[] = []
    const port = createFailoverLlmPort([fakeConfig('a'), fakeConfig('b')], create, {
      onFailover: (s, next) => hops.push(s, next),
    })
    assert.equal(port.model, 'a')
    assert.equal((await port.complete(req)).model, 'b')
    assert.equal((await port.complete(req)).model, 'b')
    assert.deepEqual(hits, ['a', 'b', 'b'], 'the 402 demotion is sticky')
    assert.deepEqual(hops, [402, 1])
    assert.equal(port.model, 'b')
    assert.equal(port.calls(), 2)
    assert.equal(port.spendUsd(), 1)
  })

  for (const status of [403, 429, 503, 0]) {
    test(`a one-off HTTP ${status} hops for that call only; the top profile stays primary`, async () => {
      const hits: string[] = []
      const failOnce = new Set(['a'])
      const create = (config: RuntimeLlmProfileConfig): RuntimeLlmPort => {
        let calls = 0
        return {
          model: config.model,
          calls: () => calls,
          spendUsd: () => 0,
          async complete() {
            hits.push(config.model)
            if (failOnce.delete(config.model)) throw new LlmUpstreamHttpError(status, 'x')
            calls += 1
            return okResponse(config.model)
          },
        }
      }
      const hops: number[] = []
      const port = createFailoverLlmPort([fakeConfig('a'), fakeConfig('b')], create, {
        onFailover: (s, next) => hops.push(s, next),
      })
      assert.equal((await port.complete(req)).model, 'b', 'the affected call is served by prio 2')
      assert.equal(port.model, 'a', 'no run-wide demotion on a single failure')
      assert.equal((await port.complete(req)).model, 'a')
      assert.equal((await port.complete(req)).model, 'a')
      assert.deepEqual(hits, ['a', 'b', 'a', 'a'])
      assert.deepEqual(hops, [status, 1])
    })
  }

  test('a per-request 403 on the top profile never blocks concurrent unaffected calls', async () => {
    const hits: string[] = []
    const create = (config: RuntimeLlmProfileConfig): RuntimeLlmPort => ({
      model: config.model,
      calls: () => 0,
      spendUsd: () => 0,
      async complete(r: { messages: readonly { content?: string | null }[] }) {
        hits.push(config.model)
        const filtered = config.model === 'a' && r.messages[0]?.content === 'filtered'
        if (filtered) throw new LlmUpstreamHttpError(403, 'policy')
        return okResponse(config.model)
      },
    })
    const port = createFailoverLlmPort([fakeConfig('a'), fakeConfig('b')], create)
    const filtered = { messages: [{ role: 'user' as const, content: 'filtered' }] }
    const outs = await Promise.all([
      port.complete(filtered),
      port.complete(req),
      port.complete(req),
    ])
    assert.deepEqual(
      outs.map(o => o.model),
      ['b', 'a', 'a'],
    )
    assert.equal(port.model, 'a')
    // Unaffected calls succeed on `a` in between, so a later filtered call is still a one-off hop.
    assert.equal((await port.complete(filtered)).model, 'b')
    assert.equal(port.model, 'a')
  })

  test('back-to-back failover failures on one profile demote it run-wide', async () => {
    const { hits, create } = fakePorts({ a: 403 })
    const port = createFailoverLlmPort([fakeConfig('a'), fakeConfig('b')], create)
    assert.equal((await port.complete(req)).model, 'b')
    assert.equal(port.model, 'a', 'first failure: per-call hop only')
    assert.equal((await port.complete(req)).model, 'b')
    assert.equal(port.model, 'b', 'second consecutive failure demotes the profile')
    assert.equal((await port.complete(req)).model, 'b')
    assert.deepEqual(hits, ['a', 'b', 'a', 'b', 'b'])
  })

  test('HTTP 403 propagates when every profile in the pool rejects', async () => {
    const { hits, create } = fakePorts({ a: 403, b: 403, c: 403 })
    const port = createFailoverLlmPort([fakeConfig('a'), fakeConfig('b'), fakeConfig('c')], create)
    await assert.rejects(
      port.complete(req),
      (e: unknown) => e instanceof LlmUpstreamHttpError && e.status === 403,
    )
    assert.deepEqual(hits, ['a', 'b', 'c'])
  })

  test('request-level rejections (HTTP 400) and an exhausted pool propagate', async () => {
    const bad = fakePorts({ a: 400 })
    const port = createFailoverLlmPort([fakeConfig('a'), fakeConfig('b')], bad.create)
    await assert.rejects(
      port.complete(req),
      (e: unknown) => e instanceof LlmUpstreamHttpError && e.status === 400,
    )
    assert.deepEqual(bad.hits, ['a'])
    const allDown = fakePorts({ a: 402, b: 402 })
    const exhausted = createFailoverLlmPort([fakeConfig('a'), fakeConfig('b')], allDown.create)
    await assert.rejects(
      exhausted.complete(req),
      (e: unknown) => e instanceof LlmUpstreamHttpError && e.status === 402,
    )
    assert.deepEqual(allDown.hits, ['a', 'b'])
  })

  test('beforeCall sees pool-wide spend across failed-over profiles', async () => {
    const { create } = fakePorts({ a: 402 })
    const seen: number[] = []
    const port = createFailoverLlmPort([fakeConfig('a'), fakeConfig('b')], create, {
      beforeCall: spend => {
        seen.push(spend)
        if (spend >= 1) throw new Error('budget')
      },
    })
    await port.complete(req)
    await port.complete(req)
    await assert.rejects(port.complete(req), /budget/)
    assert.deepEqual(seen, [0, 0.5, 1])
  })

  test('createKovoScanRuntime binds the dataDir pool and fails over on HTTP 402', async () => {
    const dir = await seedPoolDataDir()
    const hosts: string[] = []
    const llmFetchImpl = (async (input: string | URL | Request) => {
      const url = new URL(input instanceof Request ? input.url : String(input))
      hosts.push(url.hostname)
      if (url.hostname === new URL(AZURE_ENDPOINT).hostname)
        return new Response('{}', { status: 402 })
      const body = { output: [{ type: 'message', content: [{ type: 'output_text', text: 'ok' }] }] }
      return new Response(JSON.stringify(body), { status: 200 })
    }) as typeof fetch
    const rt = createKovoScanRuntime({ target: 'http://127.0.0.1:9', dataDir: dir, llmFetchImpl })
    try {
      assert.equal(rt.llm?.model, 'azure-model')
      const out = await rt.llm!.complete(req)
      assert.equal(out.text, 'ok')
      assert.deepEqual(hosts, ['pool-azure.invalid', 'pool-openrouter.invalid'])
      assert.equal(rt.llm?.model, 'or/model')
      assert.equal(rt.counters()['llm.profile_failovers'], 1)
    } finally {
      rt.dispose()
    }
  })
})

type LoopbackHandler = (body: Record<string, unknown>, res: ServerResponse) => void

/** Loopback mock LLM upstream recording every request body it receives. */
async function loopbackLlm(handler: LoopbackHandler) {
  const bodies: Record<string, unknown>[] = []
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>
      bodies.push(body)
      handler(body, res)
    })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  const { port } = server.address() as AddressInfo
  after(() => server.close())
  return { endpoint: `http://127.0.0.1:${port}/openai/v1`, bodies }
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

const OK_RESPONSES_BODY = {
  output: [{ type: 'message', content: [{ type: 'output_text', text: 'ok' }] }],
}
/** Shape of the observed Azure-hosted DeepSeek rejection (message + structured code/param). */
const AZURE_REASONING_400 = {
  error: {
    message: "Unsupported parameter: 'reasoning.effort' is not supported with this model.",
    type: 'invalid_request_error',
    code: 'unsupported_parameter',
    param: 'reasoning.effort',
  },
}
const realFetch = globalThis.fetch.bind(globalThis) as typeof fetch

describe('createKovoScanRuntime loopback LLM transport', () => {
  const req = { messages: [{ role: 'user' as const, content: 'hi' }] }

  test('HTTP 400 unsupported reasoning.effort strips, caches, and retries once', async () => {
    const azure = await loopbackLlm((body, res) =>
      'reasoning' in body
        ? sendJson(res, 400, AZURE_REASONING_400)
        : sendJson(res, 200, OK_RESPONSES_BODY),
    )
    const llmConfig: RuntimeLlmProfileConfig = {
      ...baseProfile,
      endpoint: azure.endpoint,
      model: 'DeepSeek-Loopback-Flash',
      apiKey: 'sk-loopback-test',
    }
    const rt = createKovoScanRuntime({
      target: 'http://127.0.0.1:9',
      llmConfig,
      llmFetchImpl: realFetch,
    })
    try {
      assert.equal((await rt.llm!.complete(req)).text, 'ok', 'the turn succeeds after the strip')
      assert.equal(azure.bodies.length, 2)
      assert.deepEqual(azure.bodies[0]!.reasoning, { effort: 'medium' })
      assert.ok(!('reasoning' in azure.bodies[1]!), 'request #2 omits reasoning')
      assert.deepEqual(azure.bodies[1]!.input, azure.bodies[0]!.input, 'only reasoning is stripped')
      assert.equal((await rt.llm!.complete(req)).text, 'ok')
      assert.equal(azure.bodies.length, 3, 'the cached capability skips the 400 round-trip')
      assert.ok(!('reasoning' in azure.bodies[2]!))
      assert.equal(rt.counters()['llm.calls'], 2)
    } finally {
      rt.dispose()
    }
  })

  test('a non-reasoning HTTP 400 is not retried and propagates', async () => {
    const strict = await loopbackLlm((_body, res) =>
      sendJson(res, 400, { error: { message: 'Invalid input item.', code: 'invalid_value' } }),
    )
    const rt = createKovoScanRuntime({
      target: 'http://127.0.0.1:9',
      llmConfig: { ...baseProfile, endpoint: strict.endpoint, model: 'm', apiKey: 'sk-x' },
      llmFetchImpl: realFetch,
    })
    try {
      await assert.rejects(
        rt.llm!.complete(req),
        (e: unknown) => e instanceof LlmUpstreamHttpError && e.status === 400,
      )
      assert.equal(strict.bodies.length, 1)
    } finally {
      rt.dispose()
    }
  })

  test('prio-400 HTTP 402 fails over cleanly to the prio-200 loopback profile', async () => {
    const unfunded = await loopbackLlm((_body, res) =>
      sendJson(res, 402, { error: { message: 'Insufficient credits.' } }),
    )
    const funded = await loopbackLlm((_body, res) => sendJson(res, 200, OK_RESPONSES_BODY))
    const dir = mkdtempSync(join(tmpdir(), 'kovo-priority-pool-loopback-'))
    tempDirs.push(dir)
    const storage = new Store(dir, { autoRecover: false })
    try {
      const save = (name: string, endpoint: string, model: string, priority: number) =>
        saveModelProfile(
          { ...baseProfile, name, endpoint, model, priority, key: `sk-${priority}-loopback` },
          storage,
          { skipConnectionCheck: true },
        )
      await save('Azure Loopback', unfunded.endpoint, 'azure-loopback', 400)
      await save('OpenRouter Loopback', funded.endpoint, 'or-loopback', 200)
    } finally {
      storage.close()
    }
    const rt = createKovoScanRuntime({
      target: 'http://127.0.0.1:9',
      dataDir: dir,
      llmFetchImpl: realFetch,
    })
    try {
      assert.equal(rt.llm?.model, 'azure-loopback')
      assert.equal((await rt.llm!.complete(req)).text, 'ok')
      assert.equal(unfunded.bodies.length, 1, '402 is an account failure: no per-profile retry')
      assert.equal(funded.bodies.length, 1)
      assert.equal(rt.llm?.model, 'or-loopback')
      assert.equal(rt.counters()['llm.profile_failovers'], 1)
    } finally {
      rt.dispose()
    }
  })

  test('HTTP 429 retries on the same profile (Retry-After honored) before a per-call failover', async () => {
    let azureHits = 0
    const azure = await loopbackLlm((_body, res) => {
      azureHits += 1
      // Call 1: a burst that clears after one retry. Call 2: a sustained 429 that outlasts the ladder.
      if (azureHits !== 2) {
        res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '0' })
        res.end('{}')
        return
      }
      sendJson(res, 200, OK_RESPONSES_BODY)
    })
    const fallback = await loopbackLlm((_body, res) => sendJson(res, 200, OK_RESPONSES_BODY))
    const dir = mkdtempSync(join(tmpdir(), 'kovo-priority-pool-429-'))
    tempDirs.push(dir)
    const storage = new Store(dir, { autoRecover: false })
    try {
      const save = (name: string, endpoint: string, model: string, priority: number) =>
        saveModelProfile(
          { ...baseProfile, name, endpoint, model, priority, key: `sk-${priority}-loopback-429` },
          storage,
          { skipConnectionCheck: true },
        )
      await save('Azure 429 Loopback', azure.endpoint, 'azure-429', 400)
      await save('Fallback 429 Loopback', fallback.endpoint, 'fallback-429', 300)
    } finally {
      storage.close()
    }
    const sleeps: number[] = []
    const rt = createKovoScanRuntime({
      target: 'http://127.0.0.1:9',
      dataDir: dir,
      llmFetchImpl: realFetch,
      llmSleepMs: async (ms: number) => {
        sleeps.push(ms)
      },
    })
    try {
      assert.equal((await rt.llm!.complete(req)).text, 'ok')
      assert.equal(azure.bodies.length, 2, 'a burst 429 is retried on the same profile')
      assert.equal(fallback.bodies.length, 0, 'a cleared burst never touches the pool')
      assert.equal(rt.counters()['llm.profile_failovers'], undefined)
      assert.equal((await rt.llm!.complete(req)).text, 'ok')
      assert.ok(azure.bodies.length > 3, 'a sustained 429 exhausts the per-profile ladder first')
      assert.equal(fallback.bodies.length, 1, 'then the call fails over to prio 300')
      assert.equal(rt.counters()['llm.profile_failovers'], 1)
      assert.equal(rt.llm?.model, 'azure-429', 'a single rate-limited call does not demote Azure')
      assert.ok(sleeps.length >= 2 && sleeps.every(ms => ms > 0))
    } finally {
      rt.dispose()
    }
  })
})

describe('scripts default to the full enabled priority pool', () => {
  test('experiment-smoke --profile-filter is optional and narrows only when passed', () => {
    const base = ['--engine', 'default', '--dry-run']
    assert.equal(parseSmokeArgs(base).profileFilter, null)
    assert.equal(parseSmokeArgs([...base, '--profile-filter', 'Azure']).profileFilter, 'Azure')
    assert.throws(() => parseSmokeArgs([...base, '--profile-filter']), /needs a value/)
  })

  test('arena-race defaults profileFilter to unset and only forwards an explicit filter', () => {
    const base = ['--engines', 'default', '--apps', 'app-a', '--local']
    const defaults = parseArenaArgs(base)
    assert.equal(defaults.profileFilter, '')
    const topo = {} as Parameters<typeof buildArenaPlan>[1]
    assert.ok(!buildArenaPlan(defaults, topo, {})[0]!.benchCmd!.includes('--profile-filter'))
    const narrowed = parseArenaArgs([...base, '--profile-filter', 'Azure'])
    assert.equal(narrowed.profileFilter, 'Azure')
    const cmd = buildArenaPlan(narrowed, topo, {})[0]!.benchCmd!
    assert.deepEqual(cmd.slice(cmd.indexOf('--profile-filter')), ['--profile-filter', 'Azure'])
  })

  test('core3-pin-loop and recall-factory no longer hardcode a provider filter', () => {
    const target = { name: 'app-a', variant: 'vulnerable', url: 'http://127.0.0.1:1' }
    const env = { KOVO_WARM_FARM: '/nonexistent' }
    const plain = buildPlan({ targets: [target] }, env)[0]!.benchCmd
    assert.ok(!plain.includes('--profile-filter'))
    const narrowed = buildPlan({ targets: [target], profileFilter: 'Azure' }, env)[0]!.benchCmd
    assert.deepEqual(
      narrowed.slice(
        narrowed.indexOf('--profile-filter'),
        narrowed.indexOf('--profile-filter') + 2,
      ),
      ['--profile-filter', 'Azure'],
    )
    assert.doesNotMatch(liftCommands({}).record, /--profile-filter/)
  })

  const PRINT_IDENTITY = 'echo "$MODEL_NAME|$MODEL_ENDPOINT|$MODEL_ID|$MODEL_PROTOCOL|$KEY_FILE"'
  const hasSqlite = spawnSync('sqlite3', ['-version']).status === 0
  test(
    'release-smoke-vm discovers the highest-priority enabled healthy profile',
    { skip: !hasSqlite },
    () => {
      const dataDir = mkdtempSync(join(tmpdir(), 'kovo-smoke-pool-'))
      tempDirs.push(dataDir)
      mkdirSync(join(dataDir, 'credentials'), { mode: 0o700 })
      for (const id of ['cred-azure', 'cred-or', 'cred-open']) {
        writeFileSync(join(dataDir, 'credentials', id), 'redacted-test-value\n')
        chmodSync(join(dataDir, 'credentials', id), 0o600)
      }
      const sql = [
        'CREATE TABLE model_profiles (name TEXT, endpoint TEXT, model TEXT, protocol TEXT, credential_id TEXT,',
        " enabled INTEGER, health_state TEXT NOT NULL DEFAULT 'closed', priority INTEGER, updated_at INTEGER);",
        "INSERT INTO model_profiles VALUES ('Azure Pool', 'https://pool-azure.invalid/openai/v1/', 'azure-model',",
        " 'chat-completions', 'cred-azure', 1, 'closed', 400, 1);",
        "INSERT INTO model_profiles VALUES ('OpenRouter Pool', 'https://pool-openrouter.invalid/api/v1', 'or/model',",
        " 'responses', 'cred-or', 1, 'closed', 200, 1);",
        "INSERT INTO model_profiles VALUES ('Open Pool', 'https://pool-open.invalid/v1', 'tripped', 'responses',",
        " 'cred-open', 1, 'open', 450, 1);",
        "INSERT INTO model_profiles VALUES ('Off Pool', 'https://pool-off.invalid/v1', 'off', 'responses',",
        " 'cred-open', 0, 'closed', 500, 1);",
      ].join('')
      assert.equal(spawnSync('sqlite3', [join(dataDir, 'kovo.sqlite'), sql]).status, 0)
      const run = (args: string) =>
        spawnSync(
          'bash',
          [
            '-c',
            `set -euo pipefail; source "$1"; ${args}; discover_key_file; ${PRINT_IDENTITY}`,
            'h',
            join(ROOT, 'scripts', 'release-smoke-vm.sh'),
          ],
          {
            encoding: 'utf8',
            env: {
              PATH: process.env.PATH ?? '/usr/bin:/bin',
              HOME: dataDir,
              KOVO_DATA_DIR: dataDir,
            },
          },
        )
      const auto = run('true')
      assert.equal(auto.status, 0, auto.stderr)
      assert.equal(
        auto.stdout.trim(),
        `Azure Pool|https://pool-azure.invalid/openai/v1|azure-model|chat-completions|${join(dataDir, 'credentials', 'cred-azure')}`,
      )
      assert.doesNotMatch(auto.stdout + auto.stderr, /redacted-test-value/)
      const byModel = run('MODEL_OVERRIDE=or/model')
      assert.equal(byModel.status, 0, byModel.stderr)
      assert.match(
        byModel.stdout,
        /^OpenRouter Pool\|https:\/\/pool-openrouter\.invalid\/api\/v1\|or\/model\|responses\|/,
      )
      const explicit = run(`KEY_FILE=${join(dataDir, 'credentials', 'cred-or')}`)
      assert.equal(explicit.status, 0, explicit.stderr)
      assert.match(
        explicit.stdout,
        /^OpenRouter DeepSeek V4\.1 Flash\|https:\/\/openrouter\.ai\/api\/v1\|/,
        '--key-file keeps the default identity',
      )
    },
  )
})
