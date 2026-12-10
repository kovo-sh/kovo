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
  LlmProfileHttpError,
} from '../src/server/app/kovo-scan-runtime-llm-pool.ts'
import {
  buildResponsesInput,
  buildResponsesPayload,
} from '../src/server/app/kovo-scan-runtime-llm-wire.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { LlmUpstreamHttpError } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  privateModelProfiles,
  saveModelProfile,
  selectProfilePool,
  setModelProfileEnabled,
} from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'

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

/** Bounded run horizon: a stalled engine loop aborts in seconds instead of hanging the file-level timeout. */
const RUN_DEADLINE_MS = 20_000
const boundedRun = (signal?: AbortSignal) => {
  const deadline = AbortSignal.timeout(RUN_DEADLINE_MS)
  return { signal: signal ? AbortSignal.any([signal, deadline]) : deadline }
}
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

describe('createFailoverLlmPort concurrent demotion + transient cooldown', () => {
  const req = { messages: [{ role: 'user' as const, content: 'hi' }] }

  /** Four-profile pool on a fake clock; `down` profiles throw the given error from their client. */
  function clockedPool(down: Map<string, () => Error>) {
    let clock = 1_000_000
    const hits: string[] = []
    const create = (config: RuntimeLlmProfileConfig): RuntimeLlmPort => ({
      model: config.model,
      calls: () => 0,
      spendUsd: () => 0,
      async complete() {
        hits.push(config.model)
        await new Promise(r => setTimeout(r, 1))
        const fail = down.get(config.model)
        if (fail) throw fail()
        return okResponse(config.model)
      },
    })
    const hops: number[] = []
    const port = createFailoverLlmPort(['a', 'b', 'c', 'd'].map(fakeConfig), create, {
      nowMs: () => clock,
      onFailover: (_s, next) => hops.push(next),
    })
    return { port, hits, hops, advance: (ms: number) => (clock += ms) }
  }

  test('8 concurrent 429s on profile 0 advance the primary by exactly one, then 0 recovers', async () => {
    const down = new Map([['a', () => new LlmUpstreamHttpError(429, 'HTTP 429')]])
    const pool = clockedPool(down)
    const outs = await Promise.all(Array.from({ length: 8 }, () => pool.port.complete(req)))
    assert.deepEqual(new Set(outs.map(o => o.model)), new Set(['b']), 'every caller lands on b')
    assert.deepEqual(new Set(pool.hops), new Set([1]), 'no caller ever skips to c / d')
    assert.equal(pool.port.model, 'b', 'concurrent back-to-back 429s demote a (cooldown only)')
    assert.ok(!pool.hits.includes('c') && !pool.hits.includes('d'))
    down.delete('a')
    pool.hits.length = 0
    assert.equal((await pool.port.complete(req)).model, 'b', 'a is still cooling down')
    assert.deepEqual(pool.hits, ['b'], 'a cooling profile is skipped, not re-probed')
    pool.advance(30_000)
    assert.equal(pool.port.model, 'a', 'the cooldown elapsed: the primary recovers to a')
    assert.equal((await pool.port.complete(req)).model, 'a')
  })

  test('a provider Retry-After longer than the default cooldown is honored', async () => {
    const down = new Map([['a', () => new LlmProfileHttpError(503, 'HTTP 503', 120_000)]])
    const pool = clockedPool(down)
    await Promise.all([pool.port.complete(req), pool.port.complete(req)])
    down.delete('a')
    pool.advance(60_000)
    assert.equal(pool.port.model, 'b', 'still inside the provider Retry-After window')
    pool.advance(60_000)
    assert.equal((await pool.port.complete(req)).model, 'a')
  })

  test('HTTP 402 stays a run-wide demotion even after the transient cooldown window', async () => {
    const down = new Map([['a', () => new LlmUpstreamHttpError(402, 'HTTP 402')]])
    const pool = clockedPool(down)
    await Promise.all(Array.from({ length: 4 }, () => pool.port.complete(req)))
    down.delete('a')
    pool.advance(3_600_000)
    assert.equal(pool.port.model, 'b')
    assert.equal((await pool.port.complete(req)).model, 'b')
  })

  test('a cooling-down profile is skipped mid-walk; a fully cooling pool still probes and propagates', async () => {
    const down = new Map([
      ['a', () => new LlmUpstreamHttpError(429, 'HTTP 429')],
      ['b', () => new LlmUpstreamHttpError(429, 'HTTP 429')],
    ])
    const pool = clockedPool(down)
    await Promise.all([pool.port.complete(req), pool.port.complete(req)])
    assert.equal(pool.port.model, 'c', 'both a and b are cooling')
    for (const m of ['c', 'd']) down.set(m, () => new LlmUpstreamHttpError(429, 'HTTP 429'))
    await Promise.allSettled([pool.port.complete(req), pool.port.complete(req)])
    pool.hits.length = 0
    await assert.rejects(
      pool.port.complete(req),
      (e: unknown) => e instanceof LlmUpstreamHttpError && e.status === 429,
    )
    assert.equal(
      pool.hits.length,
      1,
      'with every profile cooling, one probe then the error propagates',
    )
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
  after(async () => {
    server.closeAllConnections()
    await new Promise<void>(done => server.close(() => done()))
  })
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

describe('upstream HTTP error diagnostics (profile + sanitized error code)', () => {
  const req = { messages: [{ role: 'user' as const, content: 'hi' }] }
  const KEY = 'sk-diagnostic-secret-key-0123456789'

  for (const [status, type, code] of [
    [403, 'permission_error', 'plan_ended'],
    [402, 'billing_error', 'insufficient_quota'],
    [429, 'rate_limit_error', 'rate_limit_exceeded'],
  ] as const) {
    test(`HTTP ${status} surfaces the profile name and ${type}/${code} without leaking secrets`, async () => {
      const upstream = await loopbackLlm((_body, res) =>
        sendJson(res, status, {
          error: {
            type,
            code,
            message: `prompt echo hi; key ${KEY}; Authorization: Bearer ${KEY}`,
          },
        }),
      )
      const rt = createKovoScanRuntime({
        target: 'http://127.0.0.1:9',
        llmConfig: {
          ...baseProfile,
          name: 'Primary Diagnostics',
          endpoint: upstream.endpoint,
          model: 'diag-model',
          apiKey: KEY,
        },
        llmFetchImpl: realFetch,
        llmSleepMs: async () => {},
      })
      try {
        await assert.rejects(rt.llm!.complete(req), (e: unknown) => {
          assert.ok(e instanceof LlmUpstreamHttpError)
          assert.equal(e.status, status)
          assert.match(
            e.message,
            new RegExp(`^LLM upstream Primary Diagnostics .*HTTP ${status} \\(${type}/${code}\\)$`),
          )
          assert.doesNotMatch(e.message, /sk-|Bearer|prompt echo|diagnostic-secret/)
          return true
        })
      } finally {
        rt.dispose()
      }
    })
  }

  test('a code echoing the key or free text is dropped; no name falls back to the model id', async () => {
    const upstream = await loopbackLlm((_body, res) =>
      sendJson(res, 403, { error: { type: 'bad key here', code: KEY } }),
    )
    const rt = createKovoScanRuntime({
      target: 'http://127.0.0.1:9',
      llmConfig: { ...baseProfile, endpoint: upstream.endpoint, model: 'diag-model', apiKey: KEY },
      llmFetchImpl: realFetch,
    })
    try {
      await assert.rejects(rt.llm!.complete(req), (e: unknown) => {
        assert.ok(e instanceof LlmUpstreamHttpError)
        assert.equal(e.message, 'LLM upstream diag-model rejected request with HTTP 403')
        return true
      })
    } finally {
      rt.dispose()
    }
  })
})

describe('coding-swarm Root isolates single sub-worker upstream LLM outages', () => {
  const TARGET = 'http://app.test'
  const AREAS = ['svc/api', 'svc/web', 'svc/jobs']
  const call = (name: string, args: unknown, i: number) => ({
    id: `c${i}`,
    type: 'function' as const,
    function: { name, arguments: JSON.stringify(args) },
  })
  const done = (): SwarmLlmResponse => ({
    text: 'done',
    toolCalls: [],
    finishReason: 'stop',
    usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
    model: 'mock',
  })

  /**
   * A scripted Universal Root Agent spawns one `verify` sub-worker per area, waits until every child settled, then
   * calls finish_scan (repeated: the first call on `proves_run === 0` gets one raw-fact reflection). `fail(id, area)`
   * picks the conversation that throws (`area` is `null` for the Root itself).
   */
  function swarmRuntime(fail: (area: string | null) => Error | null) {
    const counters = new Map<string, number>()
    let settled = 0
    const llm: SwarmLlmPort = {
      model: 'mock',
      calls: () => 0,
      spendUsd: () => 0,
      async complete(r) {
        if (r.conversation?.id === 'coordinator') {
          const rootErr = fail(null)
          if (rootErr) throw rootErr
          const tools =
            r.conversation.turn === 0
              ? AREAS.map((area, i) =>
                  call('spawn_worker', { mode: 'verify', area, brief: 'reads' }, i),
                )
              : settled < AREAS.length
                ? [call('wait_for_workers', { waitSec: 0.05 }, 0)]
                : [call('finish_scan', { disposition: 'inconclusive', summary: 'done' }, 0)]
          return { ...done(), text: '', toolCalls: tools, finishReason: 'tool_calls' }
        }
        const brief = r.messages.find(m => m.content?.includes('[root brief for '))?.content ?? ''
        const err = fail(/, area (\S+)\]/.exec(brief)?.[1] ?? '?')
        settled += 1
        if (err) throw err
        return done()
      },
    }
    let sends = 0
    const rt: MinimalSwarmRuntime = {
      allowedOrigins: [TARGET],
      llm,
      personas: [
        { id: 'alice', authenticated: true, tenant: null, role: null },
        { id: 'anonymous', authenticated: false, tenant: null, role: null },
      ],
      broker: {
        send: async () => ({
          status: 200,
          headers: { 'x-kovo-exchange-id': `ex-${++sends}` },
          body: '{}',
        }),
        factLogCount: () => sends,
      },
      kernel: testKernelPort({
        prove: async i => ({
          confirmed: false,
          oracle: i.oracle,
          reasonCode: 'insufficient_evidence',
        }),
        listOracles: () => ['bola'],
      }),
      vault: { listTemplates: () => [], roleDenialCount: () => 0 },
      browser: { navigate: async () => ({ status: 200 }) },
      repo: {
        rootDir: '/repo',
        readSlice: async () => '',
        listFiles: async () => ['svc/api/a.ts', 'svc/web/b.ts', 'svc/jobs/c.ts'],
      },
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: {
        recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
        spendUsd: () => 0,
        elapsedSec: () => 1,
      },
      surface: { read: () => null },
    }
    return { rt, counters }
  }
  const c = (m: Map<string, number>, k: string) => m.get(`coding_swarm.${k}`)
  /** Root + three operator-pinned sub-worker lanes (`max_children === 3`). */
  const run = (rt: MinimalSwarmRuntime) =>
    withEnv({ KOVO_WORKER_CONCURRENCY: String(AREAS.length + 1) }, () =>
      codingSwarmEngine.run(rt, { target: TARGET, budgetUsd: 1, ...boundedRun() }),
    )

  test('one worker hitting a pool-exhausted 429 is retired alone; the run degrades, not fails', async () => {
    const f = swarmRuntime(area =>
      area?.endsWith('svc/web') ? new LlmUpstreamHttpError(429, 'HTTP 429') : null,
    )
    await run(f.rt)
    assert.equal(c(f.counters, 'worker.started'), 3, 'one Root-spawned sub-worker per area')
    assert.equal(c(f.counters, 'llm.failure.isolated'), 1)
    assert.equal(c(f.counters, 'worker.failed_isolated.http_429'), 1)
    assert.equal(c(f.counters, 'worker.stop.failed_isolated'), 1)
    assert.equal(c(f.counters, 'stop.finished'), 1)
    assert.equal(c(f.counters, 'stop.worker_failed'), undefined)
  })

  test('a total upstream outage (the Root itself) and a non-failover HTTP 400 still fail the run closed', async () => {
    const outage = swarmRuntime(() => new LlmUpstreamHttpError(503, 'HTTP 503'))
    await assert.rejects(
      run(outage.rt),
      (e: unknown) =>
        e instanceof AggregateError &&
        e.errors.length === 1 &&
        e.errors[0] instanceof LlmUpstreamHttpError,
    )
    assert.equal(c(outage.counters, 'stop.root_failed'), 1)
    assert.equal(c(outage.counters, 'worker.started'), undefined, 'no sub-worker before the Root')
    const rejected = swarmRuntime(area =>
      area?.endsWith('svc/web') ? new LlmUpstreamHttpError(400, 'HTTP 400') : null,
    )
    await assert.rejects(run(rejected.rt), AggregateError)
    assert.equal(c(rejected.counters, 'llm.failure.isolated'), undefined)
    assert.equal(c(rejected.counters, 'stop.worker_failed'), 1)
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

describe('Responses API input interleaves function_call / function_call_output pairs', () => {
  const call = (id: string, name: string) => ({
    id,
    type: 'function' as const,
    function: { name, arguments: '{}' },
  })
  const result = (id: string, content: string) => ({
    role: 'tool' as const,
    content,
    tool_call_id: id,
  })
  const shape = (items: Record<string, unknown>[]) =>
    items.map(i => (i.type ? `${String(i.type)}:${String(i.call_id)}` : `${String(i.role)}`))

  test('3-call turn serializes as [fc1, out1, fc2, out2, fc3, out3] with preamble first', () => {
    const payload = buildResponsesPayload(
      { ...baseProfile, endpoint: AZURE_ENDPOINT, model: 'm', apiKey: 'k' },
      {
        messages: [
          { role: 'system', content: 'sys' },
          { role: 'user', content: 'go' },
          {
            role: 'assistant',
            content: 'plan',
            tool_calls: [call('c1', 'a'), call('c2', 'b'), call('c3', 'c')],
          },
          // Results arrive out of call order; pairing is by call_id, not position.
          result('c2', 'r2'),
          result('c1', 'r1'),
          result('c3', 'r3'),
          { role: 'user', content: 'next' },
        ],
      },
    )
    const input = payload.input as Record<string, unknown>[]
    assert.deepEqual(shape(input), [
      'system',
      'user',
      'assistant',
      'function_call:c1',
      'function_call_output:c1',
      'function_call:c2',
      'function_call_output:c2',
      'function_call:c3',
      'function_call_output:c3',
      'user',
    ])
    assert.deepEqual(
      input.filter(i => i.type === 'function_call_output').map(i => i.output),
      ['r1', 'r2', 'r3'],
    )
    assert.equal(input[2]!.content, 'plan')
  })

  test('single-call turn is unchanged; orphans and unanswered calls are never dropped', () => {
    assert.deepEqual(
      shape(
        buildResponsesInput([
          { role: 'assistant', content: null, tool_calls: [call('s1', 'a')] },
          result('s1', 'ok'),
        ]),
      ),
      ['function_call:s1', 'function_call_output:s1'],
    )
    assert.deepEqual(
      shape(
        buildResponsesInput([
          result('pre', 'orphan-before'),
          { role: 'assistant', content: '', tool_calls: [call('x1', 'a'), call('x2', 'b')] },
          result('zz', 'orphan'),
          result('x2', 'r2'),
          { role: 'user', content: 'u' },
          result('late', 'orphan-after'),
        ]),
      ),
      [
        'function_call_output:pre',
        'function_call:x1',
        'function_call:x2',
        'function_call_output:x2',
        'function_call_output:zz',
        'user',
        'function_call_output:late',
      ],
    )
  })
})
