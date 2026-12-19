/**
 * One profile's hard (auth / quota) failure is isolated to THAT profile, never promoted to a pool / run outage
 * (Rung-1 loopback, < 5s, no Docker / live LLM).
 *
 * Forensic class: a 4-profile pool (Azure 400 -> OpenScale 350 -> Morph 300 -> OpenRouter 200) where Morph returned
 * HTTP 402 while Azure / OpenScale sat in a short transient cooldown ended the run `provider_outage:quota`:
 *   - `providerPool` marked the whole round hard on ANY 402 and skipped the sibling-cooldown wait;
 *   - the v9 turn driver typed an exhausted turn from its LAST hop, so a 402 on the final hop read as whole-pool quota;
 *   - neither routed around the quota-dead profile on later calls.
 * All-hard pools (single profile or every profile 402) still fail fast as `quota`.
 */
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'

import { classifySwarmRunFailure } from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  ProviderFailureError,
  QuotaExhaustedError,
} from '../src/server/runtime/llm/provider-core-errors.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import { createMockResponsesServer } from './sim/mock-provider.ts'
import { withEnv } from './helpers/with-env.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-pool-hard-failure-isolation-'))
const env = withEnv({
  KOVO_DATA_DIR: dataDir,
  KOVO_OFFLINE: undefined,
  KOVO_ALLOW_LOCAL_LAB: '1',
  KOVO_ALLOW_LOCAL_MODEL: '1',
})
after(() => {
  env[Symbol.dispose]()
  rmSync(dataDir, { recursive: true, force: true })
})

function makeProfile(
  label: string,
  endpoint: string,
  priority: number,
  overrides: Partial<ResolvedModelProfile> = {},
): ResolvedModelProfile {
  const id = `hardiso-${label}-${randomUUID().slice(0, 8)}`
  return {
    id,
    name: id,
    endpoint,
    model: `${label}-model`,
    protocol: 'responses',
    key: `sk-${label}-${randomUUID().replace(/-/g, '')}`,
    enabled: true,
    priority,
    contextWindow: 128_000,
    maxTokens: 2_048,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
    ...overrides,
  }
}

/** A persisted transient breaker cooldown expiring `ms` from now. */
const coolingFor = (ms: number): Partial<ResolvedModelProfile> => ({
  healthState: 'open',
  cooldownUntil: Date.now() + ms,
})

/** `ok` = 200 text stream; `stall` = no response until the attempt aborts; else an HTTP error status. */
type Reply = 'ok' | 'stall' | number

function okSse(text: string): string {
  const msg = { type: 'message', id: 'msg_h', role: 'assistant' }
  const events: Record<string, unknown>[] = [
    { type: 'response.created', response: { id: 'resp_h', status: 'in_progress' } },
    {
      type: 'response.output_item.added',
      output_index: 0,
      item: { ...msg, content: [], status: 'in_progress' },
    },
    { type: 'response.output_text.delta', output_index: 0, delta: text },
    {
      type: 'response.completed',
      response: {
        id: 'resp_h',
        status: 'completed',
        output: [{ ...msg, status: 'completed', content: [{ type: 'output_text', text }] }],
        usage: { input_tokens: 10, output_tokens: 2 },
      },
    },
  ]
  return events.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('')
}

/** One loopback upstream; `/p/<label>/v1/...` consumes `plan[label]` (then `fallback[label]`, else `ok`). */
async function upstream(
  t: TestContext,
  plan: Record<string, Reply[]>,
  fallback: Record<string, Reply> = {},
) {
  const hits: string[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const label = /^\/p\/([^/]+)\//.exec(req.url ?? '')?.[1] ?? 'unknown'
    hits.push(label)
    req.resume()
    const reply = plan[label]?.shift() ?? fallback[label] ?? 'ok'
    if (reply === 'stall') return // never answers: the attempt's first-event timer aborts it
    if (reply === 'ok') {
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.end(okSse(`from-${label}`))
      return
    }
    res.writeHead(reply, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: { message: `scripted status ${reply}` } }))
  })
  return { hits, endpoint: (label: string) => `${listener.origin}/p/${label}/v1` }
}

function poolTurn(profiles: readonly ResolvedModelProfile[]) {
  const { models, model } = providerPool(profiles, 'provider-pool-hard-failure-isolation', {
    timeouts: { kind: 'explicit', firstEventMs: 150, idleMs: 2_000, totalMs: 4_000 },
    maxTransportRetries: 0,
    transportRetryBaseMs: 1,
  })
  return async () => {
    const stream = models.stream(model, {
      systemPrompt: 'Hard failure isolation behavioral test.',
      messages: [{ role: 'user', content: 'hello', timestamp: Date.now() }],
      tools: [],
    })
    for await (const _ev of stream) {
      /* drain */
    }
    return stream.result()
  }
}

const servedText = (res: { content: readonly { type: string; text?: string }[] }): string =>
  res.content.map(part => (part.type === 'text' ? (part.text ?? '') : '')).join('')

describe('providerPool isolates a single profile quota / auth failure', () => {
  test('one 402 never suppresses the sibling cooldown wait; the quota-dead profile is routed around', async t => {
    const up = await upstream(t, { azure: ['ok', 503], openrouter: ['stall'] }, { morph: 402 })
    const azure = makeProfile('azure', up.endpoint('azure'), 400, coolingFor(400))
    const openscale = makeProfile('openscale', up.endpoint('openscale'), 350, coolingFor(3_000))
    const morph = makeProfile('morph', up.endpoint('morph'), 300)
    const openrouter = makeProfile('openrouter', up.endpoint('openrouter'), 200)
    const turn = poolTurn([azure, openscale, morph, openrouter])

    const res = await turn()
    assert.equal(res.stopReason, 'stop')
    assert.equal(
      servedText(res),
      'from-azure',
      'waited for the cooling sibling instead of failing quota',
    )
    assert.deepEqual(up.hits, ['morph', 'openrouter', 'azure'])

    // Next call: Azure 503s; the walk skips quota-dead Morph and serves from OpenRouter.
    up.hits.length = 0
    const second = await turn()
    assert.equal(servedText(second), 'from-openrouter')
    assert.ok(!up.hits.includes('morph'), `Morph is never retried (${up.hits.join(',')})`)
  })

  test('a mixed exhausted pool (one 402, two stalls) surfaces the transient failure, not quota', async t => {
    const up = await upstream(t, { s1: ['stall'], s2: ['stall'] }, { quota: 402 })
    const turn = poolTurn([
      makeProfile('s1', up.endpoint('s1'), 400),
      makeProfile('s2', up.endpoint('s2'), 350),
      makeProfile('quota', up.endpoint('quota'), 300),
    ])
    await assert.rejects(turn(), (err: unknown) => {
      assert.ok(err instanceof ProviderFailureError, String(err))
      assert.notEqual(err.kind, 'quota')
      assert.equal(err.hard, false)
      return true
    })
    assert.deepEqual(up.hits, ['s1', 's2', 'quota'])
  })

  for (const size of [1, 4]) {
    test(`an all-quota pool of ${size} fails fast as quota (no cooldown wait)`, async t => {
      const labels = Array.from({ length: size }, (_, i) => `q${i}`)
      const up = await upstream(t, {}, Object.fromEntries(labels.map(l => [l, 402])))
      const turn = poolTurn(labels.map((l, i) => makeProfile(l, up.endpoint(l), 400 - i)))
      const started = Date.now()
      await assert.rejects(turn(), (err: unknown) => {
        assert.ok(err instanceof ProviderFailureError, String(err))
        assert.equal(err.kind, 'quota')
        assert.equal(err.hard, true)
        return true
      })
      checkPerfBudget({
        file: import.meta.filename,
        name: 'all-hard-pool-no-cooldown-wait',
        ms: Date.now() - started,
        budgetMs: 1_000,
      })
      assert.equal(new Set(up.hits).size, size, 'every profile walked')
    })
  }
})

/** A fresh `branch` per turn keeps the session unpinned, so routing order alone decides the first hop. */
const turnReq = (turn: number, branch = 'b_hardiso'): Option7TurnRequest =>
  ({
    asset: { assetId: 'asset_hardiso', title: 'asset_hardiso', score: 50, routes: [] } as never,
    branchId: branch,
    turn,
    toolNames: ['bash'],
    messages: [
      { role: 'system', content: 'Verify.' },
      { role: 'user', content: 'Go.' },
    ],
  }) as Option7TurnRequest

function driverFor(t: TestContext, pool: readonly ResolvedModelProfile[]) {
  const runId = `run-hardiso-${randomUUID()}`
  t.after(() => runAllRunDisposers(runId))
  return createV9TurnDriver({
    storage: { event: () => undefined, recordLlmSpend: () => undefined } as never,
    signal: new AbortController().signal,
    run: { id: runId, projectId: 'p-hardiso', budgetUsd: 5, candidates: [], approved: [] } as never,
    pool,
    secrets: [],
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: testRunHorizon(Date.now() + 30_000),
    turnTimeouts: { firstEventTimeoutMs: 300, idleTimeoutMs: 1_000, totalTimeoutMs: 2_000 },
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
}

const driverError = (p: Promise<unknown>): Promise<unknown> =>
  p.then(
    () => null,
    e => e as unknown,
  )

describe('v9 turn driver isolates a single profile quota failure', () => {
  test('a 402 on the last hop of a mixed exhausted turn is not a quota outage (turn or run)', async t => {
    const up = await upstream(t, {}, { s1: 'stall', s2: 'stall', morph: 402 })
    const driver = driverFor(t, [
      makeProfile('s1', up.endpoint('s1'), 400),
      makeProfile('s2', up.endpoint('s2'), 350),
      makeProfile('morph', up.endpoint('morph'), 300),
    ])
    const err = await driverError(driver(turnReq(1)))
    assert.ok(err instanceof ProviderFailureError, `typed failure, got ${String(err)}`)
    assert.deepEqual(up.hits, ['s1', 's2', 'morph'], 'the 402 profile was the last hop')
    assert.notEqual(err.kind, 'quota')
    assert.equal(err.hard, false)
    const settlement = classifySwarmRunFailure([err], { provesRun: 0, confirmed: 0 })
    assert.equal(settlement.kind, 'provider_outage_no_progress')
    assert.notEqual(
      settlement.kind === 'provider_outage_no_progress' && settlement.providerFailureKind,
      'quota',
    )
  })

  test('the quota-dead profile is routed around on later turns while a healthy sibling serves', async t => {
    const up = await upstream(t, {}, { morph: 402 })
    const healthy = await createMockResponsesServer({
      strategy: () => ({
        kind: 'tool_calls',
        calls: [{ name: 'complete', arguments: { summary: 'ok' } }],
      }),
    })
    t.after(() => healthy.close())
    const driver = driverFor(t, [
      makeProfile('morph', up.endpoint('morph'), 400),
      makeProfile('healthy', healthy.baseUrl, 300),
    ])
    for (const turn of [1, 2, 3]) await driver(turnReq(turn, `b_fresh_${turn}`))
    assert.deepEqual(up.hits, ['morph'], 'Morph is hit once, then excluded for the run')
  })

  test('an all-quota driver pool still fails fast as quota', async t => {
    const up = await upstream(t, {}, { q0: 402, q1: 402 })
    const driver = driverFor(t, [
      makeProfile('q0', up.endpoint('q0'), 400),
      makeProfile('q1', up.endpoint('q1'), 300),
    ])
    const started = Date.now()
    const err = await driverError(driver(turnReq(1)))
    assert.ok(err instanceof ProviderFailureError, String(err))
    assert.equal(err.kind, 'quota')
    assert.equal(err.hard, true)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'all-quota-pool-no-wait',
      ms: Date.now() - started,
      budgetMs: 1_500,
    })
  })
})

describe('run settlement names a soft outage over a hard one', () => {
  test('mixed session failures (quota + stall) settle as the stall, all-quota as quota', () => {
    const none = { provesRun: 0, confirmed: 0 }
    const quota = new QuotaExhaustedError('quota')
    const stall = new ProviderFailureError('stall', { kind: 'stall' })
    const mixed = classifySwarmRunFailure([quota, stall], none)
    assert.equal(mixed.kind === 'provider_outage_no_progress' && mixed.providerFailureKind, 'stall')
    const allQuota = classifySwarmRunFailure([quota, quota], none)
    assert.deepEqual(allQuota, {
      kind: 'provider_outage_no_progress',
      providerFailureKind: 'quota',
      status: 402,
      failedSessions: 2,
    })
  })
})
