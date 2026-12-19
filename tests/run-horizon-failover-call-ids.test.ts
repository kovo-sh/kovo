/**
 * Run horizon, failover call ids, horizon-bounded single-profile retry and grouped-replay telemetry (`< 5s`, real
 * `createV9TurnDriver` over 127.0.0.1 `responses` providers):
 *   1. provider-stall credit advances the run's ONE `StallCreditedRunTimeHorizon`, and the run-limit checks
 *      `live-adapters.ts` binds (`checkRunLimit(..., horizon.deadlineMs)`) read the same extended deadline;
 *   2. a same-provider replay keeps `call_abc|fc_0192-hyphen` VERBATIM (KV prefix intact, 0 sanitized ids);
 *   3. a cross-provider failover replays portable `[A-Za-z0-9_]{1,40}` call / result ids (counted);
 *   4. a lone-profile pool re-sends transient failures past attempt 2 with the shared backoff until the horizon
 *      or the abort signal ends it (no hardcoded 2-attempt ceiling);
 *   5. `provider.ts` counts `llm.grouped_tool_replay.interleaved` whenever a grouped tool replay is interleaved.
 */
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, test } from 'node:test'
import { buildSseFrames } from '../scripts/lib/synth-llm/wire.ts'
import type { ContextMessage, Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { checkRunLimit } from '../src/server/engine/live-egress.ts'
import {
  createServedCallOrigins,
  portableCallId,
  TOOL_CALL_ID_FAILOVER_SANITIZED_COUNTER,
  toV9PiMessages,
  type TurnWireOrigin,
} from '../src/server/engine/live-turn-call-ids.ts'
import {
  createV9TurnDriver,
  readTurnLlmCounters,
  type V9TurnDriverMetrics,
} from '../src/server/engine/live-turn-driver.ts'
import { PROVIDER_STALL_CREDIT_COUNTER } from '../src/server/engine/provider-stall-credit.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { GROUPED_TOOL_REPLAY_INTERLEAVED_COUNTER } from '../src/server/runtime/llm/provider.ts'
import { LLM_COUNTERS } from '../src/server/core/ports/llm-telemetry.ts'
import type { StallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import { withEnv } from './helpers/with-env.ts'

const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1', KOVO_OFFLINE: undefined })
const closers: Array<() => Promise<void>> = []
const runIds: string[] = []
after(async () => {
  for (const id of runIds) runAllRunDisposers(id)
  for (const close of closers) await close()
  env[Symbol.dispose]()
})

type Reply = { readonly status: number } | { readonly sse: string }
type RequestBody = { readonly input?: ReadonlyArray<Record<string, unknown>> }

const USAGE = { input: 10, output: 2, cached: 0 }
const textReply = (text: string): Reply => ({
  sse: buildSseFrames({
    responseId: `r_${randomUUID().slice(0, 8)}`,
    model: 'm',
    text,
    calls: [],
    usage: USAGE,
  }).join(''),
})
const callReply = (calls: ReadonlyArray<{ callId: string; itemId: string }>): Reply => ({
  sse: buildSseFrames({
    responseId: `r_${randomUUID().slice(0, 8)}`,
    model: 'm',
    text: '',
    calls: calls.map(c => ({ ...c, name: 'bash', argumentsJson: '{"command":"ls"}' })),
    usage: USAGE,
  }).join(''),
})

/** A loopback `responses` provider answering each request with `reply(n)` (n = 0-based arrival) and keeping bodies. */
async function provider(reply: (n: number) => Reply) {
  const bodies: RequestBody[] = []
  const arrivals: number[] = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      arrivals.push(Date.now())
      bodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')) as RequestBody)
      const r = reply(bodies.length - 1)
      if ('status' in r) {
        res.writeHead(r.status, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ error: { message: `upstream ${r.status}` } }))
        return
      }
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.end(r.sse)
    })
  })
  closers.push(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return {
    baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1`,
    bodies,
    arrivals,
  }
}

function profile(id: string, endpoint: string, priority: number): ResolvedModelProfile {
  return {
    id,
    name: id,
    endpoint,
    model: 'shared-model',
    protocol: 'responses',
    key: `sk-${id}-${randomUUID().replace(/-/g, '')}`,
    enabled: true,
    priority,
    contextWindow: 128_000,
    maxTokens: 2048,
    thinkingLevel: 'off',
    roleAffinity: 'any',
    inputCostPerMtok: 0,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 0,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

function driverOver(
  pool: readonly ResolvedModelProfile[],
  opts: { horizon?: StallCreditedRunTimeHorizon; signal?: AbortSignal } = {},
) {
  const runId = `run-horizon-ids-${randomUUID()}`
  runIds.push(runId)
  const metrics: V9TurnDriverMetrics = { costUsd: 0, tokens: 0, terminationReason: 'completed' }
  const horizon = opts.horizon ?? testRunHorizon(Date.now() + 30_000)
  const driver = createV9TurnDriver({
    storage: { event: () => undefined, recordLlmSpend: () => undefined } as never,
    signal: opts.signal ?? new AbortController().signal,
    run: { id: runId, projectId: 'p', budgetUsd: 5, candidates: [], approved: [] } as never,
    pool,
    secrets: [],
    metrics,
    horizon,
    turnTimeouts: { firstEventTimeoutMs: 2_000, idleTimeoutMs: 2_000, totalTimeoutMs: 3_000 },
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
  return { driver, metrics, horizon }
}

const turn = (n: number, messages: readonly ContextMessage[]): Option7TurnRequest =>
  ({
    asset: {
      assetId: 'asset_a',
      title: 'asset_a',
      score: 50,
      routes: [],
      invariants: [],
      signals: [],
    } as never,
    branchId: 'b1',
    turn: n,
    toolNames: ['bash'],
    messages,
  }) as Option7TurnRequest

const HEAD: readonly ContextMessage[] = [
  { role: 'system', content: 'Verify the contract.' },
  { role: 'user', content: 'Go.' },
]
/** The history after a served turn: the grouped assistant turn plus one result per call id. */
const replayOf = (callIds: readonly string[]): ContextMessage[] => [
  ...HEAD,
  {
    role: 'assistant',
    content: JSON.stringify({
      toolCalls: callIds.map(id => ({ id, tool: 'bash', arguments: { command: 'ls' } })),
    }),
  },
  ...callIds.map((id, i): ContextMessage => ({ role: 'tool', name: id, content: `out ${i}` })),
]
const itemsOf = (body: RequestBody | undefined, type: string) =>
  (body?.input ?? []).filter(i => i.type === type)
const RAW_ID = 'call_abc|fc_0192-hyphen'
const PORTABLE = /^[A-Za-z0-9_]{1,40}$/

describe('stall-credited RunTimeHorizon', () => {
  test('a +240s provider stall credit advances deadlineMs and the live-adapters run-limit checks identically', () => {
    const t0 = Date.now()
    const horizon = testRunHorizon(t0 - 1_000, 3_600_000) // base deadline already lapsed
    const host = {
      signal: new AbortController().signal,
      storage: { checkBudgetExceeded: () => false },
    } as never
    const fresh = () => ({ terminationReason: 'completed' }) as never
    assert.equal(checkRunLimit(host, 'r', fresh(), horizon.deadlineMs), 'timed_out')
    const grant = horizon.creditStall({
      failureKind: 'stall_timeout',
      status: null,
      startedAtMs: t0,
      endedAtMs: t0 + 240_000,
    })
    assert.equal(grant?.creditedMs, 240_000)
    assert.equal(horizon.deadlineMs, t0 - 1_000 + 240_000)
    assert.ok(horizon.remainingMs() > 230_000)
    assert.equal(
      checkRunLimit(host, 'r', fresh(), horizon.deadlineMs),
      null,
      'the run-limit check honors the credit',
    )
    assert.equal(
      horizon.creditStall({ failureKind: 'auth', status: 401, startedAtMs: t0, endedAtMs: t0 + 9 }),
      null,
    )
  })

  test('the turn driver credits a discarded 5xx hop onto the SAME horizon the run-limit checks read', async () => {
    const down = await provider(() => ({ status: 503 }))
    const up = await provider(() => textReply('served'))
    const horizon = testRunHorizon(Date.now() + 30_000)
    const base = horizon.deadlineMs
    const { driver } = driverOver(
      [profile('down', down.baseUrl, 200), profile('up', up.baseUrl, 100)],
      { horizon },
    )
    const actions = await driver(turn(1, HEAD))
    assert.equal((actions[0] as { summary?: unknown }).summary, 'served')
    const credited = readTurnLlmCounters(actions)?.[PROVIDER_STALL_CREDIT_COUNTER] ?? 0
    assert.ok(credited > 0, 'the discarded 503 hop was credited')
    assert.equal(horizon.deadlineMs, base + credited)
  })
})

describe('failover-only tool-call id sanitizer', () => {
  test('a same-provider replay keeps call_abc|fc_0192-hyphen verbatim (0 sanitized ids)', async () => {
    const a = await provider(n =>
      n === 0 ? callReply([{ callId: 'call_abc', itemId: 'fc_0192-hyphen' }]) : textReply('done'),
    )
    const { driver } = driverOver([profile('a', a.baseUrl, 100)])
    const first = await driver(turn(1, HEAD))
    assert.equal((first[0] as { callId?: unknown }).callId, RAW_ID)
    const second = await driver(turn(2, replayOf([RAW_ID])))
    assert.equal((second[0] as { summary?: unknown }).summary, 'done')
    const [call] = itemsOf(a.bodies[1], 'function_call')
    assert.equal(call?.call_id, 'call_abc')
    assert.equal(call?.id, 'fc_0192-hyphen', 'the same wire replays its own item id verbatim')
    assert.equal(itemsOf(a.bodies[1], 'function_call_output')[0]?.call_id, 'call_abc')
    assert.equal(readTurnLlmCounters(second)?.[TOOL_CALL_ID_FAILOVER_SANITIZED_COUNTER], undefined)

    const wire: TurnWireOrigin = {
      api: 'openai-responses',
      provider: 'p',
      model: 'm',
      baseUrl: 'http://a/v1',
    }
    const target = { api: 'openai-responses', provider: 'p', id: 'm', baseUrl: 'http://a/v1' }
    const pure = toV9PiMessages(replayOf([RAW_ID]), target, () => wire)
    assert.equal(pure.failoverSanitized, 0)
    assert.deepEqual(
      pure.piMessages
        .slice(1)
        .map(m => (m.role === 'toolResult' ? m.toolCallId : (m.content[0] as { id?: string }).id)),
      [RAW_ID, RAW_ID],
    )
  })

  test('a cross-provider failover replays matched portable <= 40-char call / result ids (counted)', async () => {
    const a = await provider(n =>
      n === 0 ? callReply([{ callId: 'call_abc', itemId: 'fc_0192-hyphen' }]) : { status: 503 },
    )
    const b = await provider(() => textReply('failover served'))
    const { driver } = driverOver([profile('a', a.baseUrl, 200), profile('b', b.baseUrl, 100)])
    await driver(turn(1, HEAD))
    const second = await driver(turn(2, replayOf([RAW_ID])))
    assert.equal((second[0] as { summary?: unknown }).summary, 'failover served')
    assert.equal(
      itemsOf(a.bodies[1], 'function_call')[0]?.id,
      'fc_0192-hyphen',
      'the origin wire still saw verbatim ids',
    )
    const [call] = itemsOf(b.bodies[0], 'function_call')
    const [output] = itemsOf(b.bodies[0], 'function_call_output')
    assert.match(String(call?.call_id), PORTABLE)
    assert.equal(call?.id, undefined, 'the foreign fc_* item id never reaches the failover wire')
    assert.equal(output?.call_id, call?.call_id)
    assert.ok((readTurnLlmCounters(second)?.[TOOL_CALL_ID_FAILOVER_SANITIZED_COUNTER] ?? 0) > 0)

    const long = `call_${'x-'.repeat(40)}|fc_${'y'.repeat(300)}`
    assert.match(portableCallId(long), PORTABLE)
    assert.equal(
      portableCallId(long),
      portableCallId(long),
      'deterministic (prefix-stable turn over turn)',
    )
    assert.notEqual(portableCallId(long), portableCallId(`${long}z`))
  })
})

test('served-call origins are per conversation and immutable once recorded (no prefix drift on reused ids)', () => {
  const a: TurnWireOrigin = {
    api: 'openai-responses',
    provider: 'p',
    model: 'm',
    baseUrl: 'http://a/v1',
  }
  const b: TurnWireOrigin = { ...a, baseUrl: 'http://b/v1' }
  const origins = createServedCallOrigins()
  origins.record('s1', [{ callId: 'call_1_0|fc_1_0' }], a)
  origins.record('s2', [{ callId: 'call_1_0|fc_1_0' }], b) // another conversation reusing the id
  origins.record('s1', [{ callId: 'call_1_0|fc_1_0' }], b) // a later hop reusing it in the same conversation
  assert.equal(origins.of('s1')('call_1_0|fc_1_0'), a)
  assert.equal(origins.of('s2')('call_1_0|fc_1_0'), b)
  assert.equal(origins.of('s3')('call_1_0|fc_1_0'), undefined)
})

describe('horizon-bounded single-profile retry', () => {
  test('a lone profile keeps re-sending transient 503s past attempt 2 with the shared backoff', async () => {
    const solo = await provider(n => (n < 2 ? { status: 503 } : textReply('third time')))
    const { driver } = driverOver([profile('solo', solo.baseUrl, 100)])
    const actions = await driver(turn(1, HEAD))
    assert.equal((actions[0] as { summary?: unknown }).summary, 'third time')
    assert.equal(solo.arrivals.length, 3)
    assert.ok(solo.arrivals[1]! - solo.arrivals[0]! >= 300, 'retry 1 backs off (base 350ms)')
    assert.ok(
      solo.arrivals[2]! - solo.arrivals[1]! >= 300,
      'retry 2 backs off with floored full jitter (uniform 350-700ms)',
    )
    assert.equal(readTurnLlmCounters(actions)?.[LLM_COUNTERS.retries], 2)
  })

  test('the re-sends stop at the run horizon (timed_out), not at a fixed attempt count', async () => {
    const dead = await provider(() => ({ status: 503 }))
    const { driver, metrics } = driverOver([profile('dead', dead.baseUrl, 100)], {
      horizon: testRunHorizon(Date.now() + 1_500),
    })
    const started = Date.now()
    const actions = await driver(turn(1, HEAD))
    assert.deepEqual([...actions], [])
    assert.equal(metrics.terminationReason, 'timed_out')
    assert.ok(
      dead.arrivals.length >= 3,
      `re-sent past attempt 2 (${dead.arrivals.length} attempts)`,
    )
    checkPerfBudget({
      file: import.meta.filename,
      name: 'dead-provider-horizon',
      ms: Date.now() - started,
      budgetMs: 3_000,
    })
  })

  test('an abort ends the re-sends; a non-transient failure still fails fast with its typed error', async () => {
    const dead = await provider(() => ({ status: 503 }))
    const ac = new AbortController()
    const { driver } = driverOver([profile('dead2', dead.baseUrl, 100)], { signal: ac.signal })
    setTimeout(() => ac.abort(), 500).unref()
    const started = Date.now()
    assert.deepEqual([...(await driver(turn(1, HEAD)))], [])
    checkPerfBudget({
      file: import.meta.filename,
      name: 'dead-provider-abort',
      ms: Date.now() - started,
      budgetMs: 2_000,
    })

    const auth = await provider(() => ({ status: 401 }))
    const { driver: authDriver } = driverOver([profile('auth', auth.baseUrl, 100)])
    await assert.rejects(
      authDriver(turn(1, HEAD)),
      (e: unknown) => e instanceof Error && /401|API key/.test(e.message),
    )
    assert.equal(auth.arrivals.length, 1)
  })
})

describe('grouped tool replay telemetry', () => {
  test('provider.ts counts llm.grouped_tool_replay.interleaved for the post-rejection and pre-egress rewrites', async () => {
    const rejectGrouped = [
      `event: response.created\ndata: ${JSON.stringify({ type: 'response.created', response: { id: 'r', status: 'in_progress' } })}\n\n`,
      `event: error\ndata: ${JSON.stringify({ type: 'error', error: { type: 'invalid_request_error', message: 'bad input' } })}\n\n`,
    ].join('')
    const gw = await provider(n => (n === 0 ? { sse: rejectGrouped } : textReply(`ok ${n}`)))
    const { driver } = driverOver([profile('gw', gw.baseUrl, 100)])
    const history = replayOf(['call_1|fc_1', 'call_2|fc_2'])
    const first = await driver(turn(1, history))
    assert.equal((first[0] as { summary?: unknown }).summary, 'ok 1')
    assert.deepEqual(itemsOf(gw.bodies[1], 'function_call_output').length, 2)
    assert.deepEqual(
      gw.bodies[1]?.input?.slice(-4).map(i => i.type),
      ['function_call', 'function_call_output', 'function_call', 'function_call_output'],
    )
    assert.equal(readTurnLlmCounters(first)?.[GROUPED_TOOL_REPLAY_INTERLEAVED_COUNTER], 1)
    const second = await driver(turn(2, history))
    assert.equal(
      gw.bodies.length,
      3,
      'a known-rejecting pair is interleaved before egress (no second rejection)',
    )
    assert.equal(readTurnLlmCounters(second)?.[GROUPED_TOOL_REPLAY_INTERLEAVED_COUNTER], 1)
  })
})
