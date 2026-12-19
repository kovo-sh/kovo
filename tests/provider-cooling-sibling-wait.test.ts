/**
 * Multi-profile v9 turn: transiently cooling siblings are waited for, never treated as pool exhaustion (Rung-1
 * loopback, fake clock, < 5s).
 *
 * Forensic class: a 3-profile pool with 2 profiles cooling routed the turn to its ONE routable profile; that profile's
 * `stream_drop` threw `failed across 1 profile(s)` (the multi-profile plan skipped every cooling sibling for good), and
 * the coordinator ended the run `root_failed`. Guards:
 *   (a) 2 cooling + 1 `stream_drop`: the turn sleeps until the soonest sibling recovers and is served by it;
 *   (b) a hard auth failure across every profile still fails fast (no wait);
 *   (c) a sibling recovering past the operator run horizon fails the turn fast (no wait past the deadline).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, mock, test, type TestContext } from 'node:test'

import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider-core-errors.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import { withEnv } from './helpers/with-env.ts'
import { SINGLE_STRIKE_TRIP } from './helpers/single-strike-run-circuit.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const dataDir = mkdtempSync(join(tmpdir(), 'kovo-v9-cooling-sibling-wait-'))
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

/** `ok` = served tool call; `drop` = SSE stream cut after its first event; else an HTTP error status. */
type Reply = 'ok' | 'drop' | number

function sse(events: readonly Record<string, unknown>[]): string {
  return events.map(ev => `data: ${JSON.stringify(ev)}\n\n`).join('')
}

const CREATED = { type: 'response.created', response: { id: 'resp_w', status: 'in_progress' } }

function okSse(): string {
  const call = {
    type: 'function_call',
    id: 'fc_w',
    call_id: 'call_w',
    name: 'bash',
    arguments: '{"command":"true"}',
  }
  return sse([
    CREATED,
    {
      type: 'response.output_item.added',
      output_index: 0,
      item: { ...call, arguments: '', status: 'in_progress' },
    },
    { type: 'response.output_item.done', output_index: 0, item: { ...call, status: 'completed' } },
    {
      type: 'response.completed',
      response: {
        id: 'resp_w',
        status: 'completed',
        output: [{ ...call, status: 'completed' }],
        usage: { input_tokens: 10, output_tokens: 2 },
      },
    },
  ])
}

async function upstream(t: TestContext, replies: Record<string, Reply>) {
  const hits: string[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const label = /^\/p\/([^/]+)\//.exec(req.url ?? '')?.[1] ?? 'unknown'
    hits.push(label)
    req.resume()
    const reply = replies[label] ?? 'ok'
    if (reply === 'ok') {
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.end(okSse())
      return
    }
    if (reply === 'drop') {
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.write(sse([CREATED]), () => res.socket?.destroy())
      return
    }
    res.writeHead(reply, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ error: { message: `scripted status ${reply}` } }))
  })
  return { hits, endpoint: (label: string) => `${listener.origin}/p/${label}/v1` }
}

function makeProfile(label: string, endpoint: string, priority: number): ResolvedModelProfile {
  return {
    id: `wait-${label}`,
    name: `wait-${label}`,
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
  }
}

type RecordedEvent = { readonly kind: string; readonly detail: Record<string, unknown> | undefined }

/** A driver whose run circuit reads an injected clock (`clock.t`), so cooldowns elapse without real time. */
function driverFor(t: TestContext, pool: readonly ResolvedModelProfile[], horizonMs: number) {
  const runId = `run-cooling-wait-${randomUUID()}`
  t.after(() => runAllRunDisposers(runId))
  const clock = { t: 1_000_000 }
  const circuit = runProviderCircuit(runId, { ...SINGLE_STRIKE_TRIP, now: () => clock.t })
  const events: RecordedEvent[] = []
  const storage = {
    event: (_runId: string, kind: string, _message: string, detail?: Record<string, unknown>) =>
      void events.push({ kind, detail }),
    recordLlmSpend: () => undefined,
  }
  const driver = createV9TurnDriver({
    storage: storage as never,
    signal: new AbortController().signal,
    run: {
      id: runId,
      projectId: 'p-cooling-wait',
      budgetUsd: 5,
      candidates: [],
      approved: [],
    } as never,
    pool,
    secrets: [],
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: testRunHorizon(Date.now() + horizonMs),
    turnTimeouts: { firstEventTimeoutMs: 1_000, idleTimeoutMs: 1_000, totalTimeoutMs: 2_000 },
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
  return { driver, circuit, clock, events }
}

const turnReq = (): Option7TurnRequest =>
  ({
    asset: {
      assetId: 'asset_cooling_wait',
      title: 'asset_cooling_wait',
      score: 50,
      routes: [],
    } as never,
    branchId: 'b_cooling_wait',
    turn: 1,
    toolNames: ['bash'],
    messages: [
      { role: 'system', content: 'Verify.' },
      { role: 'user', content: 'Go.' },
    ],
  }) as Option7TurnRequest

const settle = (p: Promise<unknown>): Promise<unknown> =>
  p.then(
    () => null,
    e => e as unknown,
  )

async function untilEvent(
  events: readonly RecordedEvent[],
  kind: string,
  done: Promise<unknown>,
): Promise<RecordedEvent> {
  let finished = false
  void done.finally(() => {
    finished = true
  })
  for (;;) {
    const hit = events.find(e => e.kind === kind)
    if (hit) return hit
    if (finished)
      throw new Error(`turn settled without a ${kind} event: ${events.map(e => e.kind).join(', ')}`)
    await new Promise(resolve => setImmediate(resolve))
  }
}

describe('v9 multi-profile turn waits for transiently cooling siblings', () => {
  test('(a) 2 cooling + 1 stream_drop: the turn waits for the soonest sibling and is served by it', async t => {
    mock.timers.enable({ apis: ['setTimeout'] })
    t.after(() => mock.timers.reset())
    const up = await upstream(t, { drop: 'drop' })
    const slow = makeProfile('slow', up.endpoint('slow'), 400)
    const soon = makeProfile('soon', up.endpoint('soon'), 350)
    const drop = makeProfile('drop', up.endpoint('drop'), 300)
    const { driver, circuit, clock, events } = driverFor(t, [slow, soon, drop], 600_000)
    circuit.recordFailure(slow.id, { kind: 'rate_limited', status: 429, retryAfterMs: 90_000 })
    circuit.recordFailure(soon.id, { kind: 'rate_limited', status: 429, retryAfterMs: 45_000 })

    const turn = driver(turnReq())
    const wait = await untilEvent(events, 'v9.option7.provider_cooldown_wait', turn)
    assert.deepEqual(up.hits, ['drop'], 'only the routable profile was tried before the wait')
    assert.equal(wait.detail?.profileId, soon.id)
    assert.equal(wait.detail?.waitMs, 45_000)
    clock.t += 45_000
    mock.timers.tick(45_000)

    const actions = await turn
    assert.equal(actions[0]?.tool, 'bash', 'the recovered sibling served the turn')
    assert.deepEqual(up.hits, ['drop', 'soon'], 'the still-cooling sibling is never hit')
  })

  test('(b) a hard auth failure across every profile still fails fast without waiting', async t => {
    const up = await upstream(t, { a0: 401, a1: 401, a2: 401 })
    const pool = [0, 1, 2].map(i => makeProfile(`a${i}`, up.endpoint(`a${i}`), 400 - i * 10))
    const { driver, events } = driverFor(t, pool, 600_000)
    const started = Date.now()
    const err = await settle(driver(turnReq()))
    assert.ok(err instanceof ProviderFailureError, String(err))
    assert.equal(err.hard, true)
    assert.equal(err.kind, 'auth')
    assert.equal(up.hits.length, 3)
    assert.equal(
      events.some(e => e.kind === 'v9.option7.provider_cooldown_wait'),
      false,
    )
    checkPerfBudget({
      file: import.meta.filename,
      name: 'all-auth-pool-no-wait',
      ms: Date.now() - started,
      budgetMs: 1_500,
    })
  })

  test('(c) a sibling recovering past the run horizon fails the turn fast', async t => {
    const up = await upstream(t, { drop: 'drop' })
    const cooling = makeProfile('cooling', up.endpoint('cooling'), 400)
    const drop = makeProfile('drop', up.endpoint('drop'), 300)
    const { driver, circuit, events } = driverFor(t, [cooling, drop], 20_000)
    circuit.recordFailure(cooling.id, { kind: 'rate_limited', status: 429, retryAfterMs: 120_000 })
    const err = await settle(driver(turnReq()))
    assert.ok(err instanceof ProviderFailureError, String(err))
    assert.equal(err.kind, 'stream_drop')
    assert.match(err.message, /failed across 1 profile\(s\)/)
    assert.deepEqual(up.hits, ['drop'])
    assert.equal(
      events.some(e => e.kind === 'v9.option7.provider_cooldown_wait'),
      false,
    )
  })
})
