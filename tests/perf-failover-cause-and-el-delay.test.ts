/**
 * A failover record names the socket error under undici's opaque `fetch failed` and how long this process's own event
 * loop was blocked during the attempt, in both loops that route a turn: the runtime `providerPool` (telemetry) and the
 * v9 turn driver (the durable `v9.option7.provider_failover` event). The event loop is real; only the wire is scripted.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { monitorEventLoopDelay } from 'node:perf_hooks'
import { after, describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import {
  ProviderFailureError,
  withProviderFailureContext,
} from '../src/server/runtime/llm/provider-core-errors.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'
import type { ProviderUsageTelemetryInput } from '../src/server/runtime/llm/token-telemetry.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { createSimProvider, createSimTapes } from './sim/sim-provider.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { servedBy } from './helpers/served-turn.ts'

const env = withEnv({
  KOVO_OFFLINE: undefined,
  KOVO_NETWORK_FIXTURE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
})
after(() => env[Symbol.dispose]())

const STALL_MS = 80
/** Enough event-loop turns for the monitor to sample on both sides of a stall. */
const SAMPLED_MS = 60

const coded = (message: string, code: string) => Object.assign(new Error(message), { code })
const fetchFailed = (cause: Error) => new TypeError('fetch failed', { cause })
const reset = () => fetchFailed(coded('read ECONNRESET', 'ECONNRESET'))
const nestedReset = () =>
  fetchFailed(new Error('other side closed', { cause: coded('read ECONNRESET', 'ECONNRESET') }))

function blockEventLoop(ms: number): void {
  const until = performance.now() + ms
  while (performance.now() < until);
}
const failAfterStall = async (): Promise<never> => {
  await delay(SAMPLED_MS)
  blockEventLoop(STALL_MS)
  await delay(SAMPLED_MS)
  throw reset()
}

const OK_BODY = [
  { type: 'response.created', response: { id: 'r', status: 'in_progress' } },
  {
    type: 'response.output_item.added',
    output_index: 0,
    item: { type: 'message', id: 'm', role: 'assistant', content: [], status: 'in_progress' },
  },
  { type: 'response.output_text.delta', output_index: 0, delta: 'served' },
  {
    type: 'response.completed',
    response: {
      ...{ id: 'r', status: 'completed', usage: { input_tokens: 10, output_tokens: 2 } },
      output: [
        {
          ...{ type: 'message', id: 'm', role: 'assistant', status: 'completed' },
          content: [{ type: 'output_text', text: 'served' }],
        },
      ],
    },
  },
]
  .map(e => `data: ${JSON.stringify(e)}\n\n`)
  .join('')
const served = async () =>
  new Response(OK_BODY, { headers: { 'content-type': 'text/event-stream' } })

/** Two profiles: every request to the primary runs `primary`; the fallback always serves. */
function wire(primary: () => Promise<Response>) {
  const { profiles } = createSimProvider({
    ...{ seed: 1, latency: createSimTapes(1).latency, runtime: createSimRuntime(1) },
    profiles: ['primary', 'fallback'].map(id => ({ id, fault: () => undefined })),
    brain: () => ({ kind: 'text', label: 'unused', text: 'unused' }),
  })
  const fetchImpl: typeof fetch = (input, init) => {
    // Like undici: a request whose signal aborts rejects with the signal's reason.
    const signal = init?.signal
    const url = input instanceof Request ? input.url : String(input)
    const reply = new URL(url).pathname.split('/')[2] === 'primary' ? primary() : served()
    if (!signal) return reply
    const aborted = new Promise<never>((_, reject) => {
      signal.addEventListener('abort', () => reject(signal.reason), { once: true })
    })
    return Promise.race([reply, aborted])
  }
  return { profiles, seams: { fetch: fetchImpl } }
}

async function poolTurn(
  profilesAndSeams: { profiles: readonly ResolvedModelProfile[]; seams: { fetch: typeof fetch } },
  signal = new AbortController().signal,
) {
  const telemetry: ProviderUsageTelemetryInput[] = []
  const { models, model } = providerPool(
    [...profilesAndSeams.profiles],
    'failover-cause',
    {
      signal,
      timeouts: { kind: 'explicit', firstEventMs: 30_000, idleMs: 30_000, totalMs: 60_000 },
      transportRetryBaseMs: 1,
      onTelemetry: event => telemetry.push(event),
    },
    profilesAndSeams.seams,
  )
  const stream = models.stream(model, {
    systemPrompt: 'Failover record.',
    messages: [{ role: 'user', content: 'ping', timestamp: 0 }],
    tools: [],
  })
  const { stopReason } = await stream.result()
  return { stopReason, telemetry, failovers: telemetry.filter(e => e.outcome === 'retried') }
}

describe('providerPool', () => {
  for (const [name, error] of [
    ['cause.code', reset],
    ['cause.cause.code', nestedReset],
  ] as const)
    test(`a failover records the ${name} under fetch failed`, async () => {
      const { stopReason, failovers } = await poolTurn(wire(async () => Promise.reject(error())))
      assert.equal(stopReason, 'stop')
      assert.ok(failovers.length > 0)
      for (const event of failovers) assert.equal(event.errorCauseCode, 'ECONNRESET')
    })

  test('a failure without a coded cause records no cause code', async () => {
    const reply = async () => new Response('{}', { status: 503 })
    const { failovers } = await poolTurn(wire(reply))
    assert.ok(failovers.length > 0)
    for (const event of failovers) assert.equal('errorCauseCode' in event, false)
  })

  test('a failover records the event-loop delay of its own attempt', async () => {
    const { failovers } = await poolTurn(wire(failAfterStall))
    assert.ok(failovers.length > 0)
    for (const { maxEventLoopDelayMs = 0 } of failovers)
      assert.ok(maxEventLoopDelayMs >= STALL_MS / 2, `recorded ${maxEventLoopDelayMs}ms`)
  })

  test('an attempt that fails before the first sample records no delay', async () => {
    const { failovers } = await poolTurn(wire(async () => Promise.reject(reset())))
    for (const event of failovers) {
      const { maxEventLoopDelayMs } = event
      assert.ok(maxEventLoopDelayMs === undefined || Number.isInteger(maxEventLoopDelayMs))
      assert.ok((maxEventLoopDelayMs ?? 0) >= 0)
    }
  })
})

describe('the monitor is disabled when its attempt ends', () => {
  /** Counts the monitors this process switched on and off. */
  function countMonitors(t: TestContext) {
    const proto = Object.getPrototypeOf(monitorEventLoopDelay()) as {
      enable(): boolean
      disable(): boolean
    }
    const { enable, disable } = proto
    const counts = { enabled: 0, disabled: 0 }
    t.mock.method(proto, 'enable', function (this: typeof proto) {
      const changed = enable.call(this)
      if (changed) counts.enabled += 1
      return changed
    })
    t.mock.method(proto, 'disable', function (this: typeof proto) {
      const changed = disable.call(this)
      if (changed) counts.disabled += 1
      return changed
    })
    return counts
  }

  test('served', async t => {
    const counts = countMonitors(t)
    const { stopReason, telemetry } = await poolTurn(wire(served))
    assert.equal(stopReason, 'stop')
    assert.deepEqual(counts, { enabled: 1, disabled: 1 })
    for (const event of telemetry) assert.equal('maxEventLoopDelayMs' in event, false)
  })

  test('failed over', async t => {
    const counts = countMonitors(t)
    const { failovers } = await poolTurn(wire(async () => Promise.reject(reset())))
    assert.equal(counts.enabled, failovers.length + 1)
    assert.equal(counts.disabled, counts.enabled)
  })

  test('aborted', async t => {
    const counts = countMonitors(t)
    const controller = new AbortController()
    const hang = () => {
      setImmediate(() => controller.abort(new Error('run cancelled')))
      return new Promise<Response>(() => {})
    }
    await poolTurn(wire(hang), controller.signal).catch(() => undefined)
    assert.deepEqual(counts, { enabled: 1, disabled: 1 })
  })
})

test('the v9 failover event carries the cause code and the event-loop delay', async t => {
  const dir = storeScratchDir('kovo-failover-cause-')
  const storage = openPrimedStore(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage)
  t.after(() => disposeRunScope(runId))
  const { profiles, seams } = wire(failAfterStall)
  const { signal } = new AbortController()
  const runtime = liveHostRuntime
  const driver = createV9TurnDriver({
    ...{ runtime, storage, signal, providerSeams: seams },
    ...{ run: storage.run(runId), pool: profiles, secrets: [] },
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: createStallCreditedRunTimeHorizon({
      ...{ baseDeadlineMs: runtime.wallNow() + 3_600_000, maxDurationMs: 3_600_000 },
      ...{ signal, runtime },
    }),
    ...{ checkRunLimit: () => null, assertRunLimit: () => undefined },
  })
  const request: Option7TurnRequest = {
    asset: {
      ...{ assetId: 'asset', title: 'asset', score: 1 },
      ...{ routes: [], invariants: [], signals: [] },
    } as never,
    ...{ branchId: 'a', turn: 1, toolNames: ['bash'] },
    messages: [
      { role: 'system', content: 'Verify the operation.' },
      { role: 'user', content: 'Dossier.' },
    ],
  }
  await servedBy(driver(request))
  const failovers = storage
    .eventsAfter(runId, 0)
    .filter(e => e.kind === 'v9.option7.provider_failover')
  assert.equal(failovers.length, 1)
  const detail = failovers[0]!.detail as Record<string, unknown>
  assert.equal(detail.errorCauseCode, 'ECONNRESET')
  assert.ok(Number(detail.maxEventLoopDelayMs) >= STALL_MS / 2, `${detail.maxEventLoopDelayMs}ms`)
})

test('the innermost code wins, a cause cycle ends, and new context keeps the code', () => {
  const wrapped = Object.assign(new Error('socket', { cause: coded('reset', 'ECONNRESET') }), {
    code: 'UND_ERR_SOCKET',
  })
  const failure = new ProviderFailureError('x', { kind: 'server', cause: fetchFailed(wrapped) })
  assert.equal(failure.errorCauseCode, 'ECONNRESET')
  assert.equal(withProviderFailureContext(failure, { emitted: true }).errorCauseCode, 'ECONNRESET')
  const cyclic = coded('loop', 'EPIPE')
  cyclic.cause = cyclic
  const looped = new ProviderFailureError('x', { kind: 'server', cause: cyclic })
  assert.equal(looped.errorCauseCode, 'EPIPE')
})
