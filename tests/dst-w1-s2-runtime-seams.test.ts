/**
 * DST W1 S2: the transport breaker / recovery probe, the host order clock and every LLM wait run on the injected
 * `HostRuntime`. Virtual time only (no wall waits); fakes only at the wire (`fetch` seam, loopback server) and the clock.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { underDeadline } from '../src/server/boundary/transport/broker-wire-deadline.ts'
import { acquireOriginWirePermit } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { awaitOriginRecovery } from '../src/server/boundary/transport/origin-recovery-probe.ts'
import { LLM_CONCURRENCY_GOVERNOR_BOUNDS } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { Execution } from '../src/server/execution.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { ORIGIN_RECOVERY_PROBE_BUDGETS } from '../src/server/run-safety-budgets.ts'
import { createHostOrderClock } from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import {
  createLlmConcurrencyGovernor,
  llmConcurrencyGovernorFor,
} from '../src/server/runtime/llm/llm-concurrency-governor.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { createProviderStreamDeadline } from '../src/server/runtime/llm/provider-stream-deadline.ts'
import { provider, type ProviderOptions, providerPool } from '../src/server/runtime/llm/provider.ts'
import { Store } from '../src/server/store.ts'
import { type VirtualHostRuntime, virtualHostRuntime } from './helpers/virtual-host-runtime.ts'

const ORIGIN = requireCanonicalOrigin('https://app-a.example.test')
const HOUR_MS = 3_600_000

async function loopback(t: TestContext, answer: RequestListener): Promise<string> {
  const server = createServer(answer)
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}/`
}

/** Advance virtual time in `stepMs` steps until `work` settles; returns its value. */
async function drive<T>(runtime: VirtualHostRuntime, work: Promise<T>, stepMs: number): Promise<T> {
  let settled = false
  const done = work.finally(() => (settled = true))
  done.catch(() => undefined)
  while (!settled) await runtime.advance(stepMs)
  return done
}

describe('transport', () => {
  test('a run breaker refills on the monotonic clock, never on a wall jump', async t => {
    t.after(() => disposeRunScope('dst-s2-breaker'))
    const runtime = virtualHostRuntime()
    const dial = () =>
      acquireOriginWirePermit(
        'dst-s2-breaker',
        ORIGIN,
        { wireBurstRequests: 1, wireRefillRps: 1 },
        () => undefined,
        runtime,
      ).ok
    assert.deepEqual([dial(), dial()], [true, false])
    runtime.jumpWall(HOUR_MS)
    assert.equal(dial(), false)
    await runtime.advance(1_000)
    assert.equal(dial(), true)
  })

  test('a recovery probe parks between attempts on the virtual clock and releases its timers', async t => {
    let hits = 0
    const url = await loopback(t, (_req, res) => {
      res.statusCode = (hits += 1) === 1 ? 503 : 200
      res.end()
    })
    const runtime = virtualHostRuntime()
    const parked = Promise.withResolvers<number>()
    const probe = awaitOriginRecovery(url, HOUR_MS, undefined, {
      ...runtime,
      sleep: (ms, signal) => {
        parked.resolve(ms)
        return runtime.sleep(ms, signal)
      },
    })
    assert.equal(await parked.promise, ORIGIN_RECOVERY_PROBE_BUDGETS.pollIntervalMs)
    assert.equal(
      runtime.pendingTimers(),
      1,
      'the attempt deadline is released; only the pause is armed',
    )
    await runtime.advance(ORIGIN_RECOVERY_PROBE_BUDGETS.pollIntervalMs)
    assert.deepEqual(await probe, { kind: 'recovered', status: 200, attempts: 2 })
    assert.equal(runtime.pendingTimers(), 0)
  })

  test('a silent origin exhausts attempt and window in virtual time', async t => {
    const url = await loopback(t, () => undefined)
    const runtime = virtualHostRuntime()
    const windowMs = ORIGIN_RECOVERY_PROBE_BUDGETS.attemptTimeoutMs + 100
    const outcome = await drive(
      runtime,
      awaitOriginRecovery(url, windowMs, undefined, runtime),
      100,
    )
    assert.equal(outcome.kind, 'unrecovered')
    assert.equal(outcome.attempts, 1)
    assert.equal(runtime.pendingTimers(), 0)
  })

  test('underDeadline aborts late work and releases its timer however the work settles', async () => {
    const runtime = virtualHostRuntime()
    assert.equal(await underDeadline(runtime, 1_000, async () => 'ok'), 'ok')
    await assert.rejects(
      underDeadline(runtime, 1_000, async () => {
        throw new Error('probe failed')
      }),
      /probe failed/,
    )
    assert.equal(runtime.pendingTimers(), 0)
    const late = underDeadline(runtime, 1_000, signal => runtime.sleep(HOUR_MS, signal))
    const refused = assert.rejects(late, { name: 'TimeoutError' })
    await runtime.advance(1_000)
    await refused
    assert.equal(runtime.pendingTimers(), 0)
  })

  test('Execution composes its owned broker over the injected host runtime', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-dst-s2-'))
    const store = new Store(dir)
    const runtime = virtualHostRuntime()
    const execution = new Execution(store, { deterministicOnly: true, hostRuntime: runtime })
    t.after(async () => {
      await execution.stop()
      store.close()
      rmSync(dir, { recursive: true, force: true })
    })
    assert.equal(execution.broker.runtime, runtime)
  })
})

test('run-scoped host order clocks read their runtime, stay strictly increasing and never share an epoch', async () => {
  const runtime = virtualHostRuntime()
  const clock = createHostOrderClock(runtime)
  const ns = () => BigInt(clock.stamp().monotonicNs)
  assert.deepEqual([ns(), ns()], [0n, 1n], 'a frozen clock still orders its stamps')
  runtime.jumpWall(-HOUR_MS)
  await runtime.advance(5)
  assert.equal(ns(), 5_000_000n)
  assert.equal(clock.stamp().orderEpochId, clock.orderEpochId)
  assert.notEqual(createHostOrderClock(runtime).orderEpochId, clock.orderEpochId)
})

const okSse =
  [
    { choices: [{ index: 0, delta: { role: 'assistant', content: 'answer' } }] },
    { choices: [{ index: 0, delta: {}, finish_reason: 'stop' }] },
  ]
    .map(frame => `data: ${JSON.stringify(frame)}\n\n`)
    .join('') + 'data: [DONE]\n\n'

const served = () =>
  new Response(okSse, { status: 200, headers: { 'content-type': 'text/event-stream' } })
const throttled = (retryAfterSec: number) =>
  new Response(JSON.stringify({ error: { message: 'scripted throttle' } }), {
    status: 429,
    headers: { 'content-type': 'application/json', 'retry-after': String(retryAfterSec) },
  })

const profile = (
  id: string,
  overrides: Partial<ResolvedModelProfile> = {},
): ResolvedModelProfile => ({
  ...{ id, name: id, endpoint: 'https://llm.provider.test/v1', model: 'synthetic' },
  ...{ protocol: 'chat-completions', key: `inert-fixture-key-${id}`, enabled: true, priority: 1 },
  ...{ contextWindow: 128_000, maxTokens: 4_096, thinkingLevel: 'off', roleAffinity: 'any' },
  ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
  ...{
    retention: 'none',
    region: 'any',
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  },
  ...overrides,
})

const optionsOver = (runtime: VirtualHostRuntime): ProviderOptions => ({
  runtime,
  governor: createLlmConcurrencyGovernor({ runtime }),
  timeouts: { kind: 'explicit', firstEventMs: 5_000, idleMs: 5_000, totalMs: 60_000 },
})

const complete = ({ models, model }: Pick<ReturnType<typeof providerPool>, 'models' | 'model'>) =>
  models
    .stream(model, {
      systemPrompt: 'Runtime seam fixture.',
      messages: [{ role: 'user', content: 'status', timestamp: 0 }],
      tools: [],
    })
    .result()

describe('llm runtime', () => {
  test('the governor spaces decreases and reclaims permits on its runtime', async () => {
    const b = LLM_CONCURRENCY_GOVERNOR_BOUNDS
    const runtime = virtualHostRuntime()
    const governor = createLlmConcurrencyGovernor({ runtime })
    governor.noteThrottle('http_429')
    runtime.jumpWall(HOUR_MS)
    governor.noteThrottle('http_429')
    assert.equal(governor.snapshot().decreases, 1, 'a wall jump opens no new decrease window')
    await runtime.advance(b.decreaseCooldownMs)
    governor.noteThrottle('http_429')
    assert.equal(governor.snapshot().decreases, 2)

    const single = createLlmConcurrencyGovernor({
      runtime,
      initialLimit: 1,
      minLimit: 1,
      maxLimit: 1,
    })
    await single.acquire() // abandoned
    await runtime.advance(b.permitMaxHoldMs + 1)
    ;(await single.acquire())()
    assert.equal(single.snapshot().reclaimed, 1)
  })

  test('the attempt deadline expires on its runtime and a disposed one holds no timer', async () => {
    const runtime = virtualHostRuntime()
    const deadline = createProviderStreamDeadline(1_000, runtime.monotonicNow(), runtime)
    const disposed = createProviderStreamDeadline(1_000, runtime.monotonicNow(), runtime)
    disposed.dispose()
    runtime.jumpWall(HOUR_MS)
    await runtime.advance(999)
    assert.equal(deadline.signal.aborted, false)
    await runtime.advance(1)
    assert.equal(deadline.signal.reason.name, 'TimeoutError')
    assert.equal(disposed.signal.aborted, false)
    assert.equal(runtime.pendingTimers(), 0)
  })

  type Seams = Parameters<typeof provider>[3]
  const openers = {
    provider: (p: ResolvedModelProfile, o: ProviderOptions, seams: Seams) =>
      provider(p, 'dst-s2', o, seams),
    providerPool: (p: ResolvedModelProfile, o: ProviderOptions, seams: Seams) =>
      providerPool([p], 'dst-s2', o, seams),
  }
  for (const [name, open] of Object.entries(openers)) {
    test(`${name}: a 429 Retry-After is slept in virtual time under the injected governor`, async () => {
      const runtime = virtualHostRuntime()
      const options = optionsOver(runtime)
      const sentAt: number[] = []
      const p = profile(`dst-s2-retry-${name}`)
      const opened = open(p, options, {
        fetch: async () => {
          sentAt.push(runtime.monotonicNow())
          return sentAt.length === 1 ? throttled(3) : served()
        },
      })
      const result = await drive(runtime, complete(opened), 500)
      assert.equal(result.stopReason, 'stop')
      assert.deepEqual(sentAt, [0, 3_000])
      const snap = options.governor!.snapshot()
      assert.deepEqual([snap.decreases, snap.inFlight], [1, 0])
      assert.equal(llmConcurrencyGovernorFor(p.id).snapshot().permitsGranted, 0)
      assert.equal(runtime.pendingTimers(), 0)
    })
  }

  test('a pool waits out a cooling sibling on the runtime clocks', async () => {
    const runtime = virtualHostRuntime()
    const cooling = { healthState: 'open', cooldownUntil: runtime.wallNow() + 10_000 } as const
    const sent: [string, number][] = []
    const pool = providerPool(
      [
        profile('dst-s2-down', { priority: 2, endpoint: 'https://down.provider.test/v1' }),
        profile('dst-s2-cooling', { ...cooling, endpoint: 'https://cooling.provider.test/v1' }),
      ],
      'dst-s2',
      { ...optionsOver(runtime), maxTransportRetries: 0 },
      {
        fetch: async input => {
          const host = new URL(String(input)).hostname
          sent.push([host, runtime.monotonicNow()])
          return host.startsWith('down') ? throttled(3_000) : served()
        },
      },
    )
    assert.equal((await drive(runtime, complete(pool), 500)).stopReason, 'stop')
    assert.deepEqual(sent[0], ['down.provider.test', 0])
    const [host, at] = sent.at(-1)!
    assert.equal(host, 'cooling.provider.test')
    assert.ok(at >= 10_000 && at <= 11_000, `woke at ${at}ms: the cooldown plus its bounded spread`)
    assert.equal(runtime.pendingTimers(), 0)
  })

  test('equal-tier pools replay one profile sequence per runtime, whatever the process built before', async () => {
    const tier = ['a', 'b'].map(id =>
      profile(`dst-s2-tier-${id}`, { endpoint: `https://${id}.provider.test/v1` }),
    )
    /** The profile host each of `pools` successive pools on `runtime` sends its first turn to. */
    const sequence = async (runtime: VirtualHostRuntime, pools: number): Promise<string[]> => {
      const hosts: string[] = []
      for (let i = 0; i < pools; i++) {
        const pool = providerPool(tier, 'dst-s2', optionsOver(runtime), {
          fetch: async input => {
            hosts.push(new URL(String(input)).hostname)
            return served()
          },
        })
        assert.equal((await drive(runtime, complete(pool), 500)).stopReason, 'stop')
      }
      return hosts
    }
    const [a, b] = ['a.provider.test', 'b.provider.test']
    // An odd number of pools before each replay flips the parity of any cursor the runtimes would share.
    const first = virtualHostRuntime()
    assert.deepEqual(await sequence(first, 3), [a, b, a])
    assert.deepEqual(await sequence(virtualHostRuntime(), 3), [a, b, a])
    providerPool(tier, 'dst-s2', { timeouts: optionsOver(first).timeouts }, {}) // a pool on the live runtime
    assert.deepEqual(await sequence(virtualHostRuntime(), 3), [a, b, a])
    assert.deepEqual(await sequence(first, 1), [b], 'one runtime keeps rotating its own cursor')
  })

  test('a silent provider stalls on the virtual first-event watchdog', async () => {
    const runtime = virtualHostRuntime()
    const { models, model, lastFailure } = provider(
      profile('dst-s2-stall'),
      'dst-s2',
      { ...optionsOver(runtime), maxTransportRetries: 0 },
      {
        fetch: (_input, init) =>
          new Promise((_resolve, reject) => {
            const signal = init!.signal!
            signal.addEventListener('abort', () => reject(signal.reason), { once: true })
          }),
      },
    )
    const result = await drive(runtime, complete({ models, model }), 500)
    assert.equal(result.stopReason, 'error')
    assert.equal(lastFailure()?.kind, 'stall')
    assert.ok(runtime.monotonicNow() >= 5_000)
    assert.equal(runtime.pendingTimers(), 0)
  })
})
