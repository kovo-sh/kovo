/**
 * A new conversation does not queue behind a primary whose local permits are all taken while a healthy sibling has one
 * free; a conversation warm on the primary moves at most once, after queueing longer than a cold prefill costs. Every granted permit records how long the
 * call waited and the governor it found. Injected clocks and simulated time; only the model is scripted.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { after, describe, test, type TestContext } from 'node:test'
import { normalizeContext } from '@earendil-works/pi-ai'
import { sameModelFamily } from '../src/domain.ts'
import {
  estimatedColdPrefillMs,
  LLM_CONCURRENCY_GOVERNOR_BOUNDS,
  RUN_SHARED_COOLDOWN_POLICY,
  SATURATED_PIN_SHIFT_PREFILL_TOKENS_PER_SECOND,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { LLM_COUNTERS } from '../src/server/core/ports/llm-telemetry.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { createV9TurnDriver, readTurnLlmCounters } from '../src/server/engine/live-turn-driver.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import {
  createLlmConcurrencyGovernor,
  llmConcurrencyGovernorFor,
  type LlmConcurrencyGovernor,
} from '../src/server/runtime/llm/llm-concurrency-governor.ts'
import { isGovernorSaturated } from '../src/server/runtime/llm/provider-circuit-spillover.ts'
import {
  ProviderCircuitBreakerRouter,
  type ProviderSaturationShift,
} from '../src/server/runtime/llm/provider-circuit.ts'
import type { LlmPermitGrant } from '../src/server/runtime/llm/provider-core-options.ts'
import { openProfileStream } from '../src/server/runtime/llm/provider-core-stream.ts'
import type { ProviderUsageTelemetryInput } from '../src/server/runtime/llm/token-telemetry.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { createSimProvider, createSimTapes } from './sim/sim-provider.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { granted } from './helpers/unlimited-spend.ts'
import { servedBy } from './helpers/served-turn.ts'

const env = withEnv({
  KOVO_OFFLINE: undefined,
  KOVO_NETWORK_FIXTURE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
})
after(() => env[Symbol.dispose]())

const NEVER = new AbortController().signal
const POOL = [{ id: 'primary' }, { id: 'second' }, { id: 'third' }]
const HOLD_MS = RUN_SHARED_COOLDOWN_POLICY.fallbackPin.slowFallbackProbeCooldownMs

const flush = (): Promise<void> => new Promise(resolve => setImmediate(resolve))

async function hold(governor: LlmConcurrencyGovernor, permits: number) {
  const releases = await Promise.all(Array.from({ length: permits }, () => governor.acquire()))
  return () => releases.forEach(release => release())
}

/** The run-shared router over real one-permit governors. */
function rig() {
  const clock = { t: 1_000_000 }
  const router = new ProviderCircuitBreakerRouter({
    ...RUN_SHARED_COOLDOWN_POLICY,
    now: () => clock.t,
  })
  const governors = new Map(
    POOL.map(({ id }) => [id, createLlmConcurrencyGovernor({ minLimit: 1, initialLimit: 1 })]),
  )
  const governor = (id: string) => governors.get(id)!
  const route = (session?: string) =>
    router.orderCandidates(POOL, session, id => isGovernorSaturated(governor(id).snapshot()))
  const ids = (session?: string) => route(session).ordered.map(c => c.id)
  const serve = (id: string, latencyMs: number, session?: string) =>
    router.recordSuccess(id, session, { startedAtMs: clock.t, latencyMs })
  return { clock, router, governor, route, ids, serve }
}

describe('router', () => {
  test('(a) a primary with a free permit leads new conversations and one-shot calls', async () => {
    const { governor, ids } = rig()
    assert.deepEqual(ids('new'), ['primary', 'second', 'third'])
    assert.deepEqual(ids(), ['primary', 'second', 'third'])
    await hold(governor('second'), 1)
    assert.deepEqual(ids('new'), ['primary', 'second', 'third'], 'a busy sibling changes nothing')
  })

  test('(b) a full primary spills to the first sibling with a free permit', async () => {
    const { governor, ids } = rig()
    const releasePrimary = await hold(governor('primary'), 1)
    assert.deepEqual(ids('new'), ['second', 'primary', 'third'])
    assert.deepEqual(ids(), ['second', 'primary', 'third'])
    const releaseSecond = await hold(governor('second'), 1)
    assert.deepEqual(ids('new'), ['third', 'primary', 'second'])
    await hold(governor('third'), 1)
    assert.deepEqual(ids('new'), ['primary', 'second', 'third'], 'all full: priority order')
    releaseSecond()
    releasePrimary()
    assert.deepEqual(ids('new'), ['primary', 'second', 'third'])
  })

  test('(b) queued calls alone make a governor saturated', () => {
    const idle = createLlmConcurrencyGovernor({ minLimit: 1, initialLimit: 4 }).snapshot()
    assert.equal(isGovernorSaturated(idle), false)
    assert.equal(isGovernorSaturated({ ...idle, queued: 1 }), true)
    assert.equal(isGovernorSaturated({ ...idle, inFlight: 4 }), true)
    assert.equal(isGovernorSaturated({ ...idle, inFlight: 2 }, 1), false)
    assert.equal(isGovernorSaturated({ ...idle, inFlight: 2 }, 2), true)
  })

  test('(b) a demoted or cooling sibling is never a spill target', async () => {
    const { clock, router, governor, ids } = rig()
    await hold(governor('primary'), 1)
    router.recordFailure('second', { kind: 'stream_drop', startedAtMs: clock.t })
    assert.equal(ids('new')[0], 'third')
    router.recordFailure('third', { kind: 'stream_drop', startedAtMs: clock.t })
    assert.equal(ids('new')[0], 'primary')
  })

  test('(b) a spilled conversation keeps its warm sibling until the primary has a free permit', async () => {
    const { clock, router, governor, route, serve } = rig()
    serve('primary', 3_000)
    const releasePrimary = await hold(governor('primary'), 1)
    assert.equal(route('s').ordered[0]?.id, 'second')
    // Slow enough that the router would release the pin back to the primary.
    serve('second', 30_000, 's')
    assert.equal(router.getStickyProvider('s'), 'second')
    for (let turn = 0; turn < 3; turn += 1) {
      clock.t += HOLD_MS
      const routed = route('s')
      assert.equal(routed.failbackReleased, null)
      assert.equal(routed.ordered[0]?.id, 'second')
      serve('second', 30_000, 's')
    }
    releasePrimary()
    const released = route('s')
    assert.equal(released.failbackReleased?.reason, 'slow_fallback')
    assert.equal(released.ordered[0]?.id, 'primary')
  })

  test('(b) a spilled conversation of comparable speed stays warm after the primary frees up', async () => {
    const { governor, ids, serve } = rig()
    serve('primary', 3_000)
    const releasePrimary = await hold(governor('primary'), 1)
    serve('second', 3_000, 's')
    releasePrimary()
    assert.equal(ids('s')[0], 'second')
  })

  test('(c) a conversation warm on the primary stays there when it fills up', async () => {
    const { governor, ids, serve } = rig()
    serve('primary', 3_000, 'warm')
    await hold(governor('primary'), 1)
    void governor('primary').acquire()
    assert.equal(governor('primary').snapshot().queued, 1)
    assert.deepEqual(ids('warm'), ['primary', 'second', 'third'])
    assert.equal(ids('new')[0], 'second')
  })
})

describe('saturated primary pin', () => {
  const FLASH = [
    { id: 'primary', model: 'deepseek/deepseek-v4.1-flash-1017' },
    { id: 'second', model: 'DeepSeek-V4.1-Flash-1017' },
    { id: 'third', model: 'deepseek/deepseek-v4.1-flash-1017' },
  ]
  const servedPromptTokens = 98_000
  const prefillMs = estimatedColdPrefillMs(
    servedPromptTokens,
    SATURATED_PIN_SHIFT_PREFILL_TOKENS_PER_SECOND,
  )

  /** A conversation warm on a primary whose only permit is taken. */
  async function saturated(pool: readonly { id: string; model: string }[] = FLASH) {
    const base = rig()
    const { router, governor, serve } = base
    serve('primary', 3_000, 'warm')
    const releasePrimary = await hold(governor('primary'), 1)
    const turn = (lastPermitWaitMs: number) =>
      router.orderCandidates(pool, 'warm', id => isGovernorSaturated(governor(id).snapshot()), {
        lastPermitWaitMs,
        servedPromptTokens,
      })
    const lead = (lastPermitWaitMs: number) => turn(lastPermitWaitMs).ordered[0]?.id
    return { ...base, releasePrimary, turn, lead }
  }

  test('a 98,000-token conversation moves once after a 15 s wait and stays after a 5 s wait', async () => {
    const short = await saturated()
    const kept = short.turn(5_000)
    assert.equal(kept.ordered[0]?.id, 'primary')
    assert.equal(kept.saturationShift, null)

    const long = await saturated()
    const moved = long.turn(15_000)
    assert.equal(moved.ordered[0]?.id, 'second')
    assert.equal(moved.saturationShift?.estimatedColdPrefillMs, 12_250)
    long.serve('second', 3_000, 'warm')
    const next = long.turn(15_000)
    assert.equal(next.ordered[0]?.id, 'second')
    assert.equal(next.saturationShift, null)
  })

  test('the first-event timeout keeps the slower worst-case prefill rate', () => {
    assert.equal(estimatedColdPrefillMs(98_000), 39_200)
  })

  test('(a) a wait no longer than a cold prefill keeps the warm primary', async () => {
    const { turn, lead, releasePrimary } = await saturated()
    assert.equal(turn(0).saturationShift, null)
    assert.equal(lead(prefillMs), 'primary')
    releasePrimary()
    assert.equal(lead(prefillMs + 1), 'primary', 'nor does a past wait once a permit is free')
  })

  test('(b) a longer wait moves it once to the same model under another spelling, for good', async () => {
    const { router, governor, turn, serve } = await saturated()
    const shifted = turn(prefillMs + 1)
    assert.deepEqual(
      shifted.ordered.map(c => c.id),
      ['second', 'primary', 'third'],
    )
    assert.deepEqual(shifted.saturationShift, {
      ...{ fromProfileId: 'primary', toProfileId: 'second' },
      ...{ lastPermitWaitMs: prefillMs + 1, servedPromptTokens },
      estimatedColdPrefillMs: prefillMs,
    })
    serve('second', 3_000, 'warm')
    assert.equal(router.getStickyProvider('warm'), 'second')
    await hold(governor('second'), 1)
    for (let n = 0; n < 3; n += 1) {
      const next = turn(prefillMs * 10)
      assert.equal(next.saturationShift, null)
      assert.equal(next.ordered[0]?.id, 'second')
      serve('second', 3_000, 'warm')
    }
  })

  test('(b) the one shift stays spent after the pin returned to the primary', async () => {
    const { clock, governor, turn, lead, serve, releasePrimary } = await saturated()
    assert.equal(lead(prefillMs + 1), 'second')
    serve('second', 30_000, 'warm')
    clock.t += HOLD_MS
    assert.equal(turn(0).failbackReleased, null, 'never back onto a saturated primary')
    releasePrimary()
    assert.equal(turn(0).failbackReleased?.reason, 'slow_fallback')
    serve('primary', 3_000, 'warm')
    await hold(governor('primary'), 1)
    assert.equal(lead(prefillMs * 10), 'primary')
  })

  test('(b) a shift whose sibling failed is spent too', async () => {
    const { clock, router, lead, serve } = await saturated()
    assert.equal(lead(prefillMs + 1), 'second')
    router.recordFailure('second', { kind: 'stream_drop', startedAtMs: clock.t })
    serve('primary', 3_000, 'warm')
    assert.equal(lead(prefillMs + 1), 'primary')
  })

  test('(c) a demoted, cooling, saturated or slow sibling is never the target', async () => {
    const demoted = await saturated()
    demoted.router.recordFailure('second', { kind: 'stream_drop', startedAtMs: demoted.clock.t })
    assert.equal(demoted.router.getProviderState('second'), 'CLOSED')
    assert.equal(demoted.lead(prefillMs + 1), 'third')

    const cooling = await saturated()
    for (let n = 0; cooling.router.getProviderState('second') !== 'OPEN'; n += 1) {
      assert.ok(n < 20, 'repeated server errors open the circuit')
      cooling.clock.t += 1
      cooling.router.recordFailure('second', { kind: 'server', startedAtMs: cooling.clock.t })
    }
    assert.equal(cooling.lead(prefillMs + 1), 'third')

    const busy = await saturated()
    await hold(busy.governor('second'), 1)
    const releaseThird = await hold(busy.governor('third'), 1)
    assert.equal(busy.lead(prefillMs + 1), 'primary')
    releaseThird()
    assert.equal(busy.lead(prefillMs + 1), 'third', 'a refused shift is not spent')

    const slow = await saturated()
    slow.serve('second', 30_000)
    assert.equal(slow.lead(prefillMs + 1), 'third')
  })

  test('(d) a sibling of another model is never the target, warm or new', async () => {
    const [primary, second, third] = FLASH
    const other = { ...second!, model: 'another-model' }
    const alone = await saturated([primary!, other])
    assert.equal(alone.lead(prefillMs + 1), 'primary')
    const { router, governor, lead } = await saturated([primary!, other, third!])
    assert.equal(lead(prefillMs + 1), 'third')
    const fresh = (pool: readonly { id: string; model: string }[]) =>
      router.orderCandidates(pool, 'new', id => isGovernorSaturated(governor(id).snapshot()))
        .ordered[0]?.id
    assert.equal(fresh([primary!, other]), 'primary')
    assert.equal(fresh([primary!, other, third!]), 'third')
  })

  test('sameModelFamily: equal ids or two Flash spellings, never an unknown id', () => {
    assert.equal(sameModelFamily(FLASH[0]!.model, FLASH[1]!.model), true)
    assert.equal(sameModelFamily('m', 'm'), true)
    assert.equal(sameModelFamily('m', FLASH[0]!.model), false)
    assert.equal(sameModelFamily(undefined, undefined), false)
    assert.equal(sameModelFamily('m', undefined), false)
  })
})

/** The live driver over scripted profiles on simulated time. */
async function driverRig(t: TestContext, profileIds: readonly string[]) {
  const dir = storeScratchDir('kovo-governor-spillover-')
  const storage = openPrimedStore(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage)
  t.after(() => disposeRunScope(runId))
  const { signal } = new AbortController()
  const runtime = createSimRuntime(1)
  const { profiles, seams } = createSimProvider({
    ...{ seed: 1, latency: createSimTapes(1).latency, runtime },
    profiles: profileIds.map(id => ({ id, fault: () => undefined })),
    brain: () => ({ kind: 'text', label: 'served', text: 'the turn was served' }),
  })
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
  const turn = async (branchId: string, n = 1) => {
    const request: Option7TurnRequest = {
      asset: {
        ...{ assetId: 'asset', title: 'asset', score: 1 },
        ...{ routes: [], invariants: [], signals: [] },
      } as never,
      ...{ branchId, turn: n, toolNames: ['bash'] },
      messages: [
        { role: 'system', content: 'Verify the operation.' },
        { role: 'user', content: 'Dossier.' },
      ],
    }
    const result = await driver(request)
    await servedBy(result)
    return result
  }
  /** The persisted permit events, in grant order. */
  const permits = () =>
    storage
      .eventsAfter(runId, 0)
      .filter(e => e.kind === 'llm.permit_acquired')
      .map(e => e.detail as unknown as LlmPermitGrant & { profileId: string; branchId: string })
  const shifts = () =>
    storage
      .eventsAfter(runId, 0)
      .filter(e => e.kind === 'v9.option7.provider_saturated_pin_shift')
      .map(e => e.detail as unknown as ProviderSaturationShift & { turn: number })
  return {
    runtime,
    turn,
    permits,
    shifts,
    governor: (id: string) => llmConcurrencyGovernorFor(id, runtime),
  }
}

const LIMIT = LLM_CONCURRENCY_GOVERNOR_BOUNDS.initialLimit

describe('live turn driver', () => {
  test('conversations opened together spread over the free permits and stay where they were served', async t => {
    const { runtime, turn, permits, governor } = await driverRig(t, ['p1', 'p2'])
    await runtime.run(async () => {
      await hold(governor('p1'), LIMIT - 1)
      await Promise.all(['a', 'b', 'c'].map(branch => turn(branch)))
      const first = new Map(permits().map(p => [p.branchId, p.profileId]))
      assert.deepEqual([...first.values()].sort(), ['p1', 'p2', 'p2'])

      const release = await hold(governor('p1'), 1)
      const second = Promise.all(['a', 'b', 'c'].map(branch => turn(branch, 2)))
      await runtime.sleep(500, NEVER)
      release()
      await second
      assert.equal(permits().length, 6)
      for (const { branchId, profileId } of permits().slice(3))
        assert.equal(profileId, first.get(branchId))
    })
  })

  test('a conversation that queued longer than a cold prefill leaves the full primary once', async t => {
    const { runtime, turn, permits, shifts, governor } = await driverRig(t, ['p1', 'p2'])
    /** One turn that queues `waitMs` behind a full primary (or is served elsewhere at once). */
    const behindFullPrimary = async (n: number, waitMs: number) => {
      const release = await hold(governor('p1'), LIMIT)
      const served = turn('a', n)
      await runtime.sleep(waitMs, NEVER)
      release()
      await served
    }
    await runtime.run(async () => {
      await turn('a', 1)
      await behindFullPrimary(2, 700)
      await turn('a', 3) // granted at once: the earlier wait no longer counts
      await behindFullPrimary(4, 700)
      assert.equal(shifts().length, 0)
      await behindFullPrimary(5, 5_000)
      await behindFullPrimary(6, 5_000)
      await turn('a', 7)
    })
    assert.deepEqual(
      permits().map(p => [p.profileId, p.permitWaitMs]),
      [
        ['p1', 0],
        ['p1', 700],
        ['p1', 0],
        ['p1', 700],
        ['p2', 0],
        ['p2', 0],
        ['p2', 0],
      ],
    )
    const [shift, ...more] = shifts()
    assert.deepEqual(more, [])
    assert.deepEqual(
      [shift?.turn, shift?.fromProfileId, shift?.toProfileId, shift?.lastPermitWaitMs],
      [5, 'p1', 'p2', 700],
    )
    assert.ok(shift!.servedPromptTokens > 0 && shift!.estimatedColdPrefillMs < 700)
  })

  test('(d) every call persists its permit wait and the governor it found', async t => {
    const { runtime, turn, permits, governor } = await driverRig(t, ['p1'])
    await runtime.run(async () => {
      const release = await hold(governor('p1'), LIMIT)
      const turns = Promise.all([turn('a'), turn('b')])
      await runtime.sleep(700, NEVER)
      release()
      const waited = (await turns).map(a => readTurnLlmCounters(a)?.[LLM_COUNTERS.permitWaitMs])
      assert.deepEqual(waited, [700, 700])
    })
    const recorded = permits()
    assert.deepEqual(
      recorded,
      ['a', 'b'].map((branchId, governorQueued) => ({
        ...{ assetId: 'asset', branchId, turn: 1, profileId: 'p1' },
        // The store redacts every session id, so the branch names the conversation.
        sessionId: '[redacted]',
        permitWaitMs: 700,
        governorLimit: LIMIT,
        governorQueued,
      })),
    )
  })
})

test('(d) openProfileStream reports the wait behind a one-permit governor to its caller, attempt and telemetry', async () => {
  const clock = { t: 5_000 }
  const runtime = { ...liveHostRuntime, monotonicNow: () => clock.t }
  const governor = createLlmConcurrencyGovernor({ minLimit: 1, initialLimit: 1, runtime })
  const { profiles, seams } = createSimProvider({
    ...{ seed: 1, latency: createSimTapes(1).latency, runtime: createSimRuntime(1) },
    profiles: [{ id: 'p1', fault: () => undefined }],
    brain: () => ({ kind: 'text', label: 'unused', text: 'unused' }),
  })
  const telemetry: ProviderUsageTelemetryInput[] = []
  const grants: LlmPermitGrant[] = []
  const open = () =>
    openProfileStream(
      profiles[0]!,
      'permit-wait',
      {
        ...{ governor, runtime },
        timeouts: { kind: 'explicit', firstEventMs: 30_000, idleMs: 30_000, totalMs: 60_000 },
        onPermitGranted: grant => grants.push(grant),
        onTelemetry: event => telemetry.push(event),
      },
      { ...seams, fetch: async () => Promise.reject(new DOMException('late', 'TimeoutError')) },
      {
        method: 'stream',
        transcript: normalizeContext({
          systemPrompt: 'Permit wait.',
          messages: [{ role: 'user', content: 'ping', timestamp: 0 }],
        }),
        streamOptions: {},
      },
    )
  const first = granted(await open())
  const pending = open()
  await flush()
  assert.equal(governor.snapshot().queued, 1)
  clock.t += 1_234
  first.release()
  const second = granted(await pending)
  const waited = { permitWaitMs: 1_234, governorLimit: 1, governorQueued: 0 }
  assert.deepEqual(grants, [{ ...waited, permitWaitMs: 0 }, waited])
  assert.deepEqual(second.attempt.permit, waited)
  await Promise.all([first.stream.result(), second.stream.result()])
  second.release()
  assert.deepEqual(
    telemetry.map(e => e.permitWaitMs),
    [0, 1_234],
  )
  assert.equal(telemetry[1]?.governorLimit, 1)
  assert.equal(telemetry[1]?.governorQueued, 0)
})
