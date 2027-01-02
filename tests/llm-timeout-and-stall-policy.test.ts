/**
 * Provider failover storm policy: one slow but healthy model reply must not cost a failover, a run-wide cooldown, or a
 * KV-warm session. The real turn driver, provider pool and run circuit run on simulated time; only the model is scripted.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { after, describe, test, type TestContext } from 'node:test'
import type { FaultPlan } from '../scripts/lib/synth-llm/types.ts'
import {
  PROVIDER_FAILOVER_WINDOW_BOUNDS,
  RUN_SHARED_COOLDOWN_POLICY,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { decideProfileCooldown } from '../src/server/runtime/llm/failure-policy.ts'
import { llmConcurrencyGovernorFor } from '../src/server/runtime/llm/llm-concurrency-governor.ts'
import {
  privateModelProfiles,
  recordProfileFailure,
  saveModelProfile,
  selectProfilePool,
} from '../src/server/runtime/llm/model-settings.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/runtime/llm/provider-circuit.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { createSimProvider, createSimTapes } from './sim/sim-provider.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { servedBy as servedTurn } from './helpers/served-turn.ts'

const env = withEnv({
  KOVO_OFFLINE: undefined,
  KOVO_NETWORK_FIXTURE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
})
after(() => env[Symbol.dispose]())

const NEVER = new AbortController().signal
const firstTokenPause = (ms: number): FaultPlan => ({ http: { kind: 'ttfb_stall', ms } })
const midStreamPause = (ms: number): FaultPlan => ({ sse: { kind: 'idle_stall', ms } })

function scratchStore(t: TestContext) {
  const dir = storeScratchDir('kovo-stall-policy-')
  const store = openPrimedStore(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return store
}

/** The fault of every request of one profile, or of its `n`-th (1-based) request. */
type FaultScript = FaultPlan | undefined | ((n: number) => FaultPlan | undefined)

/** The live driver over scripted profiles (priority = key order); a plain fault applies to every request of its profile. */
async function rig(t: TestContext, faults: Readonly<Record<string, FaultScript>>) {
  const storage = scratchStore(t)
  const { runId } = await setupApprovedRun(storage)
  t.after(() => disposeRunScope(runId))
  const hopCauses: unknown[] = []
  const persistEvent = storage.event.bind(storage)
  storage.event = (id, type, message, data) => {
    if (type === 'v9.option7.provider_failover')
      hopCauses.push((data as { failoverCause: unknown }).failoverCause)
    return persistEvent(id, type, message, data)
  }
  const runtime = createSimRuntime(1)
  const provider = createSimProvider({
    seed: 1,
    latency: createSimTapes(1).latency,
    runtime,
    profiles: Object.entries(faults).map(([id, fault]) => ({
      id,
      fault: typeof fault === 'function' ? fault : () => fault,
    })),
    brain: () => ({ kind: 'text', label: 'served', text: 'the turn was served' }),
  })
  const driver = createV9TurnDriver({
    runtime,
    storage,
    providerSeams: provider.seams,
    signal: NEVER,
    run: storage.run(runId),
    pool: provider.profiles,
    secrets: [],
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: createStallCreditedRunTimeHorizon({
      baseDeadlineMs: runtime.wallNow() + 3_600_000,
      maxDurationMs: 3_600_000,
      signal: NEVER,
      runtime,
    }),
    checkRunLimit: () => null,
    assertRunLimit: () => undefined,
  })
  const request: Option7TurnRequest = {
    asset: {
      assetId: 'asset',
      title: 'asset',
      score: 1,
      routes: [],
      invariants: [],
      signals: [],
    } as never,
    branchId: 'worker',
    turn: 1,
    toolNames: ['bash'],
    messages: [
      { role: 'system', content: 'Verify the operation.' },
      { role: 'user', content: 'Dossier.' },
    ],
  }
  return {
    circuit: runProviderCircuit(runId),
    /** `failoverCause` of every hop, in order. */
    hopCauses,
    permits: (profileId: string) => llmConcurrencyGovernorFor(profileId, runtime).snapshot(),
    /** Serve one turn; the profiles that received a request, in order. */
    async servedBy(): Promise<readonly string[]> {
      await servedTurn(runtime.run(() => driver(request)))
      return provider.requests.map(r => r.profileId)
    },
  }
}

describe('live turn windows', () => {
  test('a lone profile may pause 48s before its first token', async t => {
    const { servedBy } = await rig(t, { p1: firstTokenPause(48_000) })
    assert.deepEqual(await servedBy(), ['p1'])
  })

  test('with every sibling cooling, a 50s pause is served instead of switching to a cooling profile', async t => {
    const { circuit, servedBy } = await rig(t, {
      p1: firstTokenPause(50_000),
      p2: firstTokenPause(50_000),
    })
    for (const id of ['p1', 'p2'])
      for (let i = 0; i < 3; i++) circuit.recordFailure(id, { kind: 'server', status: 503 })
    assert.equal(circuit.getProviderState('p2'), 'OPEN')
    assert.deepEqual(await servedBy(), ['p1'])
  })

  test('control: a routable backup still takes over from a 50s silent lead', async t => {
    const { servedBy } = await rig(t, { p1: firstTokenPause(50_000), p2: undefined })
    assert.deepEqual(await servedBy(), ['p1', 'p2'])
  })

  test('an 18s served p99 floors the idle switch window past a 14s mid-stream pause', async t => {
    assert.ok(PROVIDER_FAILOVER_WINDOW_BOUNDS.tiers.fast.idleSwitchMs < 14_000)
    const { circuit, servedBy } = await rig(t, { p1: midStreamPause(14_000), p2: undefined })
    circuit.recordSuccess('p1', undefined, { latencyMs: 18_000 })
    assert.deepEqual(await servedBy(), ['p1'])
  })

  test('control: without that latency history the same pause switches to the backup', async t => {
    const { servedBy } = await rig(t, { p1: midStreamPause(14_000), p2: undefined })
    assert.deepEqual(await servedBy(), ['p1', 'p2'])
  })
})

describe('one provider attempt per hop', () => {
  const limitedFor = (seconds: number): FaultPlan => ({
    http: { kind: 'http_429', retryAfter: 'numeric', seconds },
  })
  const rateLimited = limitedFor(1)

  for (const [name, fault, sends] of [
    ['costs one request', limitedFor(30), 1],
    ['with a short Retry-After costs one retry', rateLimited, 2],
  ] as const)
    test(`a faulted lead ${name}, shrinks its own limit, and hands over`, async t => {
      const { hopCauses, permits, servedBy } = await rig(t, { p1: fault, p2: undefined })
      assert.deepEqual(await servedBy(), [...Array<string>(sends).fill('p1'), 'p2'])
      assert.deepEqual(hopCauses, ['provider_fault'])
      const [lead, backup] = [permits('p1'), permits('p2')]
      assert.deepEqual([lead.permitsGranted, lead.inFlight, lead.decreases], [sends, 0, sends])
      assert.deepEqual([backup.permitsGranted, backup.inFlight, backup.decreases], [1, 0, 0])
    })

  test('a lone profile is re-sent as a retry, releasing its permit between attempts', async t => {
    const { hopCauses, permits, servedBy } = await rig(t, {
      p1: n => (n === 1 ? rateLimited : undefined),
    })
    assert.deepEqual(await servedBy(), ['p1', 'p1'])
    assert.deepEqual(hopCauses, ['same_profile_retry'])
    assert.deepEqual([permits('p1').permitsGranted, permits('p1').inFlight], [2, 0])
  })
})

describe('run-shared circuit', () => {
  const POOL = [{ id: 'lead' }, { id: 'fallback' }] as const
  const SESSION = 'run:asset:worker'
  function runShared() {
    const clock = { t: 1_000_000 }
    const router = new ProviderCircuitBreakerRouter({
      ...RUN_SHARED_COOLDOWN_POLICY,
      now: () => clock.t,
    })
    const stall = (stallDurationMs: number) => {
      const startedAtMs = clock.t
      clock.t += stallDurationMs
      router.recordFailure('lead', {
        kind: 'stall_timeout',
        isStallTimeout: true,
        stallDurationMs,
        startedAtMs,
      })
    }
    return { clock, router, stall }
  }

  test('no tier switch window can reach the one-stall trip', () => {
    for (const w of Object.values(PROVIDER_FAILOVER_WINDOW_BOUNDS.tiers))
      assert.ok(RUN_SHARED_COOLDOWN_POLICY.stallTimeoutMs >= w.firstEventSwitchMs + w.idleSwitchMs)
  })

  test('one 41s stall after a 4.5s turn only demotes; a second independent stall opens', () => {
    const { clock, router, stall } = runShared()
    router.recordSuccess('lead', undefined, { latencyMs: 4_500 })
    stall(41_000)
    assert.equal(router.getProviderState('lead'), 'CLOSED')
    assert.deepEqual(router.orderCandidates(POOL).failbackDemoted, {
      profileId: 'lead',
      toProfileId: 'fallback',
    })
    clock.t += 1
    stall(41_000)
    assert.equal(router.getProviderState('lead'), 'OPEN')
  })

  test('a healthy fallback pin survives 180s after the lead recovers; a slow one is released', () => {
    const { clock, router, stall } = runShared()
    router.recordSuccess('lead', SESSION, { latencyMs: 5_000 })
    stall(20_000)
    router.recordSuccess('fallback', SESSION, { latencyMs: 6_000 })
    clock.t += 180_000
    const kept = router.orderCandidates(POOL, SESSION)
    assert.equal(kept.failbackDemoted, null, 'the lead is a healthy failback target again')
    assert.equal(kept.failbackReleased, null)
    assert.equal(kept.ordered[0]?.id, 'fallback')
    for (let i = 0; i < 3; i++) router.recordSuccess('fallback', SESSION, { latencyMs: 30_000 })
    const released = router.orderCandidates(POOL, SESSION)
    assert.equal(released.failbackReleased?.reason, 'slow_fallback')
    assert.equal(released.ordered[0]?.id, 'lead')
  })
})

describe('persisted profile health', () => {
  const stallAt = (streak: number) =>
    decideProfileCooldown({
      now: 0,
      hard: false,
      kind: 'stall',
      burstExhausted: false,
      streak,
      retryAfterMs: null,
      cooldownUntilMs: null,
    })

  test('the first stall is half-open, a consecutive one opens and escalates', () => {
    assert.equal(stallAt(1).healthState, 'half_open')
    assert.equal(stallAt(2).healthState, 'open')
    assert.ok(stallAt(2).cooldownUntil > stallAt(1).cooldownUntil)
  })

  const savedProfile = (storage: ReturnType<typeof scratchStore>) =>
    saveModelProfile(
      {
        name: 'stalling',
        endpoint: 'https://models.kovo-sim.example/v1',
        model: 'vendor/model-x',
        protocol: 'responses',
        key: 'sk-fixture-stall-policy',
      },
      storage,
      { skipConnectionCheck: true },
    )

  test('one stall keeps the profile selectable; the second removes it', async t => {
    const storage = scratchStore(t)
    const { id } = await savedProfile(storage)
    const selectable = () => selectProfilePool(privateModelProfiles(storage)).some(p => p.id === id)
    recordProfileFailure(id, 'stalled', false, storage, { kind: 'stall' })
    assert.equal(selectable(), true)
    recordProfileFailure(id, 'stalled', false, storage, { kind: 'stall' })
    assert.equal(selectable(), false)
  })

  test('32 concurrent profile failures do not stall the event loop', async t => {
    const storage = scratchStore(t)
    const { id } = await savedProfile(storage)
    const startedAt = performance.now()
    await Promise.all(
      Array.from({ length: 32 }, async () => {
        await new Promise<void>(resolve => setImmediate(resolve))
        recordProfileFailure(id, 'stalled', false, storage, { kind: 'stall' })
      }),
    )
    await new Promise<void>(resolve => setImmediate(resolve))
    // The whole burst is one bound on the longest time any timer could have been held up.
    const burstMs = performance.now() - startedAt
    assert.equal(privateModelProfiles(storage).find(p => p.id === id)?.healthState, 'open')
    checkPerfBudget({
      file: import.meta.filename,
      name: 'profile failure burst lag',
      ms: burstMs,
      budgetMs: 50,
    })
  })
})
