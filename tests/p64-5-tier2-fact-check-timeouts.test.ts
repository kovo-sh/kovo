/**
 * Rung-1 (<5s, `$0`, simulated time or a loopback model): one stalled Tier 2 call never holds the pass until its wall.
 * The fact check gets a judge's windows, a lone profile's re-sends are bounded, sibling drivers share what they learn, a
 * cooldown wait keeps the registered pool bound, the probe's bodies are sent once, and zero progress ends a conversation.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { after, describe, test, type TestContext } from 'node:test'
import type { FaultPlan } from '../scripts/lib/synth-llm/types.ts'
import {
  LLM_POOL_COOLDOWN_WAIT_BOUNDS,
  RUN_SHARED_COOLDOWN_POLICY,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { awaitCoolingSibling } from '../src/server/engine/live-turn-cooldown-wait.ts'
import {
  createTurnDriverSubstrate,
  createV9TurnDriver,
  resolveV9TurnTimeouts,
  type V9TurnDriverDeps,
} from '../src/server/engine/live-turn-driver.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { resolveProviderRuntimePolicy } from '../src/server/provider-runtime-policy.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { HardFailedProfiles } from '../src/server/runtime/llm/pool-hard-failures.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/runtime/llm/provider-circuit.ts'
import { defaultMaxTransportRetries } from '../src/server/runtime/llm/provider-core-options.ts'
import { ProviderFailureError } from '../src/server/runtime/llm/provider.ts'
import { defenseCaseDocOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  SPAN_CLAIM_TOOL,
  SPAN_CLAIM_TOOL_NAME,
  spanClaimProbeOf,
} from '../src/server/verify/policy-corroboration/span-claim-check.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { close, CONVICTS, liveBinder, modelServer, SHELL } from './helpers/post-loop-close.ts'
import { ROTATE } from './helpers/review-lead-premise-fixture.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { createSimProvider, createSimTapes } from './sim/sim-provider.ts'
import { createSimRuntime } from './sim/sim-runtime.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { providerFailureOf, servedBy } from './helpers/served-turn.ts'

const env = withEnv({
  KOVO_OFFLINE: undefined,
  KOVO_NETWORK_FIXTURE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
})
after(() => env[Symbol.dispose]())

const NEVER = new AbortController().signal
const HOUR_MS = 3_600_000
const STALL: FaultPlan = { http: { kind: 'ttfb_stall', ms: HOUR_MS } }

async function rig(
  t: TestContext,
  faults: Readonly<Record<string, (n: number) => FaultPlan | undefined>>,
) {
  const dir = storeScratchDir('kovo-p64-5-')
  const storage = openPrimedStore(dir)
  const { runId } = await setupApprovedRun(storage)
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const hopCauses: unknown[] = []
  const persistEvent = storage.event.bind(storage)
  storage.event = (id, type, message, data) => {
    if (type === 'v9.option7.provider_failover')
      hopCauses.push((data as { failoverCause: unknown }).failoverCause)
    return persistEvent(id, type, message, data)
  }
  const runtime = createSimRuntime(1)
  const provider = createSimProvider({
    ...{ seed: 1, latency: createSimTapes(1).latency, runtime },
    profiles: Object.entries(faults).map(([id, fault]) => ({ id, fault })),
    brain: () => ({ kind: 'text', label: 'served', text: 'the turn was served' }),
  })
  const shared: V9TurnDriverDeps = {
    ...{ runtime, storage, providerSeams: provider.seams, signal: NEVER },
    ...{ run: storage.run(runId), pool: provider.profiles, secrets: [] },
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: createStallCreditedRunTimeHorizon({
      ...{ baseDeadlineMs: runtime.wallNow() + HOUR_MS, maxDurationMs: HOUR_MS },
      ...{ signal: NEVER, runtime },
    }),
    ...{ checkRunLimit: () => null, assertRunLimit: () => undefined },
  }
  const requestOf = (branchId: string, content = 'Case.', tool = 'bash'): Option7TurnRequest => ({
    asset: { assetId: 'asset' } as never,
    ...{ branchId, turn: 1, toolNames: [tool] },
    messages: [
      { role: 'system', content: 'Verify the operation.' },
      { role: 'user', content },
    ],
  })
  return { shared, runtime, provider, requestOf, hopCauses }
}

describe('the declared purpose decides the windows', () => {
  const profile = createSimProvider({
    ...{ seed: 1, latency: createSimTapes(1).latency, runtime: createSimRuntime(1) },
    profiles: [{ id: 'p', fault: () => undefined }],
    brain: () => ({ kind: 'text', label: 'served', text: 'x' }),
  }).profiles[0]!

  test('a judge gets its registered policy, a caller that declares nothing keeps the worker one', () => {
    for (const thinkingLevel of ['off', 'medium', 'high'] as const) {
      const candidate = { ...profile, thinkingLevel }
      const judge = resolveV9TurnTimeouts(candidate, HOUR_MS, undefined, {
        purpose: 'dedupe-judge',
      })
      const policy = resolveProviderRuntimePolicy(candidate, {
        ...{ role: 'tactical', purpose: 'dedupe-judge' },
      })
      assert.equal(judge.firstEventTimeoutMs, policy.firstEventTimeoutMs, thinkingLevel)
      assert.equal(judge.idleTimeoutMs, policy.idleTimeoutMs, thinkingLevel)
      const worker = resolveV9TurnTimeouts(candidate, HOUR_MS)
      assert.equal(worker.totalTimeoutMs, 600_000)
      assert.ok(judge.totalTimeoutMs < worker.totalTimeoutMs, thinkingLevel)
      const backed = resolveV9TurnTimeouts(candidate, HOUR_MS, undefined, {
        ...{ purpose: 'dedupe-judge', hasBackup: true },
      })
      assert.ok(backed.firstEventTimeoutMs <= judge.firstEventTimeoutMs, 'a backup never widens it')
    }
    const fast = resolveV9TurnTimeouts(profile, HOUR_MS, undefined, { purpose: 'dedupe-judge' })
    assert.deepEqual([fast.firstEventTimeoutMs, fast.idleTimeoutMs], [30_000, 30_000])
  })

  test('on the wire: a stalled report_span_check turn is cut at the judge window', async t => {
    const r = await rig(t, { only: () => STALL })
    const driver = createV9TurnDriver({
      ...r.shared,
      ...{ tools: [SPAN_CLAIM_TOOL], purpose: 'dedupe-judge', maxTransportRetries: 0 },
    })
    const from = r.runtime.monotonicNow()
    await providerFailureOf(
      r.runtime.run(() => driver(r.requestOf('check', 'Case.', SPAN_CLAIM_TOOL_NAME))),
    )
    const tookMs = r.runtime.monotonicNow() - from
    assert.ok(tookMs >= 30_000 && tookMs < 60_000, `${tookMs}`)
  })
})

describe('a lone profile that keeps stalling', () => {
  test('fails typed once the registered retries are spent', async t => {
    const r = await rig(t, { only: () => STALL })
    const driver = createV9TurnDriver({
      ...r.shared,
      maxTransportRetries: defaultMaxTransportRetries,
    })
    const failure = await providerFailureOf(r.runtime.run(() => driver(r.requestOf('lead'))))
    assert.equal(failure.kind, 'stall')
    assert.equal(r.provider.requests.length, defaultMaxTransportRetries + 1)
    assert.ok(r.shared.horizon.remainingMs() > HOUR_MS / 2, 'most of the wall is left')
  })

  test('TWIN: it recovers within the retries, and without a budget it is re-sent as before', async t => {
    const within = await rig(t, {
      only: n => (n <= defaultMaxTransportRetries ? STALL : undefined),
    })
    const bounded = createV9TurnDriver({
      ...within.shared,
      maxTransportRetries: defaultMaxTransportRetries,
    })
    await servedBy(within.runtime.run(() => bounded(within.requestOf('lead'))))

    const past = await rig(t, { only: n => (n <= 4 ? STALL : undefined) })
    const unbounded = createV9TurnDriver(past.shared)
    await servedBy(past.runtime.run(() => unbounded(past.requestOf('lead'))))
    assert.equal(past.provider.requests.length, 5)
  })
})

test('drivers of one pass share a substrate, so one stall preempts the silent sibling', async t => {
  /** Served turns first, so one stall that outlasts them all opens the circuit. */
  const SERVED = 20
  const hopsWith = async (isShared: boolean): Promise<readonly unknown[]> => {
    const r = await rig(t, {
      first: n => (n <= SERVED ? undefined : STALL),
      second: () => undefined,
    })
    const deps = isShared
      ? { ...r.shared, substrate: createTurnDriverSubstrate(r.shared, 'judging') }
      : r.shared
    const driverOf = (firstEventTimeoutMs: number) =>
      createV9TurnDriver({ ...deps, turnTimeouts: { firstEventTimeoutMs } })
    // Both windows are past the silence one stall needs to open the run circuit on its own.
    const { stallTimeoutMs } = RUN_SHARED_COOLDOWN_POLICY
    const [slow, quick] = [driverOf(stallTimeoutMs * 2), driverOf(stallTimeoutMs + 1_000)]
    await r.runtime.run(async () => {
      for (let i = 0; i < SERVED; i += 1) await servedBy(quick(r.requestOf(`served${i}`)))
      const waiting = slow(r.requestOf('waiting'))
      await r.runtime.sleep(1_000, NEVER)
      await Promise.all([waiting, quick(r.requestOf('stalls-first'))])
    })
    return r.hopCauses
  }
  assert.deepEqual(await hopsWith(true), ['provider_fault', 'sibling_preemption'])
  assert.deepEqual(await hopsWith(false), ['provider_fault', 'provider_fault'])
})

test('a cooling sibling is waited for at most the registered pool wait', async t => {
  const r = await rig(t, { tried: () => undefined, cooling: () => undefined })
  const waitFor = (retryAfterMs: number) => {
    const circuit = new ProviderCircuitBreakerRouter({ now: r.runtime.monotonicNow })
    for (let i = 0; i < 5; i += 1)
      circuit.recordFailure('cooling', { kind: 'rate_limited', status: 429, retryAfterMs })
    const cooldownMs = circuit.cooldownRemainingMs('cooling')
    return {
      cooldownMs,
      wait: () =>
        awaitCoolingSibling({
          ...r.shared,
          ...{ req: r.requestOf('lead'), circuit, pool: r.shared.pool, tried: new Set(['tried']) },
          hardFailed: new HardFailedProfiles(r.runtime),
        }),
    }
  }
  const { maxTotalWaitMs } = LLM_POOL_COOLDOWN_WAIT_BOUNDS
  const long = waitFor(maxTotalWaitMs * 2)
  assert.ok(long.cooldownMs > maxTotalWaitMs && long.cooldownMs < r.shared.horizon.remainingMs())
  const short = waitFor(maxTotalWaitMs / 2)
  assert.ok(short.cooldownMs > 0 && short.cooldownMs < maxTotalWaitMs, `${short.cooldownMs}`)
  await r.runtime.run(async () => {
    assert.equal(await long.wait(), null)
    const served = await short.wait()
    assert.ok(served !== null && served.waitedMs <= maxTotalWaitMs)
    assert.deepEqual(
      served.next.map(p => p.id),
      ['cooling'],
    )
  })
})

test('the probe’s bodies are stated once, and every other step keeps its own', () => {
  const doc = defenseCaseDocOf({
    lead: { method: 'POST', pathTemplate: ROTATE },
    ...{ snapshot: stripped(), secrets: [], observedDenials: [] },
    draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
  })
  const probe = spanClaimProbeOf(doc)
  assert.ok(probe !== null)
  const row = doc.exchanges.find(r => r.slot === 'probe')!
  assert.deepEqual([probe.request, probe.response], [row.request, row.response])
  assert.equal(probe.timeline.length, doc.exchanges.length)
  for (const step of probe.timeline) {
    const own = doc.exchanges.find(r => r.step === step.step)!
    if (step.slot === 'probe') {
      const {
        step: at,
        exchangeId,
        method,
        path,
        status,
      } = doc.timeline.find(s => s.step === step.step)!
      assert.deepEqual(step, {
        ...{ step: at, exchangeId, slot: 'probe', method, path, status, party: row.party },
        ...{ fork: 'unattested', database: 'unattested' },
        same_as_top_level_probe: true,
      })
    } else {
      assert.ok('request' in step)
      assert.deepEqual([step.request, step.response], [own.request, own.response])
    }
  }
})

describe('a verdict sent back again with nothing read in between', () => {
  const MALFORMED = { text: '', calls: [{ name: 'submit_verdict', arguments: {} }] }
  const READS = { text: '', calls: [SHELL] }
  const VALID = {
    text: '',
    calls: [
      {
        name: 'submit_verdict',
        arguments: (CONVICTS as { args: Record<string, unknown> }).args,
      },
    ],
  }
  const REPORT = {
    text: '',
    calls: [
      { name: SPAN_CLAIM_TOOL_NAME, arguments: { contradictions: [], verdict: 'consistent' } },
    ],
  }
  const outcomesOver = async (t: TestContext, replies: Parameters<typeof modelServer>[1]) => {
    const { bodies, profile } = await modelServer(t, replies)
    const s = await closeScan(t)
    s.seal(stripped())
    await close(s, liveBinder(profile))
    const end = s.storage
      .eventsAfter(s.runId, 0)
      .find(e => e.kind === TIER2_JUDGED_EVENT.settled || e.kind === TIER2_JUDGED_EVENT.failed)
    return { calls: bodies.length, outcomes: end?.detail['outcomes'] }
  }

  test('ends the conversation unfinished: an abstain, never a fault', async t => {
    assert.deepEqual(await outcomesOver(t, [MALFORMED]), {
      calls: 2,
      outcomes: { 'abstain.malformed_reply': 1 },
    })
  })

  test('two verdict calls in one turn are one rejection, not a repeat', async t => {
    const twice = { text: '', calls: [...MALFORMED.calls, ...MALFORMED.calls] }
    assert.deepEqual(await outcomesOver(t, [twice, VALID, REPORT]), {
      calls: 3,
      outcomes: { judged: 1 },
    })
  })

  test('TP twin: a read in between is progress, and the corrected verdict still judges', async t => {
    const replies = [MALFORMED, READS, MALFORMED, READS, VALID, REPORT]
    assert.deepEqual(await outcomesOver(t, replies), { calls: 6, outcomes: { judged: 1 } })
  })
})
