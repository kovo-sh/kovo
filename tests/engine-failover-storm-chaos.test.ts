/**
 * BL-5 engine failover storm chaos ($0, loopback only): ONE run-shared failover/backoff state machine
 * (`ProviderCircuitBreakerRouter` with its `failback` demotion stage) under concurrent transient stream drops and
 * stall-timeout storms across parallel workers.
 *
 *   1. Pure router (injected clock): one blip that drops / stalls N parallel in-flight siblings is ONE strike, so it
 *      never opens the circuit, never re-trips a `HALF_OPEN` circuit after the cooldown, and never escalates the
 *      cooldown; a demotion never sheds a profile (no `allOpenFallback`); a dead endpoint still trips on sequential
 *      independent faults and is isolated without touching its healthy sibling.
 *   2. Live `createV9TurnDriver` over Synth-LLM `/v1/responses` SSE sessions: 8 parallel workers x 3 turns with stream
 *      drops + first-event stalls injected on both profiles complete every turn (no dropped findings), emit zero
 *      `provider_cooldown_all_open` / `provider_cooldown_skip` storms, fail over exactly once per injected fault, and
 *      re-send byte-identical request prefixes across every retry / failover hop of a turn (KV-cache invariant).
 */
import assert from 'node:assert/strict'
import test, { after } from 'node:test'
import type { SynthPolicy } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import type { FaultPlan, SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import { RUN_SHARED_COOLDOWN_POLICY } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import type { ContextMessage, Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import {
  ProviderCircuitBreakerRouter,
  type ProviderCircuitFailureInput,
} from '../src/server/engine/provider-circuit-breaker.ts'
import type { ProviderFailbackEvent } from '../src/server/engine/provider-failback-demotion.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import { createSynthTurnDriver } from './helpers/synth-turn-driver.ts'
import { withEnv } from './helpers/with-env.ts'

const env = withEnv({
  KOVO_ALLOW_LOCAL_MODEL: '1',
  KOVO_OFFLINE: undefined,
  KOVO_PROVIDER_NO_TOKEN_MS: undefined,
})
after(() => env[Symbol.dispose]())

const POOL = [{ id: 'a' }, { id: 'b' }] as const
const failback = RUN_SHARED_COOLDOWN_POLICY.failback

function runShared(): { clock: { t: number }; router: ProviderCircuitBreakerRouter } {
  const clock = { t: 10_000_000 }
  const router = new ProviderCircuitBreakerRouter({
    ...RUN_SHARED_COOLDOWN_POLICY,
    now: () => clock.t,
  })
  return { clock, router }
}

const drop = (startedAtMs: number): ProviderCircuitFailureInput => ({
  kind: 'stream_drop',
  startedAtMs,
})
const stall = (startedAtMs: number, stallDurationMs: number): ProviderCircuitFailureInput => ({
  kind: 'stall_timeout',
  isStallTimeout: true,
  stallDurationMs,
  startedAtMs,
})

/** One blip: `n` siblings sent at `sentAtMs` (+i) all fail, alternating stream drops and first-event stalls. */
function blip(
  clock: { t: number },
  router: ProviderCircuitBreakerRouter,
  profileId: string,
  n: number,
): ProviderFailbackEvent[] {
  const sentAtMs = clock.t
  const events: ProviderFailbackEvent[] = []
  clock.t += 300
  for (let i = 0; i < n; i++) {
    clock.t += 1
    const f = i % 2 === 0 ? drop(sentAtMs + i) : stall(sentAtMs + i, clock.t - sentAtMs)
    events.push(...router.recordFailure(profileId, f))
  }
  return events
}

test('one blip across 16 parallel siblings is ONE strike: no trip, no all-open, the profile is only demoted', () => {
  const { clock, router } = runShared()
  const aEvents = blip(clock, router, 'a', 16)
  assert.equal(
    router.getProviderState('a'),
    'CLOSED',
    'a transient blip never opens the run-wide circuit',
  )
  assert.equal(
    router.getSnapshot().providers.a?.windowErrors,
    1,
    'overlapping siblings are the same episode',
  )
  assert.deepEqual(
    aEvents.map(e => e.kind),
    ['demoted'],
    'one typed demotion per episode, not one per sibling',
  )
  // Every sibling fails over to b, which then blips too: both are demoted, neither is shed.
  const bEvents = blip(clock, router, 'b', 16)
  assert.equal(router.getProviderState('b'), 'CLOSED')
  assert.equal(bEvents.length, 1)
  const routed = router.orderCandidates(POOL)
  assert.equal(routed.allOpenFallback, false, 'demotions never make every profile un-routable')
  assert.deepEqual(
    routed.ordered.map(c => c.id),
    ['a', 'b'],
    'all-demoted: the earliest-expiring demotion leads (fail-available)',
  )
  assert.equal(router.getSnapshot().totals.trips, 0)
  assert.equal(router.getSnapshot().totals.allOpenFallbacks, 0)
})

test('in-flight siblings landing after the cooldown never re-trip the HALF_OPEN circuit or escalate it', () => {
  const { clock, router } = runShared()
  const inFlightSentAtMs = clock.t
  // Two INDEPENDENT stalls (the second sent after the first was observed) trip the stall circuit.
  clock.t += 40_000
  router.recordFailure('a', stall(inFlightSentAtMs, 40_000))
  const secondSentAtMs = clock.t + 1
  clock.t += 40_001
  router.recordFailure('a', stall(secondSentAtMs, 40_000))
  assert.equal(router.getProviderState('a'), 'OPEN')
  const tripCooldownMs = router.cooldownRemainingMs('a')
  assert.equal(tripCooldownMs, RUN_SHARED_COOLDOWN_POLICY.stallCooldownMs)

  // The storm: 12 siblings sent before the trip land only after the cooldown expired.
  clock.t += tripCooldownMs + 1
  assert.equal(router.getProviderState('a'), 'HALF_OPEN')
  for (let i = 0; i < 12; i++) {
    clock.t += 1
    router.recordFailure('a', i % 2 ? drop(secondSentAtMs - 1) : stall(secondSentAtMs - 1, 200_000))
  }
  assert.equal(
    router.getProviderState('a'),
    'HALF_OPEN',
    'stale evidence never re-trips the circuit',
  )
  assert.equal(router.getSnapshot().providers.a?.trips, 1)
  assert.equal(
    router.getSnapshot().providers.a?.consecutiveOpens,
    1,
    'no exponential cooldown escalation',
  )

  // A genuine post-cooldown probe still decides: its failure re-trips, its success closes.
  const probe = router.orderCandidates([{ id: 'a' }])
  assert.equal(probe.probeProviderId, 'a')
  const probeSentAtMs = clock.t
  clock.t += 500
  router.recordFailure('a', drop(probeSentAtMs))
  assert.equal(
    router.getProviderState('a'),
    'OPEN',
    'an independent post-cooldown failure still re-trips',
  )
  clock.t += router.cooldownRemainingMs('a') + 1
  router.orderCandidates([{ id: 'a' }])
  router.recordSuccess('a', undefined, { startedAtMs: clock.t })
  assert.equal(router.getProviderState('a'), 'CLOSED')
})

test('a dead endpoint still trips on sequential faults and is isolated per endpoint (healthy sibling untouched)', () => {
  const { clock, router } = runShared()
  for (let i = 0; i < 3; i++) {
    const sentAtMs = clock.t + 1
    clock.t += 50
    router.recordFailure('a', drop(sentAtMs))
    router.recordSuccess('b', undefined, { startedAtMs: sentAtMs, latencyMs: 40 })
  }
  assert.equal(router.getProviderState('a'), 'OPEN', 'three independent drops: genuinely unhealthy')
  assert.equal(router.getProviderState('b'), 'CLOSED')
  const routed = router.orderCandidates(POOL)
  assert.deepEqual(
    routed.ordered.map(c => c.id),
    ['b'],
  )
  assert.equal(routed.allOpenFallback, false)
})

test('failback demotion is bounded: sticky at the flapping threshold, expires, and resets after a held recovery', () => {
  const { clock, router } = runShared()
  const faults: ProviderFailbackEvent[] = []
  for (let i = 0; i < failback.stickyConsecutiveStalls + 2; i++) {
    const sentAtMs = clock.t + 1
    clock.t += 10
    faults.push(...router.recordFailure('a', drop(sentAtMs)))
    router.recordSuccess('a', undefined, { startedAtMs: clock.t, latencyMs: 5 })
  }
  const demoted = faults.filter(e => e.kind === 'demoted')
  assert.equal(demoted.length, failback.stickyConsecutiveStalls + 2)
  for (const e of demoted)
    assert.ok(e.kind === 'demoted' && e.cooldownMs <= failback.stickyCooldownMs)
  assert.equal(demoted.at(-1)?.kind === 'demoted' && demoted.at(-1)?.sticky, true)
  assert.deepEqual(
    router.orderCandidates(POOL).failbackDemoted,
    { profileId: 'a', toProfileId: 'b' },
    'a sticky-demoted profile is never a failback target',
  )
  clock.t += failback.stickyCooldownMs
  const expired = router.orderCandidates(POOL)
  assert.equal(expired.failbackDemoted, null)
  assert.deepEqual(
    expired.ordered.map(c => c.id),
    ['a', 'b'],
  )
  // A success on an attempt sent after expiry starts the recovery; once it holds a full cooldown the episode resets.
  router.recordSuccess('a', undefined, { startedAtMs: clock.t })
  clock.t += failback.stickyCooldownMs
  const reset = router.recordSuccess('a', undefined, { startedAtMs: clock.t })
  assert.deepEqual(
    reset.map(e => e.kind),
    ['recovered'],
  )
  const fresh = router.recordFailure('a', drop(clock.t + 1))
  assert.equal(
    fresh[0]?.kind === 'demoted' && fresh[0].consecutiveFaults,
    1,
    'a fresh episode after recovery',
  )
})

// ---------------------------------------------------------------------------------------------
// Live driver: parallel workers through the real `/v1/responses` SSE wire
// ---------------------------------------------------------------------------------------------

const WORKERS = 8
const TURNS = 3

function turnReq(worker: number, turn: number): Option7TurnRequest {
  const assetId = `asset_storm_${worker}`
  const messages: ContextMessage[] = [
    { role: 'system', content: 'Verify the operation.' },
    { role: 'user', content: `Dossier for ${assetId}.` },
  ]
  for (let t = 2; t <= turn; t++) messages.push({ role: 'user', content: `Continue (turn ${t}).` })
  return {
    asset: { assetId, title: assetId, score: 50, routes: [], invariants: [], signals: [] } as never,
    branchId: `b_${assetId}`,
    turn,
    toolNames: ['http_send', 'complete'],
    messages,
  }
}

const workerOf = (view: SynthRequestView): number =>
  Number(/asset_storm_(\d+)/.exec(view.sessionKey)?.[1] ?? -1)
/** Input items on the wire: the system prompt, the dossier, then one continuation per later turn. */
const turnOf = (view: SynthRequestView): number => view.itemHashes.length - 1

/** Every fault waits 300ms before landing, so all parallel siblings are on the wire before the first one is observed. */
const STREAM_DROP: FaultPlan = { http: { kind: 'ttfb_stall', ms: 300 }, sse: { kind: 'tcp_reset' } }
const FIRST_EVENT_STALL: FaultPlan = { http: { kind: 'ttfb_stall', ms: 1_500 } }

test('live storm: parallel workers ride out drops + stalls on both profiles with byte-identical retry prefixes', async () => {
  /** Request prefix bytes (instructions + tools head, then each input item) of every attempt, per worker turn. */
  const prefixes = new Map<string, Set<string>>()
  const attempts = new Map<string, number>()
  const profilePolicy = (profile: 'a' | 'b'): SynthPolicy => ({
    id: 'scripted',
    plan(view) {
      const worker = workerOf(view)
      const turn = turnOf(view)
      const key = `${worker}|${turn}`
      prefixes.set(
        key,
        (prefixes.get(key) ?? new Set()).add(`${view.prefixHeadHash}|${view.itemHashes.join(',')}`),
      )
      attempts.set(key, (attempts.get(key) ?? 0) + 1)
      const reply = {
        kind: 'tool_calls' as const,
        calls: [{ name: 'complete', arguments: { summary: `finding:${worker}:${turn}` } }],
        label: `w${worker}t${turn}`,
      }
      // Turn 1: profile a is down for every worker (even workers: stream drop; odd: first-event stall).
      if (profile === 'a' && turn === 1)
        return { ...reply, faults: worker % 2 ? FIRST_EVENT_STALL : STREAM_DROP }
      // Turn 2: the backup drops the (concurrent) even workers' streams.
      if (profile === 'b' && turn === 2 && worker % 2 === 0)
        return { ...reply, faults: STREAM_DROP }
      return reply
    },
  })
  const server = await createSynthLlmServer()
  const runId = `run_bl5_failover_storm_${process.pid}`
  try {
    server.registerSession('a', { policy: profilePolicy('a'), seed: 5 })
    server.registerSession('b', { policy: profilePolicy('b'), seed: 6 })
    const { driver, events } = createSynthTurnDriver({
      runId,
      server,
      sessions: [{ sid: 'a' }, { sid: 'b' }],
      turnTimeouts: { firstEventTimeoutMs: 700, idleTimeoutMs: 2_500, totalTimeoutMs: 6_000 },
    })
    const started = Date.now()
    const findings = await Promise.all(
      Array.from({ length: WORKERS }, async (_, worker) => {
        const out: string[] = []
        for (let turn = 1; turn <= TURNS; turn++) {
          const actions = await driver(turnReq(worker, turn))
          out.push(`${actions[0]?.tool}:${String(actions[0]?.summary)}`)
        }
        return out
      }),
    )
    const of = (kind: string) => events.filter(e => e.kind === kind)
    const failovers = of('v9.option7.provider_failover')
    const diag = JSON.stringify({
      ms: Date.now() - started,
      failovers: failovers.map(e => [
        e.detail?.assetId,
        e.detail?.turn,
        e.detail?.failureKind,
        e.detail?.fromProfileId,
      ]),
      kinds: [...new Set(events.map(e => e.kind))],
      circuit: runProviderCircuit(runId).getSnapshot(),
    })

    // Every worker finished every turn with its own finding: nothing dropped, nothing stuck.
    assert.deepEqual(
      findings,
      Array.from({ length: WORKERS }, (_, w) =>
        Array.from({ length: TURNS }, (_, t) => `complete:finding:${w}:${t + 1}`),
      ),
      diag,
    )
    // No cooldown storm: the blips demoted profiles without opening any circuit.
    assert.equal(of('v9.option7.provider_cooldown_all_open').length, 0, diag)
    assert.equal(of('v9.option7.provider_cooldown_skip').length, 0, diag)
    assert.equal(of('v9.option7.provider_cooldown_wait').length, 0, diag)
    assert.equal(runProviderCircuit(runId).getSnapshot().totals.trips, 0, diag)
    // Exactly one failover per injected fault (8 on a at turn 1, 4 on b at turn 2), all independent provider faults.
    assert.equal(failovers.length, WORKERS + WORKERS / 2, diag)
    assert.ok(
      failovers.every(e => e.detail?.failoverCause === 'provider_fault'),
      diag,
    )
    assert.deepEqual(
      new Set(failovers.map(e => e.detail?.failureKind)),
      new Set(['stream_drop', 'stall_timeout']),
      diag,
    )
    // Typed failback telemetry: ONE demotion episode per blipping profile (overlapping siblings never escalate).
    const demotions = of('v9.option7.provider_failback_backoff')
    assert.deepEqual(demotions.map(e => e.detail?.profileId).sort(), ['a', 'b'], diag)
    assert.ok(
      demotions.every(e => e.detail?.provider_failover_sticky === false),
      diag,
    )

    // KV-cache prefix invariant: every retry / failover hop of a turn re-sent byte-identical prompt bytes.
    let retriedTurns = 0
    for (const [key, seen] of prefixes) {
      assert.equal(
        seen.size,
        1,
        `turn ${key} mutated its prefix across ${attempts.get(key)} attempts: ${diag}`,
      )
      if ((attempts.get(key) ?? 0) > 1) retriedTurns++
    }
    assert.ok(
      retriedTurns >= WORKERS + WORKERS / 2,
      `the invariant must cover every retried turn: ${diag}`,
    )
  } finally {
    await server.close()
  }
})
