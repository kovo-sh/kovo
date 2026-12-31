/**
 * Direct tests of the pure modules behind the provider circuit router: option resolution, failure severity, the empty
 * record and the failback demotion stage. The routing that uses them is covered through `ProviderCircuitBreakerRouter`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { resolveConfig } from '../src/server/runtime/llm/provider-circuit-config.ts'
import {
  createFailbackDemotionState,
  failbackDemotedUntilMs,
  failbackFaultKind,
  noteFailbackFaultEpisode,
  noteFailbackSuccess,
  rankFailbackCandidates,
} from '../src/server/runtime/llm/provider-circuit-failback.ts'
import {
  classifyFailure,
  type ProviderCircuitFailureKind,
} from '../src/server/runtime/llm/provider-circuit-failure.ts'
import { emptyRecord } from '../src/server/runtime/llm/provider-circuit-record.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/runtime/llm/provider-circuit.ts'

const DEFAULTS = ProviderCircuitBreakerRouter.DEFAULTS
const POLICY = { floorMs: 100, ceilingMs: 300, stickyConsecutiveStalls: 4, stickyCooldownMs: 1_000 }

const FAULT_KINDS: Readonly<Record<ProviderCircuitFailureKind, string | null>> = {
  rate_limited: 'rate_limited',
  quota: null,
  auth: null,
  server: 'server',
  stall: 'stall_timeout',
  stall_timeout: 'stall_timeout',
  stream_drop: 'stream_drop',
  context_overflow: null,
  request_rejected: null,
  request_size_limit: null,
  no_allowed_host: null,
  other: null,
}
const KINDS = Object.keys(FAULT_KINDS) as ProviderCircuitFailureKind[]

test('resolveConfig: no options resolve to the router defaults and the options derived from them', () => {
  const expected = {
    windowMs: 60_000,
    cooldownMs: 30_000,
    maxCooldownMs: 120_000,
    consecutiveFailureThreshold: 3,
    errorRateThreshold: 0.4,
    minCallsForErrorRate: 6,
    stallTimeoutMs: 30_000,
    maxStickySessions: 4096,
    probeLeaseMs: 120_000,
    maxTrackedProviders: 1024,
    maxWindowSamples: 512,
    stallCooldownMs: 30_000,
    maxStallCooldownMs: 120_000,
    stallStrikeDecayMs: 0,
    stallTripThreshold: 1,
    rateLimitTripThreshold: 3,
    rateLimitCooldownMs: 30_000,
    rateLimitStrikeSpacingMs: 0,
    serverErrorTripThreshold: 3,
    failback: null,
    fallbackPin: null,
  }
  assert.deepEqual(resolveConfig({}, DEFAULTS), expected)
  assert.deepEqual(
    resolveConfig({ windowMs: Number.NaN, cooldownMs: Infinity }, DEFAULTS),
    expected,
  )
})

test('resolveConfig: options clamp to their minimum, floor their counts and feed the derived ones', () => {
  const fallbackPin = { slowFallbackLatencyRatio: 2 }
  const c = resolveConfig(
    {
      windowMs: 0,
      cooldownMs: 500_000,
      errorRateThreshold: 7,
      consecutiveFailureThreshold: 5.9,
      minCallsForErrorRate: -1,
      stallCooldownMs: 900_000,
      failback: POLICY,
      fallbackPin,
    },
    DEFAULTS,
  )
  assert.equal(c.windowMs, 1)
  assert.equal(c.maxCooldownMs, 500_000)
  assert.equal(c.maxStallCooldownMs, 900_000)
  assert.equal(c.rateLimitCooldownMs, 500_000)
  assert.equal(c.errorRateThreshold, 1)
  assert.equal(c.minCallsForErrorRate, 1)
  assert.deepEqual(
    [c.consecutiveFailureThreshold, c.rateLimitTripThreshold, c.serverErrorTripThreshold],
    [5, 5, 5],
  )
  assert.equal(c.failback, POLICY)
  assert.equal(c.fallbackPin, fallbackPin)
})

test('classifyFailure: request faults are neutral, a long enough stall is a stall, the rest is retryable', () => {
  const severities = Object.fromEntries(KINDS.map(kind => [kind, classifyFailure({ kind }, 1_000)]))
  assert.deepEqual(severities, {
    rate_limited: 'retryable',
    quota: 'retryable',
    auth: 'retryable',
    server: 'retryable',
    stall: 'retryable',
    stall_timeout: 'stall',
    stream_drop: 'retryable',
    context_overflow: 'neutral',
    request_rejected: 'neutral',
    request_size_limit: 'neutral',
    no_allowed_host: 'neutral',
    other: 'retryable',
  })
  assert.equal(classifyFailure({ kind: 'stall', stallDurationMs: 999 }, 1_000), 'retryable')
  assert.equal(classifyFailure({ kind: 'stall', stallDurationMs: 1_000 }, 1_000), 'stall')
  assert.equal(classifyFailure({ kind: 'stall', stallDurationMs: null }, 0), 'retryable')
  assert.equal(classifyFailure({ kind: 'server', stallDurationMs: 5_000 }, 1_000), 'retryable')
  assert.equal(classifyFailure({ kind: 'other', isStallTimeout: true }, 1_000), 'stall')
})

test('emptyRecord: a closed circuit with no history, never shared between providers', () => {
  const rec = emptyRecord()
  assert.deepEqual(rec, {
    state: 'CLOSED',
    outcomes: [],
    consecutiveFailures: 0,
    consecutiveOpens: 0,
    trips: 0,
    cooldownUntilMs: null,
    halfOpenProbeInFlight: false,
    probeClaimedAtMs: null,
    stallStrikes: 0,
    lastStallAtMs: null,
    lastTripAtMs: null,
    lastCountedFailureAtMs: null,
    kindStreak: null,
    latencySamples: [],
    firstSampleClaimedAtMs: null,
    failback: { demotion: null },
    flapping: { faultsAtMs: [], untilMs: null },
  })
  const other = emptyRecord()
  assert.notEqual(rec.outcomes, other.outcomes)
  assert.notEqual(rec.latencySamples, other.latencySamples)
  assert.notEqual(rec.failback, other.failback)
  assert.notEqual(rec.flapping, other.flapping)
})

test('failbackFaultKind: only transient provider-health faults open a demotion episode', () => {
  assert.deepEqual(Object.fromEntries(KINDS.map(k => [k, failbackFaultKind(k)])), FAULT_KINDS)
  assert.throws(
    () => failbackFaultKind('unheard_of' as ProviderCircuitFailureKind),
    /unhandled provider failure kind: unheard_of/,
  )
})

test('noteFailbackFaultEpisode: the cooldown doubles up to the ceiling, then turns sticky', () => {
  const state = createFailbackDemotionState()
  const steps = [0, 10, 20, 30].map(now => {
    const events = noteFailbackFaultEpisode(POLICY, 'a', state, 'server', now)
    assert.equal(events.length, 1)
    return [events[0], state.demotion?.kind, failbackDemotedUntilMs(state)]
  })
  const demoted = (consecutiveFaults: number, cooldownMs: number, sticky: boolean) => ({
    kind: 'demoted',
    profileId: 'a',
    fault: 'server',
    consecutiveFaults,
    cooldownMs,
    sticky,
    stickyConsecutiveFaults: 4,
  })
  assert.deepEqual(steps, [
    [demoted(1, 100, false), 'cooling', 100],
    [demoted(2, 200, false), 'cooling', 210],
    [demoted(3, 300, false), 'cooling', 320],
    [demoted(4, 1_000, true), 'sticky', 1_030],
  ])
})

test('noteFailbackFaultEpisode: no policy or no failback evidence changes nothing', () => {
  const state = createFailbackDemotionState()
  assert.deepEqual(noteFailbackFaultEpisode(null, 'a', state, 'server', 0), [])
  assert.deepEqual(noteFailbackFaultEpisode(POLICY, 'a', state, 'quota', 0), [])
  assert.equal(state.demotion, null)
  assert.equal(failbackDemotedUntilMs(state), Number.NEGATIVE_INFINITY)
  assert.equal(failbackDemotedUntilMs(undefined), Number.NEGATIVE_INFINITY)
})

test('noteFailbackSuccess: a turn sent after the demotion starts a recovery that settles one cooldown later', () => {
  const state = createFailbackDemotionState()
  noteFailbackFaultEpisode(POLICY, 'a', state, 'stall', 0)
  assert.deepEqual(noteFailbackSuccess(null, 'a', state, 500, 500), [])
  assert.deepEqual(noteFailbackSuccess(POLICY, 'a', state, 99, 150), [])
  assert.equal(state.demotion?.recoveredAtMs, null, 'sent before the demotion expired')
  assert.deepEqual(noteFailbackSuccess(POLICY, 'a', state, 100, 160), [])
  assert.equal(state.demotion?.recoveredAtMs, 160)
  assert.deepEqual(noteFailbackSuccess(POLICY, 'a', state, 200, 259), [])
  assert.equal(state.demotion?.recoveredAtMs, 160, 'a later success never restarts the recovery')
  assert.deepEqual(noteFailbackSuccess(POLICY, 'a', state, 200, 260), [
    { kind: 'recovered', profileId: 'a', priorConsecutiveFaults: 1 },
  ])
  assert.equal(state.demotion, null)
  assert.deepEqual(noteFailbackSuccess(POLICY, 'a', state, 300, 300), [])
})

test('noteFailbackFaultEpisode: a fault during recovery escalates, one after it settled starts over', () => {
  const recovering = () => {
    const state = createFailbackDemotionState()
    noteFailbackFaultEpisode(POLICY, 'a', state, 'server', 0)
    noteFailbackSuccess(POLICY, 'a', state, 100, 100)
    return state
  }
  const kindsAndFaults = (now: number) =>
    noteFailbackFaultEpisode(POLICY, 'a', recovering(), 'server', now).map(e => [
      e.kind,
      e.kind === 'demoted' ? e.consecutiveFaults : e.priorConsecutiveFaults,
    ])
  assert.deepEqual(kindsAndFaults(199), [['demoted', 2]])
  assert.deepEqual(kindsAndFaults(200), [
    ['recovered', 1],
    ['demoted', 1],
  ])
})

test('rankFailbackCandidates: demoted candidates go last, the earliest-expiring one first', () => {
  const faultAt = (now: number) => {
    const state = createFailbackDemotionState()
    noteFailbackFaultEpisode(POLICY, 'x', state, 'server', now)
    return state
  }
  const pool = ['a', 'b', 'c', 'd'].map(id => ({ id }))
  const rank = (demotedAt: Readonly<Record<string, number>>, now: number, candidates = pool) => {
    const states = new Map(Object.entries(demotedAt).map(([id, at]) => [id, faultAt(at)]))
    const { ranked, failbackDemoted } = rankFailbackCandidates(
      POLICY,
      candidates,
      id => states.get(id),
      now,
    )
    return [ranked.map(c => c.id).join(''), failbackDemoted]
  }
  assert.deepEqual(rank({}, 50), ['abcd', null])
  assert.deepEqual(rank({ a: 20, b: 10 }, 50), ['cdba', { profileId: 'a', toProfileId: 'c' }])
  assert.deepEqual(rank({ c: 0 }, 50), ['abdc', null], 'the lead itself is not demoted')
  assert.deepEqual(rank({ a: 0 }, 99), ['bcda', { profileId: 'a', toProfileId: 'b' }])
  assert.deepEqual(rank({ a: 0 }, 100), ['abcd', null], 'the demotion expired')
  assert.deepEqual(
    rank({ a: 3, b: 2, c: 1, d: 0 }, 50),
    ['dcba', null],
    'all demoted: none is lost',
  )
  assert.deepEqual(rank({ a: 0 }, 50, pool.slice(0, 1)), ['a', null])
  assert.deepEqual(rank({ a: 0 }, 50, pool.slice(0, 2)), [
    'ba',
    { profileId: 'a', toProfileId: 'b' },
  ])

  const off = rankFailbackCandidates(null, pool, () => faultAt(0), 50)
  assert.equal(off.ranked, pool)
  assert.equal(off.failbackDemoted, null)
})
