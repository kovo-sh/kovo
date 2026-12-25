/**
 * Flash discovery scaling Wave 0: failover hygiene (`flash-w0-failover-hygiene`).
 *
 * Run autopsy class: every Flash run paid 24-30 failovers/app and 71-163s of dead Turn-0 startup because (1) Flash sat
 * on the short `medium` timeout tier, (2) Azure's HTTP 400 `Unsupported value: 'medium'` on `reasoning.effort` was not
 * recognized as a capability mismatch (13-22 guaranteed failovers/app), (3) one slow time-to-first-token opened the
 * run-wide circuit, a 429 burst tripped it before the AIMD governor could absorb it, a sibling-preemption cascade
 * counted N+1 failovers, and a cold failback got at most 8s of prefill allowance. Deterministic: injected clocks, a
 * stub `fetch`, no timers, no network.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { DEFAULT_PROVIDER, providerSettings, thinkingLevels } from '../src/domain.ts'
import {
  RUN_SHARED_COOLDOWN_POLICY,
  PROVIDER_FAILOVER_WINDOW_BOUNDS,
} from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { LLM_COUNTERS } from '../src/server/core/ports/llm-telemetry.ts'
import {
  hopFailoverCounter,
  preemptSilentSiblings,
  type InFlightAttempt,
} from '../src/server/engine/live-turn-sibling-preempt.ts'
import { resolveV9TurnTimeouts } from '../src/server/engine/live-turn-driver.ts'
import { ProviderCircuitBreakerRouter } from '../src/server/engine/provider-circuit-breaker.ts'
import {
  REASONING_NO_TOKEN_WATCHDOG_MS,
  resolveProviderRuntimePolicy,
  resolveTurnTimeouts,
} from '../src/server/provider-runtime-policy.ts'
import { decideProfileCooldown, FAILURE_POLICY } from '../src/server/runtime/llm/failure-policy.ts'
import {
  selectProfilePool,
  type ResolvedModelProfile,
} from '../src/server/runtime/llm/model-settings.ts'
import { providerPool } from '../src/server/runtime/llm/provider.ts'
import {
  isReasoningUnsupported,
  reasoningUnsupportedRetryBody,
  withReasoningCapability,
} from '../src/server/runtime/llm/reasoning-capability.ts'

process.env.KOVO_ALLOW_LOCAL_MODEL = '1'

const { tiers } = PROVIDER_FAILOVER_WINDOW_BOUNDS

// ---------------------------------------------------------------------------------------------
// 1. Max-level thinking defaults ride the `reasoning` timeout tier
// ---------------------------------------------------------------------------------------------

test('Flash defaults to high thinking + 32K output, xhigh is selectable, and both map to the reasoning tier', () => {
  assert.equal(DEFAULT_PROVIDER.thinkingLevel, 'high')
  assert.equal(DEFAULT_PROVIDER.maxTokens, 32_768)
  assert.ok(thinkingLevels.includes('xhigh'))
  const base = {
    endpoint: DEFAULT_PROVIDER.endpoint,
    model: DEFAULT_PROVIDER.model,
    protocol: 'responses',
    key: 'sk-fixture-flash-w0',
  }
  const parsed = providerSettings.parse(base)
  assert.equal(parsed.thinkingLevel, 'high')
  assert.equal(parsed.maxTokens, 32_768)
  assert.equal(providerSettings.parse({ ...base, thinkingLevel: 'xhigh' }).thinkingLevel, 'xhigh')

  for (const thinkingLevel of ['high', 'xhigh'] as const) {
    const policy = resolveProviderRuntimePolicy({ ...parsed, thinkingLevel }, { env: {} })
    assert.equal(policy.timeoutTier, 'reasoning', thinkingLevel)
    assert.equal(policy.reasoningCapable, true, thinkingLevel)
    assert.equal(policy.noTokenWatchdogMs, REASONING_NO_TOKEN_WATCHDOG_MS, thinkingLevel)
    const backup = resolveTurnTimeouts(policy, { hasBackup: true })
    assert.equal(backup.firstEventTimeoutMs, tiers.reasoning.firstEventSwitchMs, thinkingLevel)
    assert.equal(backup.idleTimeoutMs, tiers.reasoning.idleSwitchMs, thinkingLevel)
  }
  assert.equal(tiers.reasoning.firstEventSwitchMs, 40_000)
  assert.equal(tiers.reasoning.idleSwitchMs, 45_000)
})

// ---------------------------------------------------------------------------------------------
// 2. Azure HTTP 400 `Unsupported value` on the reasoning knob: permanent capability quarantine
// ---------------------------------------------------------------------------------------------

const AZURE_UNSUPPORTED_VALUE_400 = JSON.stringify({
  error: { message: "Unsupported value: 'medium'", type: 'invalid_request_error' },
})

test('Azure `Unsupported value: <sent effort>` quarantines the pair: stripped once, never re-sent, never retried again', () => {
  const settings = {
    endpoint: 'https://azure-flash.example.invalid/v1',
    model: 'dsv41flash-1017',
    protocol: 'responses' as const,
  }
  const body = JSON.stringify({
    model: settings.model,
    input: [],
    reasoning: { effort: 'medium' },
    stream: true,
  })
  assert.equal(isReasoningUnsupported(settings), false)
  const retry = reasoningUnsupportedRetryBody(settings, body, 400, AZURE_UNSUPPORTED_VALUE_400)
  assert.notEqual(retry, null, 'the value rejection is a capability mismatch, not a provider fault')
  assert.equal(JSON.parse(retry!).reasoning, undefined)
  assert.equal(
    isReasoningUnsupported(settings),
    true,
    'pair quarantined for the rest of the process (outlives the run)',
  )
  assert.equal(
    JSON.parse(withReasoningCapability(settings, body)).reasoning,
    undefined,
    'later bodies stripped pre-egress',
  )
  assert.equal(
    reasoningUnsupportedRetryBody(settings, retry!, 400, AZURE_UNSUPPORTED_VALUE_400),
    null,
    'a stripped body is never retried',
  )

  // Structured envelope (`param` / OpenAI grammar naming the knob first) on chat-completions.
  const chat = {
    endpoint: 'https://azure-chat.example.invalid/v1',
    model: 'dsv41flash-1017',
    protocol: 'chat-completions' as const,
  }
  const chatBody = JSON.stringify({ model: chat.model, messages: [], reasoning_effort: 'xhigh' })
  const structured = JSON.stringify({
    error: {
      message: "Unsupported value: 'reasoning_effort' does not support 'xhigh' with this model.",
      param: 'reasoning_effort',
      code: 'unsupported_value',
    },
  })
  assert.notEqual(reasoningUnsupportedRetryBody(chat, chatBody, 400, structured), null)

  // Value rejections bound to any OTHER knob are not a reasoning capability mismatch.
  const other = {
    endpoint: 'https://azure-other.example.invalid/v1',
    model: 'm',
    protocol: 'responses' as const,
  }
  const toolChoice = JSON.stringify({
    error: { message: "Unsupported value: 'auto'", param: 'tool_choice' },
  })
  assert.equal(reasoningUnsupportedRetryBody(other, body, 400, toolChoice), null)
  const bareOther = JSON.stringify({ error: { message: "Unsupported value: 'auto'" } })
  assert.equal(reasoningUnsupportedRetryBody(other, body, 400, bareOther), null)
  assert.equal(
    reasoningUnsupportedRetryBody(other, body, 500, AZURE_UNSUPPORTED_VALUE_400),
    null,
    'only HTTP 400 qualifies',
  )
  assert.equal(isReasoningUnsupported(other), false)
})

let portSeq = 18_900
function flashProfile(): ResolvedModelProfile {
  return {
    id: `prof-azure-${portSeq}`,
    name: 'Azure Flash Fixture',
    endpoint: `http://127.0.0.1:${portSeq++}/v1`,
    model: 'dsv41flash-1017',
    protocol: 'responses',
    key: 'fixture-key-azure-flash-1',
    enabled: true,
    priority: 100,
    contextWindow: 128_000,
    maxTokens: 4096,
    thinkingLevel: 'medium',
    roleAffinity: 'any',
    inputCostPerMtok: 0.1,
    cachedInputCostPerMtok: 0.01,
    outputCostPerMtok: 0.2,
    healthState: 'closed',
    cooldownUntil: null,
    lastError: null,
  }
}

function responsesOk(): Response {
  const sse = [
    { type: 'response.created', response: { id: 'r1', status: 'in_progress' } },
    {
      type: 'response.output_item.added',
      output_index: 0,
      item: { type: 'message', id: 'm1', role: 'assistant', content: [], status: 'in_progress' },
    },
    { type: 'response.output_text.delta', output_index: 0, delta: 'ok' },
    {
      type: 'response.completed',
      response: {
        id: 'r1',
        status: 'completed',
        output: [
          {
            type: 'message',
            id: 'm1',
            role: 'assistant',
            status: 'completed',
            content: [{ type: 'output_text', text: 'ok' }],
          },
        ],
        usage: { input_tokens: 10, output_tokens: 2 },
      },
    },
  ]
    .map(ev => `data: ${JSON.stringify(ev)}\n\n`)
    .join('')
  return new Response(sse, { status: 200, headers: { 'content-type': 'text/event-stream' } })
}

test('transport: Azure value 400 never fails the turn over, and the next turn never sends the knob', async () => {
  const profile = flashProfile()
  const bodies: Record<string, unknown>[] = []
  const fetchImpl = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>
    bodies.push(body)
    const effort = (body.reasoning as { effort?: string } | undefined)?.effort
    if (effort) {
      const message = JSON.stringify({
        error: { message: `Unsupported value: '${effort}'`, type: 'invalid_request_error' },
      })
      return new Response(message, { status: 400, headers: { 'content-type': 'application/json' } })
    }
    return responsesOk()
  }) as typeof fetch
  const turn = async () => {
    const { models, model } = providerPool(
      [profile],
      'worker-investigation',
      {
        maxTransportRetries: 0,
        transportRetryBaseMs: 0,
        timeouts: { kind: 'explicit', firstEventMs: 2_000, idleMs: 2_000, totalMs: 5_000 },
      },
      { fetch: fetchImpl },
    )
    const stream = models.stream(model, {
      systemPrompt: 'probe',
      messages: [{ role: 'user', content: 'ping', timestamp: Date.now() }],
      tools: [],
    })
    for await (const _ev of stream) {
      /* drain */
    }
    return stream.result()
  }
  const first = await turn()
  assert.equal(
    first.stopReason,
    'stop',
    `served in-transport, got ${first.stopReason}: ${first.errorMessage ?? ''}`,
  )
  assert.equal(bodies.length, 2, 'one 400 + one stripped retry')
  assert.equal(bodies[0]!.reasoning !== undefined, true)
  const second = await turn()
  assert.equal(second.stopReason, 'stop')
  assert.equal(bodies.length, 3, 'the quarantined pair never pays the 400 round-trip again')
  assert.equal(bodies[2]!.reasoning, undefined)
})

// ---------------------------------------------------------------------------------------------
// 3. Load-aware run-shared circuit
// ---------------------------------------------------------------------------------------------

function runShared() {
  const clock = { t: 5_000_000 }
  return {
    clock,
    router: new ProviderCircuitBreakerRouter({
      ...ProviderCircuitBreakerRouter.RUN_SHARED_COOLDOWN_POLICY,
      now: () => clock.t,
    }),
  }
}

test('run-shared policy is the registered budget and keeps its load-aware thresholds', () => {
  assert.equal(ProviderCircuitBreakerRouter.RUN_SHARED_COOLDOWN_POLICY, RUN_SHARED_COOLDOWN_POLICY)
  assert.equal(RUN_SHARED_COOLDOWN_POLICY.stallTripThreshold, 2)
  assert.ok(RUN_SHARED_COOLDOWN_POLICY.rateLimitTripThreshold >= 2)
  assert.ok(RUN_SHARED_COOLDOWN_POLICY.rateLimitStrikeSpacingMs > 0)
})

test('one stall never opens the run-wide circuit; a second independent stall does', () => {
  const { router } = runShared()
  router.recordFailure('flash', {
    kind: 'stall_timeout',
    isStallTimeout: true,
    stallDurationMs: 32_000,
  })
  assert.equal(
    router.getProviderState('flash'),
    'CLOSED',
    'one slow TTFT under load is not a dead provider',
  )
  router.recordFailure('flash', {
    kind: 'stall_timeout',
    isStallTimeout: true,
    stallDurationMs: 32_000,
  })
  assert.equal(router.getProviderState('flash'), 'OPEN')
  assert.equal(router.cooldownRemainingMs('flash'), RUN_SHARED_COOLDOWN_POLICY.stallCooldownMs)
})

test('a success between stalls resets the stall streak (stalls must be consecutive evidence)', () => {
  const { router } = runShared()
  router.recordFailure('flash', { kind: 'stall_timeout', isStallTimeout: true })
  router.recordSuccess('flash', undefined, { latencyMs: 50_000 })
  router.recordFailure('flash', {
    kind: 'stall_timeout',
    isStallTimeout: true,
    stallDurationMs: 40_000,
  })
  assert.equal(router.getProviderState('flash'), 'CLOSED')
})

test('one stall past the rolling served-latency p99 opens the circuit on its own', () => {
  const { router } = runShared()
  assert.equal(router.rollingLatencyP99Ms('flash'), null)
  for (const latencyMs of [4_000, 6_000, 9_000, 12_000])
    router.recordSuccess('flash', undefined, { latencyMs })
  assert.equal(router.rollingLatencyP99Ms('flash'), 12_000)
  router.recordFailure('flash', {
    kind: 'stall_timeout',
    isStallTimeout: true,
    stallDurationMs: 11_000,
  })
  assert.equal(
    router.getProviderState('flash'),
    'CLOSED',
    'a stall inside the observed latency tail is not anomalous',
  )
  router.recordSuccess('flash', undefined, { latencyMs: 5_000 })
  router.recordFailure('flash', {
    kind: 'stall_timeout',
    isStallTimeout: true,
    stallDurationMs: 30_000,
  })
  assert.equal(router.getProviderState('flash'), 'OPEN')
})

test('the AIMD governor absorbs a 429 burst before the circuit trips; spaced strikes still trip', () => {
  const { clock, router } = runShared()
  for (let i = 0; i < 8; i += 1)
    router.recordFailure('flash', { kind: 'rate_limited', status: 429 })
  assert.equal(router.getProviderState('flash'), 'CLOSED', 'a concurrent 429 burst is ONE strike')
  assert.equal(router.getSnapshot().providers.flash?.windowErrors, 1)
  for (let i = 1; i < RUN_SHARED_COOLDOWN_POLICY.rateLimitTripThreshold; i += 1) {
    clock.t += RUN_SHARED_COOLDOWN_POLICY.rateLimitStrikeSpacingMs
    router.recordFailure('flash', { kind: 'rate_limited', status: 429 })
  }
  assert.equal(
    router.getProviderState('flash'),
    'OPEN',
    'persistent 429s past the AIMD decreases trip',
  )
  assert.equal(router.cooldownRemainingMs('flash'), RUN_SHARED_COOLDOWN_POLICY.rateLimitCooldownMs)
})

test('the default (non-run-shared) router keeps the legacy single-stall trip', () => {
  const router = new ProviderCircuitBreakerRouter({ now: () => 1 })
  router.recordFailure('p', { kind: 'stall_timeout', isStallTimeout: true })
  assert.equal(router.getProviderState('p'), 'OPEN')
})

// ---------------------------------------------------------------------------------------------
// 4. Sibling preemption: one failover per cascade, newer siblings untouched
// ---------------------------------------------------------------------------------------------

function attempt(startedAtMs: number, overrides: Partial<InFlightAttempt> = {}): InFlightAttempt {
  return {
    controller: new AbortController(),
    startedAtMs,
    preemptible: true,
    failoverProfileIds: ['backup'],
    live: false,
    preempted: false,
    permitAtMs: startedAtMs,
    ...overrides,
  }
}

test('preemption touches only siblings started before the stalling permit, and the cascade counts ONE failover', () => {
  const stallPermitAtMs = 10_000
  const older = attempt(stallPermitAtMs - 2_000)
  const queuedOlder = attempt(stallPermitAtMs - 1, { permitAtMs: null })
  const newer = attempt(stallPermitAtMs + 150)
  const sameInstant = attempt(stallPermitAtMs)
  const inFlight = new Map([['flash', new Set([older, queuedOlder, newer, sameInstant])]])
  assert.equal(
    preemptSilentSiblings(inFlight, 'flash', stallPermitAtMs, () => true),
    2,
  )
  assert.equal(older.controller.signal.aborted, true)
  assert.equal(queuedOlder.controller.signal.aborted, true)
  assert.equal(
    newer.controller.signal.aborted,
    false,
    'a newer sibling keeps its own warm-cache window',
  )
  assert.equal(sameInstant.controller.signal.aborted, false)

  // The stalling turn's hop counts the failover; every preempted sibling hop counts nothing.
  const counters = [
    hopFailoverCounter(false, false),
    hopFailoverCounter(false, true),
    hopFailoverCounter(false, true),
  ]
  assert.equal(counters.filter(c => c === LLM_COUNTERS.profileFailovers).length, 1)
  assert.deepEqual(counters.slice(1), [null, null])
  assert.equal(
    hopFailoverCounter(true, false),
    LLM_COUNTERS.retries,
    'a lone-profile re-send stays a retry',
  )
})

// ---------------------------------------------------------------------------------------------
// 5. Uncached-token-scaled prefill allowance (no 8s cold-failback cap) floored by rolling latency
// ---------------------------------------------------------------------------------------------

test('a cold failback gets the full uncached-prefill allowance, and the switch window floors at rolling p99', () => {
  const fast = resolveProviderRuntimePolicy(
    { model: 'm', thinkingLevel: 'off', roleAffinity: 'fast' },
    { env: {} },
  )
  const cold = resolveTurnTimeouts(fast, { hasBackup: true, uncachedPromptTokens: 150_000 })
  assert.equal(cold.prefillAllowanceMs, 60_000)
  assert.equal(
    cold.firstEventTimeoutMs,
    tiers.fast.firstEventSwitchMs + 60_000,
    'no 8s cap on a cold backup prefill',
  )
  const warm = resolveTurnTimeouts(fast, { hasBackup: true, uncachedPromptTokens: 0 })
  assert.equal(warm.firstEventTimeoutMs, tiers.fast.firstEventSwitchMs)

  const reasoning = resolveProviderRuntimePolicy({ model: 'm', thinkingLevel: 'high' }, { env: {} })
  const slowTail = resolveTurnTimeouts(reasoning, { hasBackup: true, rollingLatencyP99Ms: 52_000 })
  assert.equal(
    slowTail.firstEventTimeoutMs,
    52_000,
    'a profile that routinely thinks 52s is not abandoned at 40s',
  )
  const capped = resolveTurnTimeouts(reasoning, { hasBackup: true, rollingLatencyP99Ms: 500_000 })
  assert.equal(
    capped.firstEventTimeoutMs,
    reasoning.firstEventTimeoutMs,
    'never above the policy first-event window',
  )
  const quick = resolveTurnTimeouts(reasoning, { hasBackup: true, rollingLatencyP99Ms: 3_000 })
  assert.equal(
    quick.firstEventTimeoutMs,
    tiers.reasoning.firstEventSwitchMs,
    'the tier window stays the floor',
  )

  // The live driver threads the run circuit's rolling p99 through `resolveV9TurnTimeouts`.
  const profile = { ...flashProfile(), thinkingLevel: 'high' as const }
  const live = resolveV9TurnTimeouts(profile, 600_000, undefined, {
    hasBackup: true,
    rollingLatencyP99Ms: 52_000,
  })
  assert.equal(live.firstEventTimeoutMs, 52_000)
  const liveCapped = resolveV9TurnTimeouts(profile, 600_000, undefined, {
    hasBackup: true,
    rollingLatencyP99Ms: 500_000,
  })
  assert.equal(
    liveCapped.firstEventTimeoutMs,
    REASONING_NO_TOKEN_WATCHDOG_MS,
    'a live turn never waits past its no-token watchdog',
  )
})

test('the idle switch window floors at rolling p99 on every tier, and never exceeds the policy idle window', () => {
  const policies = [
    resolveProviderRuntimePolicy(
      { model: 'm', thinkingLevel: 'off', roleAffinity: 'fast' },
      { env: {} },
    ),
    resolveProviderRuntimePolicy({ model: 'm', thinkingLevel: 'high' }, { env: {} }),
  ]
  for (const policy of policies) {
    const { idleSwitchMs } = tiers[policy.timeoutTier]
    const idle = (rollingLatencyP99Ms: number | null) =>
      resolveTurnTimeouts(policy, { hasBackup: true, rollingLatencyP99Ms }).idleTimeoutMs
    const slower = idleSwitchMs + 1_000
    assert.ok(slower < policy.idleTimeoutMs, policy.timeoutTier)
    assert.equal(idle(null), idleSwitchMs, 'no served turn yet: the tier window')
    assert.equal(idle(1_000), idleSwitchMs, 'a quick profile keeps the tier window')
    assert.equal(idle(slower), slower, 'a mid-turn pause within the rolling p99 is not a stall')
    assert.equal(idle(10_000_000), policy.idleTimeoutMs, 'never above the policy idle window')
  }
})

// ---------------------------------------------------------------------------------------------
// 6. One slow turn demotes the persisted profile; only a repeated stall quarantines it
// ---------------------------------------------------------------------------------------------

test('a first stall stays selectable (half-open); consecutive stalls open on the escalation schedule', () => {
  const now = 1_000_000
  const stall = (streak: number) =>
    decideProfileCooldown({
      now,
      hard: false,
      kind: 'stall',
      burstExhausted: false,
      streak,
      retryAfterMs: null,
      cooldownUntilMs: null,
    })
  const { stall: policy, transient } = FAILURE_POLICY.cooldown
  const first = stall(1)
  assert.equal(first.healthState, 'half_open')
  assert.equal(first.cooldownUntil, now + transient.firstFailureMs)
  policy.escalationMs.forEach((stepMs, i) => {
    const repeated = stall(i + 2)
    assert.equal(repeated.healthState, 'open')
    assert.equal(repeated.cooldownUntil, now + stepMs)
  })
  const last = policy.escalationMs[policy.escalationMs.length - 1]!
  assert.equal(stall(policy.escalationMs.length + 5).cooldownUntil, now + last)

  const pool = (d: ReturnType<typeof stall>) =>
    selectProfilePool([
      { ...flashProfile(), healthState: d.healthState, cooldownUntil: d.cooldownUntil },
    ])
  assert.equal(pool(first).length, 1, 'one slow turn never empties a single-profile pool')
  assert.equal(pool(stall(2)).length, 0)
})
