/**
 * V9-B2 Live Turn Driver — runs one `openProfileStream` attempt per hop, routed by the run's
 * `ProviderCircuitBreakerRouter`, for the Option 7 investigator loop with bounded per-turn stall timeouts
 * (`resolveV9TurnTimeouts`) and full-turn failover across all candidate profiles (including mid-stream SSE stalls
 * after `start` / partial deltas).
 *
 * Provider health is RUN-scoped (`runProviderCircuit`): every parallel hunter / planner / asset turn of a
 * run shares one circuit, so a sibling's stall / 429 / repeated 5xx cools that profile for everyone. Each
 * failover hop re-routes through the shared circuit (a profile cooled mid-turn is skipped in 0ms), and a
 * stall trip preempts sibling attempts still waiting on the same profile without any streamed content.
 */
import { normalizeContext } from '@earendil-works/pi-ai'
import { overflowHalveWindow, providerOptionsFor, resolveProviderRuntimePolicy } from '../provider-runtime-policy.ts'
import { hiddenText, hideSecrets } from '../core/redact/hidden-text.ts'
import { redact } from '../redact.ts'
import { recordProfileFailure, recordProfileSuccess, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { BudgetExceededError, classifyProviderFailure, ProviderFailureError } from '../runtime/llm/provider.ts'
import { createTelemetryEmitter, type LlmPermitGrant, noProviderTestSeams } from '../runtime/llm/provider-core-options.ts'
import { buildProviderModel, openProfileStream, type OpenProfileStream, pricesRoseSince } from '../runtime/llm/provider-core-stream.ts'
import { recordAttemptFailure, settleFailedAttempt, settleServedAttempt } from '../runtime/llm/provider-attempt-settlement.ts'
import { toolChoiceOptionOf } from '../runtime/llm/provider-wire-capabilities.ts'
import { createKvPrefixGuard } from './live-turn-kv-prefix.ts'
import { createCassetteRecorder } from './cassette.ts'
import { outsizesOverflow } from '../runtime/llm/model-pool.ts'
import { shouldRetryProviderTransport } from '../runtime/llm/retry-backoff.ts'
import { v9SessionKey } from './v9-session-key.ts'
import { costSourceOfSum } from '../core/usage/turn-usage.ts'
import type { ContextTurnUsage } from './swarm-worker.ts'
import { estimatePromptTokens } from './prompt-budget.ts'
import { attachTurnUsage } from './swarm-worker.ts'
import { attachTurnStopReason, turnStopReasonOf } from './turn-stop-reason.ts'
import type { ContextMessage, Option7TurnDriver, Option7TurnRequest, TurnResult } from './engine-contracts.ts'
import type { InvestigatorAction } from './tools/index.ts'
import type { ProviderCircuitFailureKind } from '../runtime/llm/provider-circuit.ts'
import { llmConcurrencyGovernorFor } from '../runtime/llm/llm-concurrency-governor.ts'
import { isGovernorSaturated } from '../runtime/llm/provider-circuit-spillover.ts'
import { runProviderCircuit } from './run-provider-circuit.ts'
import { RunLimitError } from './run-limit-error.ts'
import {
  hopCauseOf, hopFailoverCounter, type InFlightAttempt, PREEMPTED_MESSAGE, PROVIDER_FAILOVER_SIBLING_PREEMPTED_COUNTER,
  preemptSilentSiblings,
} from './live-turn-sibling-preempt.ts'
import { awaitCoolingSibling } from './live-turn-cooldown-wait.ts'
import { awaitPeakLoadRetry, providerErrorFields } from './live-turn-peak-load-retry.ts'
import { earliestPoolRecovery, exhaustedTurnError, TurnExhaustion } from './live-turn-exhaustion.ts'
import {
  emitFailbackEvents, type FailbackTelemetrySink, noteFailbackDemotedLead, noteFailbackPinReleased, notePinSaturationShift,
} from './live-turn-failback-telemetry.ts'
import { resolveActiveStreamTotalTimeoutMs } from '../core/budgets/run-safety-budgets-llm.ts'
import type { HostTimer } from '../core/fx/host-runtime.ts'
import { err, isErr, ok, type Result } from '../core/fx/result.ts'
import { tryRecordEvent, tryStore } from '../core/fx/try-store.ts'
import type { LlmCallOverBudget, LlmSpendMeter } from '../core/ports/llm-spend.ts'
import { PROVIDER_STALL_CREDIT_COUNTER } from './provider-stall-credit.ts'
import {
  createServedCallOrigins, TOOL_CALL_ID_FAILOVER_SANITIZED_COUNTER, toV9PiMessages, turnWireOrigin, type ServedCallOrigins,
} from './live-turn-call-ids.ts'
import { readEngineRunConfig } from '../core/config/index.ts'
import { LLM_COUNTERS } from '../core/ports/llm-telemetry.ts'
import {
  type AssistantContentPart, createLlmTurnTally, extractActionsFromContent, type LlmTurnTally,
} from './live-turn-output.ts'
import { resolveV9TurnTimeouts } from './live-turn-timeouts.ts'
import { resolveCassetteOrigins, spendsTransportRetry, toCircuitFailureKind, waitSingleProfileRetry } from './live-turn-attempt-support.ts'
import {
  ASSISTANT_OUTPUT_TRUNCATED_COUNTER, ASSISTANT_TEXT_PRESERVED_COUNTER, bumpTraceCounter, CASSETTE_RECORD_DROPPED_COUNTER,
  createTurnDriverSubstrate, TURN_SERVED_EVENT, type TurnServedDetail, type V9TurnDriverDeps,
} from './live-turn-driver-deps.ts'
import {
  isOneShotPlannerRequest, noteToolSurface, option7ActiveTools, type Option7SurfaceTurnRequest,
} from './live-turn-tool-surface.ts'
import { LLM_REPLAY_ARGS_WIRE_COERCED_COUNTER, LLM_REPLAY_PARTS_PRESERVED_COUNTER } from './assistant-parts-codec.ts'

export {
  ASSISTANT_OUTPUT_TRUNCATED_COUNTER, ASSISTANT_TEXT_PRESERVED_COUNTER, CASSETTE_RECORD_DROPPED_COUNTER,
  createTurnDriverSubstrate, TURN_SERVED_EVENT, type TurnDriverSubstrate, type V9TurnDriverDeps, type V9TurnDriverMetrics,
} from './live-turn-driver-deps.ts'
export {
  COORDINATOR_TURN_COUNTER, isOneShotPlannerRequest, OPTION7_PI_TOOLS, option7ActiveTools, type Option7SurfaceTurnRequest,
  UNDECLARED_TOOL_DROPPED_COUNTER,
} from './live-turn-tool-surface.ts'
export { v9SessionKey } from './v9-session-key.ts'
export { resolveV9TurnTimeouts, type V9TurnTimeoutOverrides } from './live-turn-timeouts.ts'
export { extractActionsFromContent, type LlmTurnCounters, readTurnLlmCounters } from './live-turn-output.ts'

/** Prompt-token estimate of one request (BPE prior); feeds the prefill-aware first-event window. */
const estimateRequestTokens = (messages: readonly ContextMessage[]): number =>
  messages.reduce((n, m) => n + estimatePromptTokens(m.content), 0)

interface CandidateAttemptOutcome {
  readonly ok: boolean
  readonly terminated: boolean
  readonly actions?: readonly InvestigatorAction[]
  readonly failureKind?: ProviderCircuitFailureKind
  readonly failureMessage?: string
  readonly retryable?: boolean
  readonly status?: number | null
  readonly retryAfterMs?: number | null
  readonly hard?: boolean
  readonly preempted?: boolean
  /** The attempt's typed provider failure (status/kind), carried into the pool-exhausted throw. */
  readonly providerFailure?: ProviderFailureError | null
  /** `providerFailure` when the attempt produced no output: `awaitPeakLoadRetry` decides whether it is re-sent as it was. */
  readonly rejection?: ProviderFailureError | null
  /** The provider answered with a stream before the attempt failed. */
  readonly streamAccepted?: boolean
  /** The provider's prices rose past the cap of the attempt, which is sent once more at those of now. */
  readonly hasPriceRisen?: boolean
  readonly elapsedMs: number
}

/** Per-candidate prefill split (this session's last served prompt on THAT profile is its warm prefix) + latency p99. */
interface CandidatePrefill {
  readonly cachedPromptTokens: number
  readonly uncachedPromptTokens: number
  /** The profile's rolling served-latency p99 from the run circuit (`null` before its first served turn). */
  readonly rollingLatencyP99Ms: number | null
}

/** A turn as run events name it: the id of its asset and its number. */
const turnName = ({ asset, turn }: Option7TurnRequest) => hiddenText`${hideSecrets(asset.assetId, [])} turn ${turn}`

/** Provider-telemetry scenario of every v9 turn. */
const V9_SCENARIO = 'v9-option7'

/** Prompt-cache prefixes are per provider profile: a failover hop to a cold backup re-prefills the whole prompt. */
const servedPrefixKey = (sessionKey: string, profileId: string): string => `${sessionKey}\u0000${profileId}`

async function runCandidateAttempt(
  deps: V9TurnDriverDeps,
  candidate: ResolvedModelProfile,
  req: Option7SurfaceTurnRequest,
  sessionKey: string,
  parentSessionKey: string | null,
  remainingMs: number,
  attempt: InFlightAttempt,
  hasBackup: boolean,
  prefill: CandidatePrefill,
  tally: LlmTurnTally, spend: LlmSpendMeter, callOrigins: ServedCallOrigins, lastPermitWaitMs: Map<string, number>,
): Promise<Result<CandidateAttemptOutcome, LlmCallOverBudget>> {
  const attemptStartMs = attempt.startedAtMs
  const oneShotPlanner = isOneShotPlannerRequest(req)
  const timeouts = resolveV9TurnTimeouts(candidate, remainingMs, deps.turnTimeouts, {
    ...(deps.purpose ? { purpose: deps.purpose } : {}),
    isOneShotPlanner: oneShotPlanner, hasBackup, uncachedPromptTokens: prefill.uncachedPromptTokens,
    rollingLatencyP99Ms: prefill.rollingLatencyP99Ms,
  })
  let usage: ContextTurnUsage | undefined
  const turnController = attempt.controller
  const preemptedOutcome = (elapsedMs: number): CandidateAttemptOutcome => ({
    ok: false, terminated: false, failureKind: 'stall_timeout', failureMessage: PREEMPTED_MESSAGE, retryable: true, hard: false, preempted: true, elapsedMs,
  })
  // The hard guard arms at the AIMD permit grant: time queued behind the local permit is not provider time. A stream
  // emitting substantive output extends it once to the active-stream total (still run-horizon bounded).
  let hardTimer: HostTimer | undefined
  let guardExtended = false
  const armHardGuard = (permitAtMs: number, totalMs: number) => {
    hardTimer?.dispose()
    const nowMs = deps.runtime.monotonicNow()
    const hardGuardMs = Math.max(100, Math.min(remainingMs - (nowMs - attemptStartMs), permitAtMs + totalMs + 500 - nowMs))
    hardTimer = deps.runtime.schedule(hardGuardMs, () => {
      turnController.abort(new ProviderFailureError('The v9 model turn timed out.', { kind: 'stall', emitted: false, retryable: true, hard: false, profileId: candidate.id }))
    }, 'unref')
  }
  const onPermitGranted = (grant: LlmPermitGrant) => {
    if (!oneShotPlanner) {
      if (grant.permitWaitMs > 0) lastPermitWaitMs.set(sessionKey, grant.permitWaitMs)
      else lastPermitWaitMs.delete(sessionKey)
    }
    try {
      const message = hiddenText`${hideSecrets(candidate.name, [])} granted a permit after ${grant.permitWaitMs}ms.`
      deps.storage.event(deps.run.id, 'llm.permit_acquired', message, {
        // The store redacts `sessionId`: the asset and branch name the conversation in the persisted row.
        assetId: req.asset.assetId, branchId: req.branchId, turn: req.turn, profileId: candidate.id, ...grant, sessionId: sessionKey,
      })
    } catch { /* telemetry is additive */ }
    if (attempt.permitAtMs !== null) return // a same-call transport re-send keeps the first grant's guard
    attempt.permitAtMs = deps.runtime.monotonicNow()
    armHardGuard(attempt.permitAtMs, timeouts.totalTimeoutMs)
  }
  /** The run stopped this attempt: say why, unless an earlier reason is already latched. */
  const stoppedByRun = (elapsedMs: number): CandidateAttemptOutcome => {
    if (deps.metrics.terminationReason === 'completed')
      deps.metrics.terminationReason = deps.horizon.remainingMs() <= 0 ? 'timed_out' : 'aborted'
    return { ok: false, terminated: true, elapsedMs }
  }
  const attemptSignal = AbortSignal.any(req.signal ? [deps.signal, turnController.signal, req.signal] : [deps.signal, turnController.signal])
  let opened: OpenProfileStream | null = null
  /** An attempt that failed with `error`, typed by the transport when a request was opened. */
  const failedOutcome = (error: unknown, elapsedMs: number): CandidateAttemptOutcome => {
    const context = { emitted: opened?.attempt.outputStarted === true, profileId: candidate.id }
    const typed = opened ? settleFailedAttempt(opened, error, context) : classifyProviderFailure(error, context)
    if (opened) recordAttemptFailure(createTelemetryEmitter(options), candidate, opened.attempt, typed, false, null)
    return {
      ok: false, terminated: false, failureKind: toCircuitFailureKind(typed),
      failureMessage: typed?.message ?? (error instanceof Error ? error.message : String(error)),
      retryable: typed ? (typed.retryable || typed.kind === 'stall' || typed.kind === 'stream_drop') : true,
      status: typed?.status ?? null, retryAfterMs: typed?.retryAfterMs ?? null, hard: typed?.hard ?? false,
      providerFailure: typed, elapsedMs,
      rejection: opened && !opened.attempt.outputStarted ? typed : null,
      streamAccepted: opened?.attempt.streamAccepted === true,
    }
  }
  const options = providerOptionsFor(deps.run.id, 'tactical', deps.purpose ?? 'worker', {
    runtime: deps.runtime, signal: attemptSignal, secrets: deps.secrets,
    // An aborted / preempted attempt bills this profile's warm served prefix at the cached rate, not the full prompt.
    ...(prefill.cachedPromptTokens > 0 ? { estimatedCachedInputTokens: prefill.cachedPromptTokens } : {}),
    timeouts: {
      kind: 'explicit', firstEventMs: timeouts.firstEventTimeoutMs, idleMs: timeouts.idleTimeoutMs, totalMs: timeouts.totalTimeoutMs,
    },
    beforeCall: deps.assertRunLimit, spend,
    onTelemetry: tally.observe,
    onReasoningAdaptation: ({ event, model, protocol, from, ...change }) => {
      const to = 'to' in change ? change.to : 'none'
      try {
        const name = hideSecrets(candidate.name, [])
        const efforts = [hideSecrets(from ?? 'unset', []), hideSecrets(to, [])] as const
        const message = hiddenText`${name} refused reasoning effort ${efforts[0]}; the turn was re-sent with ${efforts[1]}.`
        deps.storage.event(deps.run.id, `llm.${event}`, message, {
          provider: candidate.name, profileId: candidate.id, model, protocol, from, ...change, to,
        })
      } catch { /* telemetry is additive; the transport also logs the adaptation */ }
    },
    // B2: the sanitized pi-ai stream buffers events until terminal, so liveness flips on the first upstream SSE
    // frame instead; a healthy, actively streaming sibling is never preempted by another turn's stall trip.
    onStreamActivity: () => {
      attempt.live = true
      if (guardExtended || attempt.permitAtMs === null) return
      guardExtended = true
      armHardGuard(attempt.permitAtMs, resolveActiveStreamTotalTimeoutMs(timeouts.totalTimeoutMs))
    },
    onPermitGranted,
    onUsage: u => {
      const tokens = u.inputTokens + u.outputTokens
      deps.metrics.costUsd += u.costUsd; deps.metrics.tokens += tokens
      // The served request's real prompt size calibrates the worker's ContextCompactor (closed loop).
      // The turn's own cost (summed over its calls) meters per-worker USD shares without the whole-run meter.
      const costUsd = (usage?.costUsd ?? 0) + u.costUsd
      const cachedInputTokens = u.cachedInputTokens ?? 0
      const costSource = costSourceOfSum(usage?.costSource, u.costSource)
      usage = {
        actualInputTokens: u.inputTokens, actualOutputTokens: u.outputTokens, cachedInputTokens, costUsd,
        ...(u.reasoningTokens ? { reasoningTokens: u.reasoningTokens } : {}),
        ...(costSource ? { costSource } : {}),
        ...(u.upstreamProvider ? { upstreamProvider: u.upstreamProvider } : {}),
      }
    },
    onProfileSuccess: id => storeProfileHealth(deps, id, () => recordProfileSuccess(id, deps.storage)),
    // Only a served attempt whose headers exhausted the burst reports here; `serveTurn` records every failed one.
    onProfileFailure: (id, err, hard, meta) => {
      if (oneShotPlanner) return
      storeProfileHealth(deps, id, () => recordProfileFailure(id, err, hard, deps.storage, meta, deps.runtime.wallNow))
    },
  })

  try {
    const model = buildProviderModel(candidate, V9_SCENARIO, options)
    const replay = toV9PiMessages(req.messages, model, callOrigins.of(sessionKey, parentSessionKey), deps.runtime.wallNow)
    const { systemPrompt, piMessages, assistantTextPreserved, failoverSanitized } = replay
    if (assistantTextPreserved > 0) bumpTraceCounter(deps, ASSISTANT_TEXT_PRESERVED_COUNTER)
    tally.bump(TOOL_CALL_ID_FAILOVER_SANITIZED_COUNTER, failoverSanitized) // cross-wire replay only (0 = verbatim)
    tally.bump(LLM_REPLAY_PARTS_PRESERVED_COUNTER, replay.partsPreserved)
    tally.bump(LLM_REPLAY_ARGS_WIRE_COERCED_COUNTER, replay.argsWireCoerced)
    const activeTools = option7ActiveTools(req.toolNames, deps.tools)
    const opening = await openProfileStream(candidate, V9_SCENARIO, options, deps.providerSeams ?? noProviderTestSeams, {
      method: 'stream',
      transcript: normalizeContext({ systemPrompt, messages: piMessages, ...(activeTools.length > 0 ? { tools: activeTools } : {}) }),
      streamOptions: {
        // `prompt_cache_key` and session affinity: a fork reads the cache shard its parent warmed.
        sessionId: parentSessionKey ?? sessionKey, signal: attemptSignal,
        ...(activeTools.length > 0 ? toolChoiceOptionOf(candidate.protocol, req.toolChoice ?? 'auto') : {}),
      },
    })
    if (isErr(opening)) return opening // only this call does not fit: a smaller call of the run may still go
    opened = opening.value
    for await (const { type } of opened.stream) {
      if (type !== 'start' && type !== 'error' && type !== 'done') attempt.live = true
    }
    const result = await opened.stream.result()
    const elapsedMs = Math.round(deps.runtime.monotonicNow() - attemptStartMs)
    const failed = result.stopReason === 'aborted' || result.stopReason === 'error'
    // Every provider window clamps to the run deadline, so at the deadline the provider's own timeout may report first.
    if (failed && (deps.signal.aborted || deps.horizon.remainingMs() <= 0)) return ok(stoppedByRun(elapsedMs))
    if (result.stopReason === 'aborted') {
      if (req.signal?.aborted) return ok({ ok: false, terminated: true, elapsedMs }) // stage-scoped cap: never a provider failure, never a run stop
      if (attempt.preempted) return ok(preemptedOutcome(elapsedMs))
      return ok({
        ok: false, terminated: false, failureKind: 'stall_timeout', failureMessage: 'The v9 model turn timed out.',
        retryable: true, hard: false, elapsedMs,
      })
    }
    if (opened.attempt.overBudget) return err(opened.attempt.overBudget)
    if (result.stopReason === 'error') {
      const hasPriceRisen = await pricesRoseSince(candidate, opened.attempt, options, deps.providerSeams ?? noProviderTestSeams)
      return ok({ ...failedOutcome(result.errorMessage ?? 'v9 provider turn failed', elapsedMs), hasPriceRisen })
    }
    settleServedAttempt(opened, candidate.id, options)
    const servedWire = turnWireOrigin(model)
    const actions = extractActionsFromContent(result.content as ReadonlyArray<AssistantContentPart>, servedWire, (field, droppedChars) => {
      bumpTraceCounter(deps, ASSISTANT_OUTPUT_TRUNCATED_COUNTER, { assetId: req.asset.assetId, turn: req.turn, field, droppedChars })
    })
    callOrigins.record(sessionKey, actions, servedWire) // replays verbatim on this wire, portable elsewhere
    // The provider's real stop reason rides the actions: a `length`-truncated reply is continued, never a clean finish.
    const served = attachTurnStopReason(usage ? attachTurnUsage(actions, usage) : actions, turnStopReasonOf(result.stopReason))
    return ok({ ok: true, terminated: false, actions: served, elapsedMs })
  } catch (error) {
    const elapsedMs = Math.round(deps.runtime.monotonicNow() - attemptStartMs)
    if (error instanceof BudgetExceededError) {
      deps.metrics.terminationReason = 'budget_exhausted'
      return ok({ ok: false, terminated: true, elapsedMs })
    }
    // `assertRunLimit` already latched why: the run refused this send, the provider never failed it.
    if (error instanceof RunLimitError) return ok({ ok: false, terminated: true, elapsedMs })
    if (deps.signal.aborted || deps.horizon.remainingMs() <= 0) return ok(stoppedByRun(elapsedMs))
    if (req.signal?.aborted) return ok({ ok: false, terminated: true, elapsedMs })
    if (attempt.preempted) return ok(preemptedOutcome(elapsedMs))
    return ok(failedOutcome(error, elapsedMs))
  } finally {
    opened?.release() // before any retry backoff or failover hop
    attempt.maxEventLoopDelayMs = opened?.attempt.loopDelay.maxMs() ?? null
    hardTimer?.dispose()
  }
}

/** Live-trace counter: a profile's health the store refused, so Settings shows an older one. */
const PROFILE_HEALTH_NOT_STORED_COUNTER = 'llm.profile_health.not_stored'

/** Store a profile's health; one the store refused is counted, for routing within the run does not need it. */
function storeProfileHealth(
  deps: Pick<V9TurnDriverDeps, 'storage' | 'run' | 'metrics'>,
  profileId: string,
  write: () => void,
): void {
  const stored = tryStore('profile_health_not_stored', profileId, write)
  if (isErr(stored)) bumpTraceCounter(deps, PROFILE_HEALTH_NOT_STORED_COUNTER, { profileId })
}

/** Build the resilient Option 7 turn driver with circuit-breaker failover and bounded turn timeouts. */
export function createV9TurnDriver(input: V9TurnDriverDeps): Option7TurnDriver {
  const { inFlight, hardFailed, spend } = input.substrate ?? createTurnDriverSubstrate(input, 'main')
  const deps: V9TurnDriverDeps = input
  const { llmCassettePlaybackPath: playbackPath, llmCassetteRecordPath: recordPath } = readEngineRunConfig()
  if (playbackPath) throw new Error('KOVO_LLM_CASSETTE_PLAYBACK in-process playback is retired: replay cassettes over the real /v1/responses SSE wire with Synth-LLM replayCassettePolicy.')
  const cassetteOrigins = recordPath ? resolveCassetteOrigins(deps) : []
  // A manifest truncates the file: every run records one fresh cassette keyed exactly like the wire session key.
  const recorder = recordPath
    ? createCassetteRecorder(recordPath, {
        knownOrigins: cassetteOrigins, secrets: deps.secrets, runId: deps.run.id, manifest: { mode: 'v9-option7' },
      })
    : null
  const circuitRouter = runProviderCircuit(deps.run.id, { now: deps.runtime.monotonicNow })
  /** Wire each served call id came from: same-wire history replays verbatim, cross-wire failover replays portable ids. */
  const callOrigins = createServedCallOrigins()
  const kvPrefix = createKvPrefixGuard()
  /** Estimated prompt tokens of each conversation's last served request per profile (bounded by conversations x pool). */
  const servedPromptTokens = new Map<string, number>()
  /** How long each conversation's last granted call queued for its permit (absent when it did not). */
  const lastPermitWaitMs = new Map<string, number>()
  /** Failback demotion lives in the run-shared circuit (ONE state machine); this sink only reports its transitions. */
  const failback: FailbackTelemetrySink = {
    storage: deps.storage, run: deps.run, bumpCounter: (key, detail) => bumpTraceCounter(deps, key, detail),
  }
  /** A failover target is routable while its shared circuit is not cooling and it is outside its hard cooldown. */
  const isRoutable = (profileId: string): boolean => circuitRouter.getProviderState(profileId) !== 'OPEN' && !hardFailed.excludes(profileId)
  /** One more call would queue: calls routed but not at the semaphore yet count, so a burst opened together still spreads. */
  const isSaturated = (profileId: string): boolean => {
    const unasked = [...(inFlight.get(profileId) ?? [])].filter(a => a.permitAtMs === null).length
    return isGovernorSaturated(llmConcurrencyGovernorFor(profileId, deps.runtime).snapshot(), unasked)
  }
  let lastAllCoolingEventMs: number | null = null // `monotonicNow()` may start at 0: never a zero sentinel
  const noteAllCooling = (req: Option7TurnRequest, profileIds: readonly string[]): void => {
    const now = deps.runtime.monotonicNow()
    if (lastAllCoolingEventMs !== null && now - lastAllCoolingEventMs < 30_000) return
    lastAllCoolingEventMs = now
    try {
      const routed = hiddenText`routing ${turnName(req)} to the earliest-expiring profile`
      const message = hiddenText`Option 7 v9: every provider profile is cooling down; ${routed}.`
      deps.storage.event(deps.run.id, 'v9.option7.provider_cooldown_all_open', message, {
        assetId: req.asset.assetId, turn: req.turn, profileIds: [...profileIds],
        cooldownRemainingMs: profileIds.map(id => circuitRouter.cooldownRemainingMs(id)),
      })
    } catch { /* telemetry is additive */ }
  }
  /** An unserved turn; `checkRunLimit` latches the run's stop reason on `metrics`. */
  const terminated = (): TurnResult => {
    deps.checkRunLimit()
    return err({ kind: 'stopped' })
  }
  // Multi-turn branches send a byte-frozen messages[0..1]; upstream prefix rewrites ride in an append-only tail delta.
  const guardKvPrefix = (req: Option7TurnRequest): Option7TurnRequest => {
    const out = kvPrefix.apply(`${req.asset.assetId}\u0000${req.branchId}`, req.turn, req.messages)
    deps.metrics.kvPrefix = kvPrefix.telemetry()
    if (out.firstDrift) {
      try {
        const kept = hiddenText`kept the messages[0..1] prefix frozen on ${turnName(req)}`
        const message = hiddenText`Option 7 v9 ${kept}; host prefix rewrites moved to a tail delta.`
        deps.storage.event(deps.run.id, 'v9.kv_prefix.drift_absorbed', message, {
          assetId: req.asset.assetId, branchId: req.branchId, turn: req.turn, driftedIndexes: [...out.driftedIndexes], ...deps.metrics.kvPrefix,
        })
      } catch { /* telemetry is additive */ }
    }
    return out.messages === req.messages ? req : { ...req, messages: out.messages }
  }
  /** Credit a discarded attempt's wall clock back onto the run deadline (bounded by the ledger's ceiling). */
  const creditDiscarded = (
    req: Option7TurnRequest, tally: LlmTurnTally, candidate: ResolvedModelProfile, attempt: InFlightAttempt,
    outcome: CandidateAttemptOutcome,
  ): void => {
    const kind = outcome.failureKind ?? 'other'
    const credit = deps.horizon.creditStall({
      failureKind: kind, status: outcome.status ?? null,
      startedAtMs: attempt.startedAtMs, endedAtMs: attempt.startedAtMs + outcome.elapsedMs,
    })
    if (credit && credit.creditedMs > 0) {
      tally.bump(PROVIDER_STALL_CREDIT_COUNTER, credit.creditedMs)
      try {
        const name = hideSecrets(candidate.name, [])
        const message = hiddenText`Option 7 v9 credited ${credit.creditedMs}ms of discarded ${name} (${kind}) wait to the deadline.`
        deps.storage.event(deps.run.id, 'v9.option7.provider_stall_credit', message, {
          assetId: req.asset.assetId, turn: req.turn, profileId: candidate.id, failureKind: kind, ...credit,
        })
      } catch { /* telemetry is additive; the ledger's effective deadline stays authoritative */ }
    }
  }
  /** Counts a re-send, or the wait before one, in the run's saved numbers and the turn's tally; never as a call. */
  const noteResend = (
    tally: LlmTurnTally, { id, name, model }: ResolvedModelProfile, event: { readonly retried: true } | { readonly retryWaitMs: number },
  ): void =>
    createTelemetryEmitter({ runId: deps.run.id, onTelemetry: tally.observe }, { profileId: id, providerName: name, model })?.({
      ...event, countCall: false,
    })
  const serveTurn = async (req: Option7TurnRequest, tally: LlmTurnTally): Promise<TurnResult> => {
    if (deps.checkRunLimit() !== null || req.signal?.aborted) return terminated()
    const oneShotPlanner = isOneShotPlannerRequest(req)
    noteToolSurface(deps, req.toolNames)
    const sendReq = oneShotPlanner ? req : guardKvPrefix(req)
    const sessionKey = v9SessionKey(deps.run.id, req.asset.assetId, req.branchId)
    const parentSessionKey = req.forkedFromBranchId === undefined
      ? null
      : v9SessionKey(deps.run.id, req.asset.assetId, req.forkedFromBranchId)
    // Only a fork's opening turn: a pin the router releases later stays released.
    if (parentSessionKey !== null && req.turn === 0) circuitRouter.inheritStickyProvider(sessionKey, parentSessionKey)
    // Prefill-aware first-event window: only the tail appended since this conversation's last served prompt ON THE
    // SAME profile is uncached (resolved per candidate below; a cold failover backup prefills everything).
    const promptTokens = estimateRequestTokens(sendReq.messages)
    // Turn boundary: the only place a slow / aged fallback pin is released (`v9.option7.provider_failback_released`);
    // mid-turn re-routes below pass no session, so the KV prefix never moves inside a turn.
    const pinnedId = oneShotPlanner ? null : circuitRouter.getStickyProvider(sessionKey)
    const congestion = pinnedId === null ? null : {
      lastPermitWaitMs: lastPermitWaitMs.get(sessionKey) ?? 0,
      servedPromptTokens: servedPromptTokens.get(servedPrefixKey(sessionKey, pinnedId)) ?? promptTokens,
    }
    const { ordered, allOpenFallback, failbackDemoted, failbackReleased, saturationShift } = circuitRouter.orderCandidates(
      hardFailed.route(deps.pool), oneShotPlanner ? undefined : { sessionId: sessionKey }, isSaturated, congestion,
    )
    noteFailbackDemotedLead(failback, req, failbackDemoted)
    noteFailbackPinReleased(failback, req, failbackReleased)
    notePinSaturationShift(failback, req, saturationShift)
    if (allOpenFallback && ordered.length > 1) noteAllCooling(req, ordered.map(c => c.id))
    // A lone-profile pool re-sends every transient failure to it, bounded by the run horizon, aborts, backoff and, for
    // stalls and broken streams, the caller's `maxTransportRetries`; a multi-profile pool walks its routed hops, then waits
    // (bounded) for any untried cooling sibling before exhausting them throws the typed failure the engine isolates.
    const single = deps.pool.length === 1
    const plan = [...ordered]
    const tried = new Set<string>()
    const failureSummaries: string[] = []
    const overflowWindows: number[] = []
    const holdsPrompt = (p: ResolvedModelProfile): boolean =>
      outsizesOverflow(resolveProviderRuntimePolicy(p), Math.max(0, ...overflowWindows))
    const exhaustion = new TurnExhaustion<CandidateAttemptOutcome>()
    let peakLoadRetries = 0
    let spentTransportRetries = 0

    for (let i = 0; i < plan.length; i += 1) {
      if (deps.checkRunLimit() !== null || req.signal?.aborted) return terminated()
      const remainingMs = deps.horizon.remainingMs()
      if (remainingMs <= 0) { deps.metrics.terminationReason = 'timed_out'; return terminated() }
      if (i > 0 && !single && !allOpenFallback) {
        // Re-route the remaining hops through the shared run circuit: a sibling may have cooled one of them
        // while this turn's previous hop was in flight. All-cooling keeps ONE earliest-expiry hop (fail-available).
        const remaining = plan.slice(i)
        const rerouted = circuitRouter.orderCandidates(remaining, undefined, isSaturated)
        const next = rerouted.allOpenFallback ? rerouted.ordered.slice(0, 1) : rerouted.ordered
        const skipped = remaining.filter(c => !next.includes(c))
        if (skipped.length > 0) {
          try {
            const message = hiddenText`Option 7 v9 skipped ${skipped.length} cooling profile(s) on ${turnName(req)}.`
            deps.storage.event(deps.run.id, 'v9.option7.provider_cooldown_skip', message, {
              assetId: req.asset.assetId, turn: req.turn, skippedProfileIds: skipped.map(c => c.id),
              cooldownRemainingMs: skipped.map(c => circuitRouter.cooldownRemainingMs(c.id)), allCooling: rerouted.allOpenFallback,
            })
          } catch { /* telemetry is additive */ }
        }
        plan.splice(i, plan.length - i, ...next)
        if (i >= plan.length) break
      }
      const candidate = plan[i]!
      tried.add(candidate.id)
      let attempt: InFlightAttempt
      let outcome: CandidateAttemptOutcome
      // Sent once, or twice after a peak-load rejection or error frame: the first is no health evidence.
      for (let sends = 0; ; sends += 1) {
        if (sends > 0 || (single && i > 0)) noteResend(tally, candidate, { retried: true })
        attempt = {
          controller: new AbortController(), startedAtMs: deps.runtime.monotonicNow(), preemptible: !oneShotPlanner,
          failoverProfileIds: single ? [] : plan.slice(i + 1).map(c => c.id), live: false, preempted: false, permitAtMs: null,
          maxEventLoopDelayMs: null,
        }
        const siblings = inFlight.get(candidate.id) ?? new Set<InFlightAttempt>()
        inFlight.set(candidate.id, siblings.add(attempt))
        try {
          // Only a hop that can serve now is a backup: a cooling sibling never justifies cutting this attempt short.
          const hasBackup = !single && plan.slice(i + 1).some(c => isRoutable(c.id))
          const cachedPromptTokens = Math.min(promptTokens, servedPromptTokens.get(servedPrefixKey(sessionKey, candidate.id)) ?? 0)
          const prefill: CandidatePrefill = {
            cachedPromptTokens, uncachedPromptTokens: promptTokens - cachedPromptTokens,
            rollingLatencyP99Ms: circuitRouter.rollingLatencyP99Ms(candidate.id),
          }
          const send = () => runCandidateAttempt(
            deps, candidate, sendReq, sessionKey, parentSessionKey, deps.horizon.remainingMs(), attempt, hasBackup, prefill, tally,
            spend, callOrigins, lastPermitWaitMs,
          )
          let sent = await send()
          if (!isErr(sent) && sent.value.hasPriceRisen) {
            attempt.permitAtMs = null // a request of its own: it queues, and its guard arms, anew
            sent = await send()
          }
          if (isErr(sent)) return sent // no other profile is asked: the money is the run's, not the profile's
          outcome = sent.value
        } finally {
          siblings.delete(attempt)
          if (siblings.size === 0 && inFlight.get(candidate.id) === siblings) inFlight.delete(candidate.id)
        }
        if (outcome.terminated) return terminated()
        // A lone profile keeps its own horizon-bounded re-sends below.
        const waitedMs = single ? null : await awaitPeakLoadRetry({
          ...deps, req, profileId: candidate.id, rejection: outcome.rejection ?? null,
          streamAccepted: outcome.streamAccepted === true, attempt: sends, spentRetries: peakLoadRetries,
        })
        if (waitedMs === null) break
        peakLoadRetries += 1
        noteResend(tally, candidate, { retryWaitMs: waitedMs })
        creditDiscarded(req, tally, candidate, attempt, outcome)
        if (deps.checkRunLimit() !== null || req.signal?.aborted || deps.signal.aborted) return terminated()
        if (deps.horizon.remainingMs() <= 0) { deps.metrics.terminationReason = 'timed_out'; return terminated() }
      }
      if (outcome.ok && outcome.actions) {
        hardFailed.clear(candidate.id)
        emitFailbackEvents(failback, req, circuitRouter.recordSuccess(candidate.id, oneShotPlanner ? undefined : sessionKey, {
          startedAtMs: attempt.startedAtMs, latencyMs: outcome.elapsedMs,
        }))
        const served: TurnServedDetail = {
          assetId: req.asset.assetId, branchId: req.branchId, turn: req.turn, profileId: candidate.id, model: candidate.model,
        }
        tryRecordEvent(deps.storage, deps.run.id, TURN_SERVED_EVENT, `${candidate.name} served turn ${req.turn}.`, served)
        if (!oneShotPlanner) servedPromptTokens.set(servedPrefixKey(sessionKey, candidate.id), promptTokens)
        if (recorder) {
          // A write / redaction refusal never disrupts the live turn, but is counted (never silently erased).
          const toolLess = option7ActiveTools(sendReq.toolNames, deps.tools).length === 0
          try { recorder.recordTurn(req, outcome.actions, 'stop', { toolLess }) } catch (err) {
            bumpTraceCounter(deps, CASSETTE_RECORD_DROPPED_COUNTER, {
              assetId: req.asset.assetId, turn: req.turn, reason: err instanceof Error ? err.name : 'unknown',
            })
          }
        }
        return ok(outcome.actions)
      }
      exhaustion.note(outcome)
      hardFailed.note(candidate.id, outcome.hard === true)
      const kind = outcome.failureKind ?? 'other'
      const cleanMsg = redact(outcome.failureMessage ?? 'v9 provider turn failed', deps.secrets).slice(0, 180)
      // Only a prompt-size failure (`context_overflow`) on a large one-shot planner turn is isolated from the shared
      // circuit: stalls, rate limits, stream drops and 5xx are provider-health evidence and MUST trip the breaker.
      const isolatePlannerFailure = oneShotPlanner && kind === 'context_overflow'
      // A preempted attempt is the sibling's stall evidence, already recorded: never double-count it. An abort while
      // still queued on the local AIMD permit never reached the provider: neutral, never provider-health evidence.
      const permitAtMs = attempt.permitAtMs
      const queuedAbort = permitAtMs === null && kind === 'stall_timeout'
      let siblingsPreempted = 0
      if (!isolatePlannerFailure && !outcome.preempted && !queuedAbort) {
        const failureAtMs = deps.runtime.monotonicNow()
        // Episode stamp = when the request reached the provider: one sent before the latest trip never re-trips it.
        emitFailbackEvents(failback, req, circuitRouter.recordFailure(candidate.id, {
          kind, status: outcome.status ?? null, retryAfterMs: outcome.retryAfterMs ?? null,
          startedAtMs: permitAtMs ?? attempt.startedAtMs,
          // The stall clock is served time since the permit grant, never local queue time.
          ...(kind === 'stall_timeout' && permitAtMs !== null ? { isStallTimeout: true, stallDurationMs: failureAtMs - permitAtMs } : {}),
          hard: outcome.hard ?? false,
        }, sessionKey))
        if (kind === 'stall_timeout' && permitAtMs !== null && circuitRouter.getProviderState(candidate.id) === 'OPEN') {
          siblingsPreempted = preemptSilentSiblings(inFlight, candidate.id, permitAtMs, isRoutable)
        }
        // A driver-level stall abort carries no typed failure: hand `stall` over so the persisted circuit opens.
        // A request over Kovo's own size limit was never sent: it says nothing of the profile's health.
        const typedKind = outcome.providerFailure?.kind ?? (kind === 'stall_timeout' ? 'stall' : null)
        if (kind !== 'request_size_limit') {
          const meta = { kind: typedKind, status: outcome.status ?? null, retryAfterMs: outcome.retryAfterMs ?? null }
          storeProfileHealth(deps, candidate.id, () =>
            recordProfileFailure(candidate.id, cleanMsg, outcome.hard ?? false, deps.storage, meta, deps.runtime.wallNow))
        }
      }
      if (single) failureSummaries.length = 0 // a re-sent profile reports its latest failure (+ the attempt count)
      failureSummaries.push(`${candidate.name} [${kind}, ${outcome.elapsedMs}ms]: ${cleanMsg}`)
      if (kind === 'context_overflow') {
        overflowWindows.push(resolveProviderRuntimePolicy(candidate).contextWindow)
        // No profile up to the refused window can hold this prompt: only a strictly larger one is a failover target.
        plan.splice(i + 1, plan.length, ...plan.slice(i + 1).filter(holdsPrompt))
      }
      // Only a typed transient provider failure (or a stall) re-sends to a lone profile; anything else fails fast.
      const transient = outcome.retryable === true && outcome.hard !== true && (outcome.providerFailure != null || kind === 'stall_timeout')
      // Every profile has the same request size limit, so an oversized turn is not sent to the next one either.
      if (kind === 'request_size_limit' || (single && !transient)) break
      // The loop head ends the re-sends at the deadline / abort; a caller's retry budget ends them with the typed failure.
      const spendsRetry = deps.maxTransportRetries === 0 || spendsTransportRetry(outcome) // zero: the turn is sent once
      if (single && (deps.maxTransportRetries === undefined || !spendsRetry || shouldRetryProviderTransport({
        retryable: transient, hard: outcome.hard === true, isLastCandidate: true, transientAttempts: spentTransportRetries,
        maxTransportRetries: deps.maxTransportRetries,
      }))) plan.push(candidate)
      if (spendsRetry) spentTransportRetries += 1
      const nextCandidate = plan[i + 1]
      // A single-profile plan re-sends to the SAME profile (a retry); a multi-profile plan hops to the next one. A
      // preempted hop is one coordinated switch off the sibling's single fault (the cascade counts as ONE failover).
      const hopCause = hopCauseOf(single, outcome.preempted === true)
      const hopCounter = hopFailoverCounter(hopCause)
      // A retry is counted where it is sent: a run that stops during the backoff sends none.
      if (nextCandidate && hopCounter !== null && hopCounter !== LLM_COUNTERS.retries) tally.bump(hopCounter)
      if (nextCandidate && outcome.preempted) {
        const detail = { assetId: req.asset.assetId, turn: req.turn, profileId: candidate.id }
        bumpTraceCounter(deps, PROVIDER_FAILOVER_SIBLING_PREEMPTED_COUNTER, detail)
      }
      // Every discarded attempt (the last hop's too: the caller re-sends the turn) is credited under the ceiling.
      creditDiscarded(req, tally, candidate, attempt, outcome)
      if (single) {
        if (!nextCandidate) break // retry budget spent: nothing left to back off for
        const waitedMs = await waitSingleProfileRetry(deps, req, candidate.id, kind, outcome.retryAfterMs ?? null, i + 1)
        noteResend(tally, candidate, { retryWaitMs: waitedMs })
      } else if (!nextCandidate && (transient || outcome.hard === true)) {
        // Routed hops exhausted while untried siblings cool: wait for the soonest recovery and re-route to it.
        const wait = await awaitCoolingSibling({
          ...deps, req, circuit: circuitRouter, hardFailed, pool: deps.pool.filter(holdsPrompt), tried,
        })
        if (wait) {
          noteResend(tally, candidate, { retryWaitMs: wait.waitedMs })
          if (deps.checkRunLimit() !== null || req.signal?.aborted || deps.signal.aborted) return terminated()
          plan.push(...wait.next)
        }
      }
      if (nextCandidate) {
        try {
          const from = hideSecrets(candidate.name, [])
          const to = hideSecrets(nextCandidate.name, [])
          const message = hiddenText`Option 7 v9 failover on ${turnName(req)}: ${from} (${kind}) -> ${to}.`
          deps.storage.event(deps.run.id, 'v9.option7.provider_failover', message, {
            assetId: req.asset.assetId, turn: req.turn, fromProfileId: candidate.id, fromProfileName: candidate.name,
            toProfileId: nextCandidate.id, toProfileName: nextCandidate.name, failureKind: kind,
            attemptElapsedMs: outcome.elapsedMs, reason: cleanMsg,
            failoverCause: hopCause, ...providerErrorFields(outcome.providerFailure, deps.secrets),
            ...(attempt.maxEventLoopDelayMs === null ? {} : { maxEventLoopDelayMs: attempt.maxEventLoopDelayMs }),
            ...(isolatePlannerFailure ? { oneShotPlannerIsolated: true } : {}),
            ...(outcome.preempted ? { preemptedBySiblingStall: true } : {}),
            ...(queuedAbort ? { abortedWhileQueued: true } : {}),
            ...(siblingsPreempted > 0 ? { siblingsPreempted } : {}),
          })
        } catch { /* ignore */ }
      }
    }
    const across = `${tried.size} profile(s)${single ? ` in ${plan.length} attempt(s)` : ''}`
    const failure = `v9 turn ${req.turn} (${req.asset.assetId}) failed across ${across}: ${failureSummaries.join(' | ')}`
    // Every candidate tried rejected the prompt size and no larger window was left: a typed `context_overflow` lets the worker's ContextCompactor fold and
    // re-send this turn (one-shot planners keep the generic failure; they carry no foldable history).
    if (!oneShotPlanner && overflowWindows.length > 0 && overflowWindows.length === failureSummaries.length) {
      const contextWindow = Math.min(...overflowWindows)
      try {
        const message = hiddenText`Option 7 v9 prompt overflowed every profile window tried on ${turnName(req)}.`
        deps.storage.event(deps.run.id, 'v9.option7.context_overflow', message, {
          assetId: req.asset.assetId, branchId: req.branchId, turn: req.turn, promptTokens, contextWindow,
          recoveryWindow: overflowHalveWindow(contextWindow),
        })
      } catch { /* telemetry is additive */ }
      return err({
        kind: 'provider_failed',
        failure: new ProviderFailureError(failure, { kind: 'context_overflow', emitted: false, retryable: false, hard: false }),
      })
    }
    // Every profile failed: the latest recoverable typed failure (stall / failover status) outranks a later untyped one
    // or a partial overflow; it carries the pool's earliest circuit recovery so the caller waits exactly that long.
    const { surfaced } = exhaustion
    if (surfaced === null) throw new Error(failure)
    const recovery = earliestPoolRecovery(deps.pool, circuitRouter, hardFailed, tried)
    return err({ kind: 'provider_failed', failure: exhaustedTurnError(failure, surfaced, recovery) })
  }
  // Every exit (the result, or what was thrown) carries the turn's canonical LLM counters to its turn source.
  return async (req: Option7TurnRequest): Promise<TurnResult> => {
    const tally = createLlmTurnTally()
    try {
      const turn = await serveTurn(req, tally)
      tally.seal(turn)
      return turn
    } catch (err) {
      tally.seal(err)
      throw err
    }
  }
}
