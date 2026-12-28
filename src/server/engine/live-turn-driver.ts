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
import { normalizeContext, type Tool } from '@earendil-works/pi-ai'
import {
  overflowHalveWindow, type ProviderCallPurpose, providerOptionsFor, resolveProviderRuntimePolicy,
} from '../provider-runtime-policy.ts'
import { redact, type NamedSecret } from '../redact.ts'
import { recordProfileFailure, recordProfileSuccess, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { BudgetExceededError, classifyProviderFailure, ProviderFailureError } from '../runtime/llm/provider.ts'
import {
  createTelemetryEmitter, defaultTransportRetryBaseMs, noProviderTestSeams, type ProviderTestSeams,
} from '../runtime/llm/provider-core-options.ts'
import { buildProviderModel, openProfileStream, type OpenProfileStream } from '../runtime/llm/provider-core-stream.ts'
import { recordAttemptFailure, settleFailedAttempt, settleServedAttempt } from '../runtime/llm/provider-attempt-settlement.ts'
import { toolChoiceOptionOf } from '../runtime/llm/provider-wire-capabilities.ts'
import { HardFailedProfiles } from '../runtime/llm/pool-hard-failures.ts'
import type { Run, Store } from '../store.ts'
import { createKvPrefixGuard, type KvPrefixTelemetry } from './live-turn-kv-prefix.ts'
import { createCassetteRecorder } from './cassette.ts'
import { outsizesOverflow } from '../runtime/llm/model-pool.ts'
import { computeProviderRetryBackoffMs, shouldRetryProviderTransport } from '../runtime/llm/retry-backoff.ts'
import { v9SessionKey } from './v9-session-key.ts'
import type { ContextTurnUsage } from './swarm-worker.ts'
import { estimatePromptTokens } from './prompt-budget.ts'
import { attachTurnUsage } from './swarm-worker.ts'
import { attachTurnStopReason, turnStopReasonOf } from './turn-stop-reason.ts'
import { CODING_SWARM_BASH_PI_TOOL } from './coding-swarm/tool-surface.ts'
import {
  FINISH_SCAN_PI_TOOL, MESSAGE_WORKER_PI_TOOL, requestsCoordinatorTools, SPAWN_WORKER_PI_TOOL, STOP_WORKER_PI_TOOL,
  WAIT_FOR_WORKERS_PI_TOOL,
} from './coding-swarm/coordinator-tool-surface.ts'
import type { ContextMessage, Option7TurnDriver, Option7TurnRequest } from './engine-contracts.ts'
import type { InvestigatorAction } from './tools/index.ts'
import type { ProviderCircuitFailureKind } from '../runtime/llm/provider-circuit.ts'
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
  emitFailbackEvents, type FailbackTelemetrySink, noteFailbackDemotedLead, noteFailbackPinReleased,
} from './live-turn-failback-telemetry.ts'
import { resolveActiveStreamTotalTimeoutMs } from '../core/budgets/run-safety-budgets-llm.ts'
import type { HostRuntime, HostTimer } from '../core/fx/host-runtime.ts'
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import { createLlmSpendLedger, LLM_SPEND_PERSIST_FAILED_COUNTER, type LlmSpendLedger } from './llm-spend-ledger.ts'
import { PROVIDER_STALL_CREDIT_COUNTER } from './provider-stall-credit.ts'
import type { StallCreditedRunTimeHorizon } from './coding-swarm/seam-contracts.ts'
import {
  createServedCallOrigins, TOOL_CALL_ID_FAILOVER_SANITIZED_COUNTER, toV9PiMessages, turnWireOrigin, type ServedCallOrigins,
} from './live-turn-call-ids.ts'
import { readEngineRunConfig } from '../core/config/index.ts'
import { LLM_COUNTERS } from '../core/ports/llm-telemetry.ts'
import {
  type AssistantContentPart, createLlmTurnTally, extractActionsFromContent, type LlmTurnTally,
} from './live-turn-output.ts'
import { resolveV9TurnTimeouts, type V9TurnTimeoutOverrides } from './live-turn-timeouts.ts'
import { LLM_REPLAY_ARGS_WIRE_COERCED_COUNTER, LLM_REPLAY_PARTS_PRESERVED_COUNTER } from './assistant-parts-codec.ts'

export interface V9TurnDriverMetrics {
  costUsd: number
  tokens: number
  terminationReason: 'completed' | 'budget_exhausted' | 'timed_out' | 'aborted'
  /** Immutable messages[0..1] KV-cache prefix telemetry (`kvPrefixHash`, `kvPrefixStable`, `kvPrefixMutations` must stay 0). */
  kvPrefix?: KvPrefixTelemetry
  /** Live-trace counters (C17-E2 `swarm.turn.assistant_text_preserved`: sent turns whose history replayed Flash's own prose). */
  traceCounters?: Record<string, number>
}

/** C17-E2 live-trace counter key. */
export const ASSISTANT_TEXT_PRESERVED_COUNTER = 'swarm.turn.assistant_text_preserved'
/** Live-trace counter: a served turn the cassette recorder refused (write failure / unredactable secret). */
export const CASSETTE_RECORD_DROPPED_COUNTER = 'cassette.record_dropped'
/** Live-trace counter: durable-transcript thinking prose clipped at its run-safety ceiling (replay stays verbatim). */
export const ASSISTANT_OUTPUT_TRUNCATED_COUNTER = 'swarm.turn.assistant_output_truncated'

export interface V9TurnDriverDeps {
  readonly storage: Store
  /** The run's clock + timer source: every guard, backoff, cooldown and stamp of a turn. */
  readonly runtime: HostRuntime
  /** Transport seams of the provider wire (default `noProviderTestSeams`: the egress gateway). */
  readonly providerSeams?: ProviderTestSeams
  readonly signal: AbortSignal
  readonly run: Run
  readonly pool: readonly ResolvedModelProfile[]
  readonly secrets: readonly NamedSecret[]
  readonly metrics: V9TurnDriverMetrics
  /** The run's ONE stall-credited horizon: the driver credits discarded provider waits onto it and reads it live. */
  readonly horizon: StallCreditedRunTimeHorizon
  readonly turnTimeouts?: V9TurnTimeoutOverrides
  readonly checkRunLimit: () => V9TurnDriverMetrics['terminationReason'] | null
  readonly assertRunLimit: () => void
  /** Caller-owned provider tool surface (`kovo seed synthesize`); absent: `OPTION7_PI_TOOLS` (every scan caller). */
  readonly tools?: readonly Tool[]
  /** What the turns are for, when the tool surface does not say it (a one-shot judge offering its report tool). */
  readonly purpose?: ProviderCallPurpose
  /**
   * Re-sends of one turn to the same profile: a lone profile's transient failures (absent: until the run horizon ends), or
   * a multi-profile pool's peak-load rejections (absent: one).
   */
  readonly maxTransportRetries?: number
  /** Provider state shared with the sibling drivers of one pass; absent: this driver's own. */
  readonly substrate?: TurnDriverSubstrate
}

/** What concurrent drivers of one pass must agree on: who is in flight, which profiles are dead, and unpersisted spend. */
export interface TurnDriverSubstrate {
  readonly inFlight: Map<string, Set<InFlightAttempt>>
  /** Auth / quota-dead profiles: routed around while a non-hard sibling remains (one 402 never ends a turn). */
  readonly hardFailed: HardFailedProfiles
  readonly spend: LlmSpendLedger
}

export function createTurnDriverSubstrate(
  deps: Pick<V9TurnDriverDeps, 'storage' | 'run' | 'runtime' | 'metrics'>,
): TurnDriverSubstrate {
  return {
    inFlight: new Map(),
    hardFailed: new HardFailedProfiles(deps.runtime),
    spend: createLlmSpendLedger(deps.storage, deps.run.id, f => bumpTraceCounter(deps, LLM_SPEND_PERSIST_FAILED_COUNTER, f)),
  }
}

/** True for empty-tool turns whose prompts must never poison normal exploration turns. */
export function isOneShotPlannerRequest(req: Pick<Option7TurnRequest, 'asset' | 'toolNames'>): boolean {
  return req.toolNames.length === 0
}

/**
 * Provider tool schemas the live driver can offer: the coding swarm's `CODING_SWARM_TOOLS` surface plus every Coordinator
 * tool (`COORDINATOR_SWARM_TOOLS`), in provider shape. A turn is offered only the schemas it names, so worker sessions
 * (`bash`) keep a byte-identical tool list. `scripts/check-seam-reachability.ts` fails any element outside both lists
 * and any Coordinator schema missing here (`stripped_coordinator_tool`).
 */
export const OPTION7_PI_TOOLS: readonly Tool[] = [
  CODING_SWARM_BASH_PI_TOOL, SPAWN_WORKER_PI_TOOL, WAIT_FOR_WORKERS_PI_TOOL, MESSAGE_WORKER_PI_TOOL, STOP_WORKER_PI_TOOL,
  FINISH_SCAN_PI_TOOL,
]
/** Live-trace counter: a turn requested a tool name with no `OPTION7_PI_TOOLS` schema (dropped from the provider turn). */
export const UNDECLARED_TOOL_DROPPED_COUNTER = 'swarm.turn.undeclared_tool_dropped'
/** Live-trace counter: a Coordinator session turn (its surface requested >= 1 `COORDINATOR_SWARM_TOOLS` schema). */
export const COORDINATOR_TURN_COUNTER = 'swarm.turn.coordinator_surface'

/** Turn request served by the live driver; `toolNames` are offered verbatim (`expand` admits only `false`). */
export interface Option7SurfaceTurnRequest extends Option7TurnRequest { readonly expand?: false }
/** Provider tool schemas offered on one turn (`declared` schemas filtered by the turn surface; empty turn => none). */
export function option7ActiveTools(toolNames: readonly string[], declared: readonly Tool[] = OPTION7_PI_TOOLS): Tool[] {
  const allowed = new Set(toolNames)
  return declared.filter(t => allowed.has(t.name))
}

export { v9SessionKey } from './v9-session-key.ts'
export { resolveV9TurnTimeouts, type V9TurnTimeoutOverrides } from './live-turn-timeouts.ts'
export { extractActionsFromContent, type LlmTurnCounters, readTurnLlmCounters } from './live-turn-output.ts'

/** Prompt-token estimate of one request (BPE prior); feeds the prefill-aware first-event window. */
const estimateRequestTokens = (messages: readonly ContextMessage[]): number =>
  messages.reduce((n, m) => n + estimatePromptTokens(m.content), 0)

/** Durable run event carrying C17 live-trace counters (`metrics.traceCounters`). */
const TRACE_COUNTER_EVENT = 'v9.turn.trace_counter'

/**
 * Bump a C17 live-trace counter on `metrics.traceCounters` and surface it as a durable {@link TRACE_COUNTER_EVENT}: every
 * truncation (rare; carries the clipped field) and every power-of-two milestone of other counters (log-bounded volume).
 */
function bumpTraceCounter(
  deps: Pick<V9TurnDriverDeps, 'storage' | 'run' | 'metrics'>, key: string, detail: Readonly<Record<string, unknown>> = {},
): void {
  const counters = deps.metrics.traceCounters ??= {}
  const count = counters[key] = (counters[key] ?? 0) + 1
  if (key !== ASSISTANT_OUTPUT_TRUNCATED_COUNTER && (count & (count - 1)) !== 0) return
  try {
    const message = `Option 7 v9 live-trace counter ${key} reached ${count}.`
    deps.storage.event(deps.run.id, TRACE_COUNTER_EVENT, message, { key, count, ...detail, counters: { ...counters } })
  } catch { /* telemetry is additive; the counter on metrics.traceCounters stays authoritative */ }
}

/** Count a turn's tool surface once per logical turn: Coordinator sessions and requested-but-undeclared tool names. */
function noteToolSurface(deps: V9TurnDriverDeps, toolNames: readonly string[]): void {
  if (requestsCoordinatorTools(toolNames)) bumpTraceCounter(deps, COORDINATOR_TURN_COUNTER)
  const declared = new Set((deps.tools ?? OPTION7_PI_TOOLS).map(t => t.name))
  const dropped = toolNames.filter(n => !declared.has(n))
  if (dropped.length > 0) bumpTraceCounter(deps, UNDECLARED_TOOL_DROPPED_COUNTER, { dropped })
}

function toCircuitFailureKind(typed: ProviderFailureError | null): ProviderCircuitFailureKind {
  if (!typed) return 'other'
  if (typed.kind === 'stall') return 'stall_timeout'
  return typed.kind
}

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
  readonly elapsedMs: number
}

/** Per-candidate prefill split (this session's last served prompt on THAT profile is its warm prefix) + latency p99. */
interface CandidatePrefill {
  readonly cachedPromptTokens: number
  readonly uncachedPromptTokens: number
  /** The profile's rolling served-latency p99 from the run circuit (`null` before its first served turn). */
  readonly rollingLatencyP99Ms: number | null
}

/** Provider-telemetry scenario of every v9 turn. */
const V9_SCENARIO = 'v9-option7'

/** Prompt-cache prefixes are per provider profile: a failover hop to a cold backup re-prefills the whole prompt. */
const servedPrefixKey = (sessionKey: string, profileId: string): string => `${sessionKey}\u0000${profileId}`

async function runCandidateAttempt(
  deps: V9TurnDriverDeps,
  candidate: ResolvedModelProfile,
  req: Option7SurfaceTurnRequest,
  sessionKey: string,
  remainingMs: number,
  attempt: InFlightAttempt,
  hasBackup: boolean,
  prefill: CandidatePrefill,
  tally: LlmTurnTally, spend: LlmSpendLedger, callOrigins: ServedCallOrigins,
): Promise<CandidateAttemptOutcome> {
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
  const onPermitGranted = () => {
    if (attempt.permitAtMs !== null) return // a same-call transport re-send keeps the first grant's guard
    attempt.permitAtMs = deps.runtime.monotonicNow()
    armHardGuard(attempt.permitAtMs, timeouts.totalTimeoutMs)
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
    beforeCall: deps.assertRunLimit,
    onTelemetry: tally.observe,
    onReasoningAdaptation: ({ event, model, protocol, from, ...change }) => {
      const to = 'to' in change ? change.to : 'none'
      try {
        const message = `${candidate.name} refused reasoning effort ${from ?? 'unset'}; the turn was re-sent with ${to}.`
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
      usage = {
        actualInputTokens: u.inputTokens, actualOutputTokens: u.outputTokens, cachedInputTokens, costUsd,
        ...(u.reasoningTokens ? { reasoningTokens: u.reasoningTokens } : {}),
      }
      spend.record({ usd: u.costUsd, tokens, turns: 1 }) // a refused write stays in the fail-closed in-memory backlog
    },
    onProfileSuccess: id => { try { recordProfileSuccess(id, deps.storage) } catch { /* ignore */ } },
    // Only a served attempt whose headers exhausted the burst reports here; `serveTurn` records every failed one.
    onProfileFailure: (id, err, hard, meta) => {
      if (oneShotPlanner) return
      try { recordProfileFailure(id, err, hard, deps.storage, meta, deps.runtime.wallNow) } catch { /* ignore */ }
    },
  })

  try {
    const model = buildProviderModel(candidate, V9_SCENARIO, options)
    const replay = toV9PiMessages(req.messages, model, callOrigins.of(sessionKey), deps.runtime.wallNow)
    const { systemPrompt, piMessages, assistantTextPreserved, failoverSanitized } = replay
    if (assistantTextPreserved > 0) bumpTraceCounter(deps, ASSISTANT_TEXT_PRESERVED_COUNTER)
    tally.bump(TOOL_CALL_ID_FAILOVER_SANITIZED_COUNTER, failoverSanitized) // cross-wire replay only (0 = verbatim)
    tally.bump(LLM_REPLAY_PARTS_PRESERVED_COUNTER, replay.partsPreserved)
    tally.bump(LLM_REPLAY_ARGS_WIRE_COERCED_COUNTER, replay.argsWireCoerced)
    const activeTools = option7ActiveTools(req.toolNames, deps.tools)
    opened = await openProfileStream(candidate, V9_SCENARIO, options, deps.providerSeams ?? noProviderTestSeams, {
      method: 'stream',
      transcript: normalizeContext({ systemPrompt, messages: piMessages, ...(activeTools.length > 0 ? { tools: activeTools } : {}) }),
      streamOptions: {
        sessionId: sessionKey, signal: attemptSignal,
        ...(activeTools.length > 0 ? toolChoiceOptionOf(candidate.protocol, req.toolChoice ?? 'auto') : {}),
      },
    })
    for await (const { type } of opened.stream) {
      if (type !== 'start' && type !== 'error' && type !== 'done') attempt.live = true
    }
    const result = await opened.stream.result()
    const elapsedMs = Math.round(deps.runtime.monotonicNow() - attemptStartMs)
    const failed = result.stopReason === 'aborted' || result.stopReason === 'error'
    // Every provider window clamps to the run deadline, so at the deadline the provider's own timeout may report first.
    if (failed && (deps.signal.aborted || deps.horizon.remainingMs() <= 0)) {
      const expired = deps.horizon.remainingMs() <= 0
      if (deps.metrics.terminationReason === 'completed') deps.metrics.terminationReason = expired ? 'timed_out' : 'aborted'
      return { ok: false, terminated: true, elapsedMs }
    }
    if (result.stopReason === 'aborted') {
      if (req.signal?.aborted) return { ok: false, terminated: true, elapsedMs } // stage-scoped cap: never a provider failure, never a run stop
      if (attempt.preempted) return preemptedOutcome(elapsedMs)
      return {
        ok: false, terminated: false, failureKind: 'stall_timeout', failureMessage: 'The v9 model turn timed out.',
        retryable: true, hard: false, elapsedMs,
      }
    }
    if (result.stopReason === 'error') return failedOutcome(result.errorMessage ?? 'v9 provider turn failed', elapsedMs)
    settleServedAttempt(opened, candidate.id, options)
    const servedWire = turnWireOrigin(model)
    const actions = extractActionsFromContent(result.content as ReadonlyArray<AssistantContentPart>, servedWire, (field, droppedChars) => {
      bumpTraceCounter(deps, ASSISTANT_OUTPUT_TRUNCATED_COUNTER, { assetId: req.asset.assetId, turn: req.turn, field, droppedChars })
    })
    callOrigins.record(sessionKey, actions, servedWire) // replays verbatim on this wire, portable elsewhere
    // The provider's real stop reason rides the actions: a `length`-truncated reply is continued, never a clean finish.
    const served = attachTurnStopReason(usage ? attachTurnUsage(actions, usage) : actions, turnStopReasonOf(result.stopReason))
    return { ok: true, terminated: false, actions: served, elapsedMs }
  } catch (err) {
    const elapsedMs = Math.round(deps.runtime.monotonicNow() - attemptStartMs)
    if (err instanceof BudgetExceededError) { deps.metrics.terminationReason = 'budget_exhausted'; return { ok: false, terminated: true, elapsedMs } }
    // `assertRunLimit` already latched why: the run refused this send, the provider never failed it.
    if (err instanceof RunLimitError) return { ok: false, terminated: true, elapsedMs }
    if (deps.signal.aborted || deps.horizon.remainingMs() <= 0) {
      deps.metrics.terminationReason = deps.horizon.remainingMs() <= 0 ? 'timed_out' : 'aborted'
      return { ok: false, terminated: true, elapsedMs }
    }
    if (req.signal?.aborted) return { ok: false, terminated: true, elapsedMs }
    if (attempt.preempted) return preemptedOutcome(elapsedMs)
    return failedOutcome(err, elapsedMs)
  } finally {
    opened?.release() // before any retry backoff or failover hop
    attempt.maxEventLoopDelayMs = opened?.attempt.loopDelay.maxMs() ?? null
    hardTimer?.dispose()
  }
}

/**
 * Single-profile re-send backoff: the shared transport backoff (`computeProviderRetryBackoffMs`, indexed by the retry
 * number) floored under the provider's clamped `Retry-After`, then clamped to the run horizon. Aborts end the wait
 * early; the loop head re-checks run limits. Returns the milliseconds waited.
 */
async function waitSingleProfileRetry(
  deps: V9TurnDriverDeps, req: Option7TurnRequest, profileId: string, kind: ProviderCircuitFailureKind,
  retryAfterMs: number | null, retry: number,
): Promise<number> {
  const { random } = defaultRuntimeEnv()
  const backoffMs = computeProviderRetryBackoffMs({ attempt: retry, baseMs: defaultTransportRetryBaseMs, random })
  const hintedMs = retryAfterMs === null ? 0 : computeProviderRetryBackoffMs({ retryAfterMs, attempt: retry, baseMs: 0, random })
  const waitMs = Math.max(0, Math.min(Math.max(backoffMs, hintedMs), deps.horizon.remainingMs()))
  if (retryAfterMs !== null) {
    try {
      const message = `Option 7 v9 honoring Retry-After ${waitMs}ms on ${req.asset.assetId} turn ${req.turn}.`
      deps.storage.event(deps.run.id, 'v9.option7.provider_retry_after', message, {
        assetId: req.asset.assetId, turn: req.turn, profileId, failureKind: kind, retryAfterMs, waitMs,
      })
    } catch { /* telemetry is additive */ }
  }
  if (waitMs <= 0) return 0
  const signal = AbortSignal.any(req.signal ? [deps.signal, req.signal] : [deps.signal])
  try {
    await deps.runtime.sleep(waitMs, signal)
  } catch (err) {
    if (!signal.aborted) throw err
  }
  return waitMs
}

function resolveCassetteOrigins(deps: V9TurnDriverDeps): string[] {
  const out: string[] = []
  const add = (raw: string): void => {
    try { const o = new URL(raw).origin.toLowerCase(); if (!out.includes(o)) out.push(o) } catch { /* ignore */ }
  }
  try {
    const project = (deps.storage as { project?: (id: string) => { seeds?: readonly string[] } | undefined }).project?.(deps.run.projectId)
    for (const seed of project?.seeds ?? []) add(seed)
  } catch { /* minimal mock store */ }
  const approved = new Set(deps.run.approved ?? [])
  const cands = (deps.run.candidates ?? []).filter(c => approved.size === 0 || approved.has(c.id))
  for (const origin of cands.map(c => c.origin).sort()) add(origin)
  return out
}

/** Build the resilient Option 7 turn driver with circuit-breaker failover and bounded turn timeouts. */
export function createV9TurnDriver(input: V9TurnDriverDeps): Option7TurnDriver {
  const { inFlight, hardFailed, spend } = input.substrate ?? createTurnDriverSubstrate(input)
  const deps: V9TurnDriverDeps = { ...input, ...spend.guardRunLimits(input) }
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
  /** Failback demotion lives in the run-shared circuit (ONE state machine); this sink only reports its transitions. */
  const failback: FailbackTelemetrySink = {
    storage: deps.storage, run: deps.run, bumpCounter: (key, detail) => bumpTraceCounter(deps, key, detail),
  }
  /** A failover target is routable while its shared circuit is not cooling and it is outside its hard cooldown. */
  const isRoutable = (profileId: string): boolean => circuitRouter.getProviderState(profileId) !== 'OPEN' && !hardFailed.excludes(profileId)
  let lastAllCoolingEventMs: number | null = null // `monotonicNow()` may start at 0: never a zero sentinel
  const noteAllCooling = (req: Option7TurnRequest, profileIds: readonly string[]): void => {
    const now = deps.runtime.monotonicNow()
    if (lastAllCoolingEventMs !== null && now - lastAllCoolingEventMs < 30_000) return
    lastAllCoolingEventMs = now
    try {
      deps.storage.event(deps.run.id, 'v9.option7.provider_cooldown_all_open', `Option 7 v9: every provider profile is cooling down; routing ${req.asset.assetId} turn ${req.turn} to the earliest-expiring profile.`, {
        assetId: req.asset.assetId, turn: req.turn, profileIds: [...profileIds],
        cooldownRemainingMs: profileIds.map(id => circuitRouter.cooldownRemainingMs(id)),
      })
    } catch { /* telemetry is additive */ }
  }
  /** An unserved turn: no actions; `checkRunLimit` latches the run's stop reason on `metrics`. */
  const terminated = (): readonly InvestigatorAction[] => {
    deps.checkRunLimit()
    return Object.freeze([])
  }
  // Multi-turn branches send a byte-frozen messages[0..1]; upstream prefix rewrites ride in an append-only tail delta.
  const guardKvPrefix = (req: Option7TurnRequest): Option7TurnRequest => {
    const out = kvPrefix.apply(`${req.asset.assetId}\u0000${req.branchId}`, req.turn, req.messages)
    deps.metrics.kvPrefix = kvPrefix.telemetry()
    if (out.firstDrift) {
      try {
        deps.storage.event(deps.run.id, 'v9.kv_prefix.drift_absorbed', `Option 7 v9 kept the messages[0..1] prefix frozen on ${req.asset.assetId} turn ${req.turn}; host prefix rewrites moved to a tail delta.`, {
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
        const message = `Option 7 v9 credited ${credit.creditedMs}ms of discarded ${candidate.name} (${kind}) wait to the deadline.`
        deps.storage.event(deps.run.id, 'v9.option7.provider_stall_credit', message, {
          assetId: req.asset.assetId, turn: req.turn, profileId: candidate.id, failureKind: kind, ...credit,
        })
      } catch { /* telemetry is additive; the ledger's effective deadline stays authoritative */ }
    }
  }
  const serveTurn = async (req: Option7TurnRequest, tally: LlmTurnTally): Promise<readonly InvestigatorAction[]> => {
    if (deps.checkRunLimit() !== null || req.signal?.aborted) return terminated()
    const oneShotPlanner = isOneShotPlannerRequest(req)
    noteToolSurface(deps, req.toolNames)
    const sendReq = oneShotPlanner ? req : guardKvPrefix(req)
    const sessionKey = v9SessionKey(deps.run.id, req.asset.assetId, req.branchId)
    // Prefill-aware first-event window: only the tail appended since this conversation's last served prompt ON THE
    // SAME profile is uncached (resolved per candidate below; a cold failover backup prefills everything).
    const promptTokens = estimateRequestTokens(sendReq.messages)
    // Turn boundary: the only place a slow / aged fallback pin is released (`v9.option7.provider_failback_released`);
    // mid-turn re-routes below pass no session, so the KV prefix never moves inside a turn.
    const { ordered, allOpenFallback, failbackDemoted, failbackReleased } = circuitRouter.orderCandidates(
      hardFailed.route(deps.pool), oneShotPlanner ? undefined : { sessionId: sessionKey },
    )
    noteFailbackDemotedLead(failback, req, failbackDemoted)
    noteFailbackPinReleased(failback, req, failbackReleased)
    if (allOpenFallback && ordered.length > 1) noteAllCooling(req, ordered.map(c => c.id))
    // A lone-profile pool re-sends every transient failure to it, bounded by the run horizon, aborts, backoff and the
    // caller's `maxTransportRetries`; a multi-profile pool walks its routed hops, then waits (bounded) for any untried
    // cooling sibling before exhausting them throws the typed failure the engine isolates.
    const single = deps.pool.length === 1
    const plan = [...ordered]
    const tried = new Set<string>()
    const failureSummaries: string[] = []
    const overflowWindows: number[] = []
    const holdsPrompt = (p: ResolvedModelProfile): boolean =>
      outsizesOverflow(resolveProviderRuntimePolicy(p), Math.max(0, ...overflowWindows))
    const exhaustion = new TurnExhaustion<CandidateAttemptOutcome>()
    let peakLoadRetries = 0

    for (let i = 0; i < plan.length; i += 1) {
      if (deps.checkRunLimit() !== null || req.signal?.aborted) return terminated()
      const remainingMs = deps.horizon.remainingMs()
      if (remainingMs <= 0) { deps.metrics.terminationReason = 'timed_out'; return terminated() }
      if (i > 0 && !single && !allOpenFallback) {
        // Re-route the remaining hops through the shared run circuit: a sibling may have cooled one of them
        // while this turn's previous hop was in flight. All-cooling keeps ONE earliest-expiry hop (fail-available).
        const remaining = plan.slice(i)
        const rerouted = circuitRouter.orderCandidates(remaining)
        const next = rerouted.allOpenFallback ? rerouted.ordered.slice(0, 1) : rerouted.ordered
        const skipped = remaining.filter(c => !next.includes(c))
        if (skipped.length > 0) {
          try {
            deps.storage.event(deps.run.id, 'v9.option7.provider_cooldown_skip', `Option 7 v9 skipped ${skipped.length} cooling profile(s) on ${req.asset.assetId} turn ${req.turn}.`, {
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
          outcome = await runCandidateAttempt(
            deps, candidate, sendReq, sessionKey, deps.horizon.remainingMs(), attempt, hasBackup, prefill, tally, spend, callOrigins,
          )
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
        tally.bump(LLM_COUNTERS.retries)
        tally.bump(LLM_COUNTERS.retryWaitMs, waitedMs)
        creditDiscarded(req, tally, candidate, attempt, outcome)
        if (deps.checkRunLimit() !== null || req.signal?.aborted || deps.signal.aborted) return terminated()
        if (deps.horizon.remainingMs() <= 0) { deps.metrics.terminationReason = 'timed_out'; return terminated() }
      }
      if (outcome.ok && outcome.actions) {
        hardFailed.clear(candidate.id)
        emitFailbackEvents(failback, req, circuitRouter.recordSuccess(candidate.id, oneShotPlanner ? undefined : sessionKey, {
          startedAtMs: attempt.startedAtMs, latencyMs: outcome.elapsedMs,
        }))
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
        return outcome.actions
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
        if (kind !== 'request_size_limit') try {
          const meta = { kind: typedKind, status: outcome.status ?? null, retryAfterMs: outcome.retryAfterMs ?? null }
          recordProfileFailure(candidate.id, cleanMsg, outcome.hard ?? false, deps.storage, meta, deps.runtime.wallNow)
        } catch { /* ignore */ }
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
      if (single && (deps.maxTransportRetries === undefined || shouldRetryProviderTransport({
        retryable: transient, hard: outcome.hard === true, isLastCandidate: true, transientAttempts: i,
        maxTransportRetries: deps.maxTransportRetries,
      }))) plan.push(candidate)
      const nextCandidate = plan[i + 1]
      // A single-profile plan re-sends to the SAME profile (a retry); a multi-profile plan hops to the next one. A
      // preempted hop is one coordinated switch off the sibling's single fault (the cascade counts as ONE failover).
      const hopCause = hopCauseOf(single, outcome.preempted === true)
      const hopCounter = hopFailoverCounter(hopCause)
      if (nextCandidate && hopCounter !== null) tally.bump(hopCounter)
      if (nextCandidate && outcome.preempted) {
        const detail = { assetId: req.asset.assetId, turn: req.turn, profileId: candidate.id }
        bumpTraceCounter(deps, PROVIDER_FAILOVER_SIBLING_PREEMPTED_COUNTER, detail)
      }
      // Every discarded attempt (the last hop's too: the caller re-sends the turn) is credited under the ceiling.
      creditDiscarded(req, tally, candidate, attempt, outcome)
      if (single) {
        if (!nextCandidate) break // retry budget spent: nothing left to back off for
        const waitedMs = await waitSingleProfileRetry(deps, req, candidate.id, kind, outcome.retryAfterMs ?? null, i + 1)
        tally.bump(LLM_COUNTERS.retryWaitMs, waitedMs)
      } else if (!nextCandidate && (transient || outcome.hard === true)) {
        // Routed hops exhausted while untried siblings cool: wait for the soonest recovery and re-route to it.
        const wait = await awaitCoolingSibling({
          ...deps, req, circuit: circuitRouter, hardFailed, pool: deps.pool.filter(holdsPrompt), tried,
        })
        if (wait) {
          tally.bump(LLM_COUNTERS.retryWaitMs, wait.waitedMs)
          if (deps.checkRunLimit() !== null || req.signal?.aborted || deps.signal.aborted) return terminated()
          plan.push(...wait.next)
        }
      }
      if (nextCandidate) {
        try {
          deps.storage.event(deps.run.id, 'v9.option7.provider_failover', `Option 7 v9 failover on ${req.asset.assetId} turn ${req.turn}: ${candidate.name} (${kind}) -> ${nextCandidate.name}.`, {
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
        deps.storage.event(deps.run.id, 'v9.option7.context_overflow', `Option 7 v9 prompt overflowed every profile window tried on ${req.asset.assetId} turn ${req.turn}.`, {
          assetId: req.asset.assetId, branchId: req.branchId, turn: req.turn, promptTokens, contextWindow,
          recoveryWindow: overflowHalveWindow(contextWindow),
        })
      } catch { /* telemetry is additive */ }
      throw new ProviderFailureError(failure, { kind: 'context_overflow', emitted: false, retryable: false, hard: false })
    }
    // Every profile failed: the latest recoverable typed failure (stall / failover status) outranks a later untyped one
    // or a partial overflow; it carries the pool's earliest circuit recovery so the caller waits exactly that long.
    throw exhaustedTurnError(failure, exhaustion.surfaced, earliestPoolRecovery(deps.pool, circuitRouter, hardFailed, tried))
  }
  // Every exit (served, refused, or thrown) carries the turn's canonical LLM counters to its turn source.
  return async (req: Option7TurnRequest): Promise<readonly InvestigatorAction[]> => {
    const tally = createLlmTurnTally()
    try {
      const actions = await serveTurn(req, tally)
      tally.seal(actions)
      return actions
    } catch (err) {
      tally.seal(err)
      throw err
    }
  }
}
