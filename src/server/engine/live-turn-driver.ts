/**
 * V9-B2 Live Turn Driver — wraps `providerPool` + `ProviderCircuitBreakerRouter` for the Option 7
 * investigator loop with bounded per-turn stall timeouts (derived from `resolveProviderRuntimePolicy`
 * `noTokenWatchdogMs`, never the 180s worker ceiling) and full-turn failover across all candidate
 * profiles (including mid-stream SSE stalls after `start` / partial deltas).
 *
 * Provider health is RUN-scoped (`runProviderCircuit`): every parallel hunter / planner / asset turn of a
 * run shares one circuit, so a sibling's stall / 429 / repeated 5xx cools that profile for everyone. Each
 * failover hop re-routes through the shared circuit (a profile cooled mid-turn is skipped in 0ms), and a
 * stall trip preempts sibling attempts still waiting on the same profile without any streamed content.
 */
import type { JsonObject, Message, Tool } from '@earendil-works/pi-ai'
import {
  DEFAULT_NO_TOKEN_WATCHDOG_MS, FAILOVER_PLANNER_FIRST_EVENT_SWITCH_MS, overflowHalveWindow, providerOptionsFor,
  resolveProviderRuntimePolicy, resolveTurnTimeouts,
} from '../provider-runtime-policy.ts'
import { redact, type NamedSecret } from '../redact.ts'
import {
  ASSISTANT_TURN_TEXT_MAX_CHARS, ASSISTANT_TURN_THINKING_MAX_CHARS,
  TOOL_ARGUMENTS_ERROR_MAX_CHARS,
} from '../run-safety-budgets.ts'
import { recordProfileFailure, recordProfileSuccess, type ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import { BudgetExceededError, classifyProviderFailure, ProviderFailureError, providerPool } from '../runtime/llm/provider.ts'
import type { Run, Store } from '../store.ts'
import { createKvPrefixGuard, decodeAssistantTurn, type KvPrefixTelemetry } from './branch-compaction.ts'
import { createCassetteRecorder } from './cassette.ts'
import { computeProviderRetryBackoffMs } from '../runtime/llm/retry-backoff.ts'
import { setTimeout as sleep } from 'node:timers/promises'
import { v9SessionKey } from './v9-session-key.ts'
import type { ContextTurnUsage } from './swarm-worker.ts'
import { attachAssistantOutput, markTextOnlySettle } from './live-transcript-writer.ts'
import { estimatePromptTokens } from './prompt-budget.ts'
import { attachTurnUsage } from './swarm-worker.ts'
import { resolveSwarmGlobalTurnCeiling } from './coding-swarm/turn-ceiling.ts'
import { CODING_SWARM_BASH_PI_TOOL } from './coding-swarm/tool-surface.ts'
import {
  FINISH_SCAN_PI_TOOL, MESSAGE_WORKER_PI_TOOL, requestsCoordinatorTools, SPAWN_WORKER_PI_TOOL, WAIT_FOR_WORKERS_PI_TOOL,
} from './coding-swarm/coordinator-tool-surface.ts'
import type { ContextMessage, Option7TurnDriver, Option7TurnRequest } from './engine-contracts.ts'
import type { InvestigatorAction } from './tools/index.ts'
import type { ProviderCircuitFailureKind } from './provider-circuit-breaker.ts'
import { runProviderCircuit } from './run-provider-circuit.ts'
import { createLlmSpendLedger, LLM_SPEND_PERSIST_FAILED_COUNTER, type LlmSpendLedger } from './llm-spend-ledger.ts'
import { createProviderStallCreditLedger, PROVIDER_STALL_CREDIT_COUNTER } from './provider-stall-credit.ts'
import { readEngineRunConfig } from '../core/config/index.ts'
import { LLM_COUNTERS, LLM_FINISH_COUNTERS } from '../core/ports/llm-telemetry.ts'
import type { ProviderUsageTelemetryInput } from '../runtime/llm/token-telemetry.ts'

export interface V9TurnTimeoutOverrides {
  readonly firstEventTimeoutMs?: number
  readonly idleTimeoutMs?: number
  readonly totalTimeoutMs?: number
}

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
/** Live-trace counter: assistant prose / thinking / argumentsError fields clipped at their run-safety ceiling. */
export const ASSISTANT_OUTPUT_TRUNCATED_COUNTER = 'swarm.turn.assistant_output_truncated'

export interface V9TurnDriverDeps {
  readonly storage: Store
  readonly signal: AbortSignal
  readonly run: Run
  readonly pool: readonly ResolvedModelProfile[]
  /** Optional `'reasoning'` model pool for specialist auditors & Tier-2 `ProofSynthesizer` (falls back to `pool` if empty). */
  readonly reasoningPool?: readonly ResolvedModelProfile[]
  readonly secrets: readonly NamedSecret[]
  readonly metrics: V9TurnDriverMetrics
  readonly deadlineMs: number
  readonly maxDurationMs?: number
  /** Run USD ceiling scaling the global turn backstop (default: the run row's `budgetUsd`). */
  readonly budgetUsd?: number
  readonly turnTimeouts?: V9TurnTimeoutOverrides
  readonly checkRunLimit: () => V9TurnDriverMetrics['terminationReason'] | null
  readonly assertRunLimit: () => void
}

const ZERO_USAGE = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, totalTokens: 0, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } }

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
  CODING_SWARM_BASH_PI_TOOL, SPAWN_WORKER_PI_TOOL, WAIT_FOR_WORKERS_PI_TOOL, MESSAGE_WORKER_PI_TOOL, FINISH_SCAN_PI_TOOL,
]
/** Live-trace counter: a turn requested a tool name with no `OPTION7_PI_TOOLS` schema (dropped from the provider turn). */
export const UNDECLARED_TOOL_DROPPED_COUNTER = 'swarm.turn.undeclared_tool_dropped'
/** Live-trace counter: a Coordinator session turn (its surface requested >= 1 `COORDINATOR_SWARM_TOOLS` schema). */
export const COORDINATOR_TURN_COUNTER = 'swarm.turn.coordinator_surface'

/** Turn request served by the live driver; `toolNames` are offered verbatim (`expand` admits only `false`). */
export interface Option7SurfaceTurnRequest extends Option7TurnRequest { readonly expand?: false }
/** Provider tool schemas offered on one turn (declared `OPTION7_PI_TOOLS` filtered by the turn surface; empty turn => none). */
export function option7ActiveTools(toolNames: readonly string[]): Tool[] {
  const allowed = new Set(toolNames)
  return OPTION7_PI_TOOLS.filter(t => allowed.has(t.name))
}

function clampTimeoutMs(raw: number, remainingMs: number): number {
  return Math.max(50, Math.floor(Math.min(Math.max(50, remainingMs), raw)))
}

/**
 * Resolve bounded per-turn timeouts for a v9 candidate from ITS `ProviderRuntimePolicy` (no shadow table): a worker
 * turn's first-event window is the policy no-token watchdog (never the 120s worker first-event / 180s idle ceilings);
 * idle is the watchdog for reasoning tiers, else the slow-turn threshold floored at the default watchdog; a one-shot
 * planner uses the policy's `connection`-purpose windows. `resolveTurnTimeouts` then adds the prefill allowance for
 * `uncachedPromptTokens` and applies the `hasBackup` fast-switch windows (planners keep their wider first-byte switch).
 * Explicit `overrides` always win; every window clamps to the remaining run deadline.
 */
export function resolveV9TurnTimeouts(
  candidate: ResolvedModelProfile,
  remainingMs: number,
  overrides?: V9TurnTimeoutOverrides,
  opts?: {
    readonly isOneShotPlanner?: boolean; readonly role?: 'tactical' | 'reasoning'; readonly hasBackup?: boolean
    readonly uncachedPromptTokens?: number
  },
): { firstEventTimeoutMs: number; idleTimeoutMs: number; totalTimeoutMs: number } {
  const isPlanner = opts?.isOneShotPlanner === true
  const role = opts?.role ?? 'tactical'
  const policy = resolveProviderRuntimePolicy(candidate, { role, purpose: isPlanner ? 'connection' : 'worker' })
  const watchdog = policy.noTokenWatchdogMs
  const slowTurnIdle = Math.max(policy.slowTurnThresholdMs, DEFAULT_NO_TOKEN_WATCHDOG_MS)
  const turnIdle = policy.reasoningCapable ? watchdog : Math.min(watchdog, slowTurnIdle)
  const turnPolicy = isPlanner ? policy : { ...policy, firstEventTimeoutMs: watchdog, idleTimeoutMs: turnIdle }
  const fastSwitch = opts?.hasBackup === true
  const windows = resolveTurnTimeouts(turnPolicy, {
    hasBackup: fastSwitch && !isPlanner,
    ...(opts?.uncachedPromptTokens !== undefined ? { uncachedPromptTokens: opts.uncachedPromptTokens } : {}),
  })
  // A planner's queued backup switches at the planner first-byte window (its prompt is one large cold prefill).
  const plannerSwitch = isPlanner && fastSwitch
  const baseFirst = plannerSwitch
    ? Math.min(windows.firstEventTimeoutMs, FAILOVER_PLANNER_FIRST_EVENT_SWITCH_MS)
    : windows.firstEventTimeoutMs
  const baseIdle = plannerSwitch ? resolveTurnTimeouts(turnPolicy, { hasBackup: true }).idleTimeoutMs : windows.idleTimeoutMs
  const baseTotal = resolveTurnTimeouts(turnPolicy, {}).totalTimeoutMs + windows.prefillAllowanceMs
  const firstRaw = typeof overrides?.firstEventTimeoutMs === 'number' && overrides.firstEventTimeoutMs > 0 ? overrides.firstEventTimeoutMs : baseFirst
  const idleRaw = typeof overrides?.idleTimeoutMs === 'number' && overrides.idleTimeoutMs > 0 ? overrides.idleTimeoutMs : baseIdle
  const totalRaw = typeof overrides?.totalTimeoutMs === 'number' && overrides.totalTimeoutMs > 0 ? overrides.totalTimeoutMs : baseTotal
  const firstEventTimeoutMs = clampTimeoutMs(firstRaw, remainingMs)
  const idleTimeoutMs = clampTimeoutMs(idleRaw, remainingMs)
  const totalTimeoutMs = Math.max(firstEventTimeoutMs, idleTimeoutMs, clampTimeoutMs(totalRaw, remainingMs))
  return { firstEventTimeoutMs, idleTimeoutMs, totalTimeoutMs }
}

export { v9SessionKey } from './v9-session-key.ts'

/** Prompt-token estimate of one request (BPE prior); feeds the prefill-aware first-event window. */
const estimateRequestTokens = (messages: readonly ContextMessage[]): number =>
  messages.reduce((n, m) => n + estimatePromptTokens(m.content), 0)

function normalizeCallIdForApi(rawId: string, api: string): string {
  if (api === 'openai-responses') return rawId
  const sep = rawId.indexOf('|')
  return sep > 0 ? rawId.slice(0, sep) : rawId
}

/**
 * Convert v9 context messages into pi-ai messages aligned to the active candidate's API/model. An assistant turn replays
 * whole: Flash's prose AND every parallel tool call stay in ONE assistant message (grouped `{ text, toolCalls }` history,
 * `encodeAssistantTurn`); legacy one-call `{ tool, arguments }` messages and plain prose still decode.
 * `assistantTextPreserved` counts assistant messages whose prose was replayed.
 */
export function toV9PiMessages(
  messages: readonly ContextMessage[],
  model: { api: string; provider: string; id: string },
): { systemPrompt: string; piMessages: Message[]; assistantTextPreserved: number } {
  const systemPrompt = messages.find(m => m.role === 'system')?.content ?? ''
  const piMessages: Message[] = []
  const callNames = new Map<string, string>()
  const now = Date.now()
  let assistantTextPreserved = 0
  type ApiT = Extract<Message, { role: 'assistant' }>['api']
  type AssistantPart = Extract<Message, { role: 'assistant' }>['content'][number]
  for (const msg of messages) {
    if (msg.role === 'system') continue
    if (msg.role === 'user') { piMessages.push({ role: 'user', content: msg.content, timestamp: now }); continue }
    const turn = decodeAssistantTurn(msg)
    if (turn) {
      const content: AssistantPart[] = turn.text ? [{ type: 'text', text: turn.text }] : []
      turn.calls.forEach((call, i) => {
        const fallbackId = `call_${piMessages.length + 1}${i > 0 ? `_${i}` : ''}` // unnamed legacy call: pairs with its tool result
        const callId = normalizeCallIdForApi(call.id || fallbackId, model.api)
        callNames.set(callId, call.tool)
        content.push({ type: 'toolCall', id: callId, name: call.tool, arguments: call.arguments as JsonObject })
      })
      if (content.length === 0) continue
      if (turn.text && turn.calls.length > 0) assistantTextPreserved += 1
      const stopReason = turn.calls.length > 0 ? 'toolUse' : 'stop'
      const api = model.api as ApiT
      const { provider, id: modelId } = model
      piMessages.push({ role: 'assistant', content, api, provider, model: modelId, usage: ZERO_USAGE, stopReason, timestamp: now })
      continue
    }
    const callId = normalizeCallIdForApi(msg.name ?? `call_${piMessages.length}`, model.api)
    piMessages.push({ role: 'toolResult', toolCallId: callId, toolName: callNames.get(callId) ?? 'http_send', content: [{ type: 'text', text: msg.content }], isError: false, timestamp: now })
  }
  return { systemPrompt, piMessages, assistantTextPreserved }
}

/** Assistant-output fields clipped at a run-safety ceiling (reported through `extractActionsFromContent`'s `onTruncated`). */
type AssistantOutputField = 'text' | 'thinking' | 'argumentsError'

type AssistantContentPart = {
  type: string; name?: string; id?: string; arguments?: unknown; argumentsError?: string
  text?: string; thinking?: string; redacted?: boolean
}

/**
 * Map assistant content to investigator actions, carrying thinking + interleaved prose via `attachAssistantOutput`. A tool
 * call whose streamed JSON arguments were truncated/malformed keeps its name and carries `argumentsError` (the provider's
 * repair hint) instead of silently passing as `{}`, so executors can answer with a structured `TOOL_ARGS_MALFORMED` error.
 */
export function extractActionsFromContent(
  content: ReadonlyArray<AssistantContentPart>, onTruncated?: (field: AssistantOutputField, droppedChars: number) => void,
): InvestigatorAction[] {
  const clip = (field: AssistantOutputField, value: string, max: number): string => {
    if (value.length <= max) return value
    onTruncated?.(field, value.length - max)
    return `${value.slice(0, max)}\n[host] truncated ${value.length - max} chars (${field} ceiling ${max})`
  }
  const actions: InvestigatorAction[] = [], textParts: string[] = [], thinkingParts: string[] = []
  for (const part of content) {
    if (part.type === 'toolCall' && typeof part.name === 'string') {
      const args = (part.arguments && typeof part.arguments === 'object' && !Array.isArray(part.arguments)) ? part.arguments as Record<string, unknown> : {}
      const rawError = typeof part.argumentsError === 'string' ? part.argumentsError.trim() : ''
      const argumentsError = rawError ? clip('argumentsError', rawError, TOOL_ARGUMENTS_ERROR_MAX_CHARS) : undefined
      actions.push({ ...args, tool: part.name, callId: part.id, ...(argumentsError ? { argumentsError } : {}) } as InvestigatorAction)
    } else if (part.type === 'text' && typeof part.text === 'string' && part.text.trim()) {
      textParts.push(part.text.trim())
    } else if (part.type === 'thinking' && part.redacted !== true && typeof part.thinking === 'string' && part.thinking.trim()) {
      thinkingParts.push(part.thinking.trim())
    }
  }
  const text = clip('text', textParts.join('\n'), ASSISTANT_TURN_TEXT_MAX_CHARS)
  const thinking = thinkingParts.length > 0 ? clip('thinking', thinkingParts.join('\n'), ASSISTANT_TURN_THINKING_MAX_CHARS) : undefined
  const settle = { tool: 'complete', summary: text || 'investigator settled' } as InvestigatorAction
  const out = actions.length > 0 ? actions : [markTextOnlySettle(settle)]
  return attachAssistantOutput(out, { ...(thinking ? { thinking } : {}), ...(text ? { text } : {}) })
}

/** Canonical `LLM_COUNTERS` / `LLM_FINISH_COUNTERS` deltas of ONE driver turn (provider attempts + driver retries / failovers). */
export type LlmTurnCounters = Readonly<Record<string, number>>

/** Driver -> turn-source channel: a turn's counters keyed by its outcome object (served / refused actions, or the throw). */
const TURN_LLM_COUNTERS = new WeakMap<object, LlmTurnCounters>()

/** Turn-source side: the canonical LLM counter deltas of the turn that produced `outcome` (its actions or its error). */
export function readTurnLlmCounters(outcome: unknown): LlmTurnCounters | undefined {
  return typeof outcome === 'object' && outcome !== null ? TURN_LLM_COUNTERS.get(outcome) : undefined
}

interface LlmTurnTally {
  bump(key: string, delta?: number): void
  /** One provider attempt's telemetry (tokens, finish bucket, refusal / empty, HTTP 429, provider-level retries). */
  observe(event: ProviderUsageTelemetryInput): void
  /** Attach the tally to the turn's outcome object (never overwrites an inner turn's own attachment). */
  seal(outcome: unknown): void
}

function createLlmTurnTally(): LlmTurnTally {
  const counts = new Map<string, number>()
  const bump = (key: string, delta = 1): void => {
    if (Number.isFinite(delta) && delta > 0) counts.set(key, (counts.get(key) ?? 0) + delta)
  }
  const c = LLM_COUNTERS
  return {
    bump,
    observe: e => {
      if (e.finish !== undefined) { bump(c.calls); bump(LLM_FINISH_COUNTERS[e.finish]) }
      bump(c.inputTokens, e.inputTokens ?? 0)
      bump(c.cachedInputTokens, e.cachedInputTokens ?? 0)
      bump(c.outputTokens, e.outputTokens ?? 0)
      bump(c.http429, typeof e.http429 === 'number' ? e.http429 : e.http429 ? 1 : 0)
      bump(c.retryWaitMs, Math.round(e.retryWaitMs ?? 0))
      if (e.retried) bump(c.retries, Math.max(1, e.retryCount ?? 0))
      if (e.refused) bump(c.refusals)
      if (e.empty) bump(c.emptyResponses)
    },
    seal: outcome => {
      if (counts.size === 0 || typeof outcome !== 'object' || outcome === null || TURN_LLM_COUNTERS.has(outcome)) return
      TURN_LLM_COUNTERS.set(outcome, Object.freeze(Object.fromEntries(counts)))
    },
  }
}

/** Durable run event carrying C17 live-trace counters (`metrics.traceCounters`). */
const TRACE_COUNTER_EVENT = 'v9.turn.trace_counter'

/**
 * Bump a C17 live-trace counter on `metrics.traceCounters` and surface it as a durable {@link TRACE_COUNTER_EVENT}: every
 * truncation (rare; carries the clipped field) and every power-of-two milestone of other counters (log-bounded volume).
 */
function bumpTraceCounter(deps: V9TurnDriverDeps, key: string, detail: Readonly<Record<string, unknown>> = {}): void {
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
  const declared = new Set(OPTION7_PI_TOOLS.map(t => t.name))
  const dropped = toolNames.filter(n => !declared.has(n))
  if (dropped.length > 0) bumpTraceCounter(deps, UNDECLARED_TOOL_DROPPED_COUNTER, { dropped })
}

function toCircuitFailureKind(typed: ProviderFailureError | null): ProviderCircuitFailureKind {
  if (!typed) return 'other'
  if (typed.kind === 'stall') return 'stall_timeout'
  if (typed.kind === 'rate_limited' || typed.kind === 'quota' || typed.kind === 'auth' || typed.kind === 'server' || typed.kind === 'stream_drop' || typed.kind === 'context_overflow') {
    return typed.kind
  }
  return 'other'
}

/** One in-flight provider attempt, tracked so a sibling's stall trip can preempt it. */
interface InFlightAttempt {
  readonly controller: AbortController
  readonly startedAtMs: number
  readonly preemptible: boolean
  /** True once the stream produced any content/tool/thinking event (a live stream is never preempted). */
  live: boolean
  preempted: boolean
}

const PREEMPTED_MESSAGE = 'Preempted: a sibling turn observed this provider stall; failing over early.'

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
  readonly profileFailureRecorded?: boolean
  readonly preempted?: boolean
  /** The attempt's typed provider failure (status/kind), carried into the pool-exhausted throw. */
  readonly providerFailure?: ProviderFailureError | null
  readonly elapsedMs: number
}

/** Per-candidate prefill split: the prompt tokens this session last served on THAT profile are its warm prefix. */
interface CandidatePrefill {
  readonly cachedPromptTokens: number
  readonly uncachedPromptTokens: number
}

/** Prompt-cache prefixes are per provider profile: a failover hop to a cold backup re-prefills the whole prompt. */
const servedPrefixKey = (sessionKey: string, profileId: string): string => `${sessionKey}\u0000${profileId}`

async function runCandidateAttempt(
  deps: V9TurnDriverDeps,
  candidate: ResolvedModelProfile,
  req: Option7SurfaceTurnRequest,
  sessionKey: string,
  remainingMs: number,
  assertTurnBudget: () => void,
  attempt: InFlightAttempt,
  hasBackup: boolean,
  prefill: CandidatePrefill,
  tally: LlmTurnTally, spend: LlmSpendLedger,
): Promise<CandidateAttemptOutcome> {
  const attemptStartMs = attempt.startedAtMs
  const oneShotPlanner = isOneShotPlannerRequest(req)
  const effectiveRole = req.role === 'reasoning' ? 'reasoning' : 'tactical'
  const timeouts = resolveV9TurnTimeouts(candidate, remainingMs, deps.turnTimeouts, {
    isOneShotPlanner: oneShotPlanner, role: effectiveRole, hasBackup, uncachedPromptTokens: prefill.uncachedPromptTokens,
  })
  let usage: ContextTurnUsage | undefined
  const turnController = attempt.controller
  const preemptedOutcome = (elapsedMs: number): CandidateAttemptOutcome => ({
    ok: false, terminated: false, failureKind: 'stall_timeout', failureMessage: PREEMPTED_MESSAGE, retryable: true, hard: false, preempted: true, elapsedMs,
  })
  const hardGuardMs = Math.max(100, Math.min(remainingMs, timeouts.totalTimeoutMs + 500))
  const hardTimer = setTimeout(() => {
    turnController.abort(new ProviderFailureError('The v9 model turn timed out.', { kind: 'stall', emitted: false, retryable: true, hard: false, profileId: candidate.id }))
  }, hardGuardMs)
  hardTimer.unref?.()
  const attemptSignal = AbortSignal.any(req.signal ? [deps.signal, turnController.signal, req.signal] : [deps.signal, turnController.signal])
  let profileFailureRecorded = false

  try {
    const { models, model } = providerPool([candidate], 'v9-option7', providerOptionsFor(deps.run.id, effectiveRole, 'worker', {
      signal: attemptSignal, secrets: deps.secrets, maxCalls: 2, maxTransportRetries: 0,
      // An aborted / preempted attempt bills this profile's warm served prefix at the cached rate, not the full prompt.
      ...(prefill.cachedPromptTokens > 0 ? { estimatedCachedInputTokens: prefill.cachedPromptTokens } : {}),
      timeouts: {
        kind: 'explicit', firstEventMs: timeouts.firstEventTimeoutMs, idleMs: timeouts.idleTimeoutMs, totalMs: timeouts.totalTimeoutMs,
      },
      beforeCall: assertTurnBudget,
      onTelemetry: tally.observe,
      // B2: the sanitized pi-ai stream buffers events until terminal, so liveness flips on the first upstream SSE
      // frame instead; a healthy, actively streaming sibling is never preempted by another turn's stall trip.
      onStreamActivity: () => { attempt.live = true },
      onUsage: u => {
        const tokens = u.inputTokens + u.outputTokens
        deps.metrics.costUsd += u.costUsd; deps.metrics.tokens += tokens
        // The served request's real prompt size calibrates the worker's ContextCompactor (closed loop).
        // The turn's own cost (summed over its calls) meters per-worker USD shares without the whole-run meter.
        const costUsd = (usage?.costUsd ?? 0) + u.costUsd
        const cachedInputTokens = u.cachedInputTokens ?? 0
        usage = { actualInputTokens: u.inputTokens, actualOutputTokens: u.outputTokens, cachedInputTokens, costUsd }
        spend.record({ usd: u.costUsd, tokens, turns: 1 }) // a refused write stays in the fail-closed in-memory backlog
      },
      onProfileSuccess: id => { try { recordProfileSuccess(id, deps.storage) } catch { /* ignore */ } },
      onProfileFailure: (id, err, hard) => {
        if (oneShotPlanner && !hard) return
        profileFailureRecorded = true
        try { recordProfileFailure(id, err, hard, deps.storage) } catch { /* ignore */ }
      },
    }))
    const { systemPrompt, piMessages, assistantTextPreserved } = toV9PiMessages(req.messages, model)
    if (assistantTextPreserved > 0) bumpTraceCounter(deps, ASSISTANT_TEXT_PRESERVED_COUNTER)
    const activeTools = option7ActiveTools(req.toolNames)
    const stream = models.stream(model, { systemPrompt, messages: piMessages, ...(activeTools.length > 0 ? { tools: activeTools } : {}) }, { sessionId: sessionKey, signal: attemptSignal })
    for await (const ev of stream) {
      const type = (ev as { type?: unknown }).type
      if (!attempt.live && type !== 'start' && type !== 'error' && type !== 'done') attempt.live = true
    }
    const result = await stream.result()
    const elapsedMs = Date.now() - attemptStartMs
    if (result.stopReason === 'aborted') {
      if (deps.signal.aborted || Date.now() >= deps.deadlineMs) {
        if (deps.metrics.terminationReason === 'completed') deps.metrics.terminationReason = Date.now() >= deps.deadlineMs ? 'timed_out' : 'aborted'
        return { ok: false, terminated: true, elapsedMs }
      }
      if (req.signal?.aborted) return { ok: false, terminated: true, elapsedMs } // stage-scoped cap: never a provider failure, never a run stop
      if (attempt.preempted) return preemptedOutcome(elapsedMs)
      return { ok: false, terminated: false, failureKind: 'stall_timeout', failureMessage: 'The v9 model turn timed out.', retryable: true, hard: false, profileFailureRecorded, elapsedMs }
    }
    if (result.stopReason === 'error') {
      const rawMsg = result.errorMessage ?? 'v9 provider turn failed'
      const attached = (result as { providerFailure?: ProviderFailureError }).providerFailure
      const typed = attached ?? classifyProviderFailure(rawMsg, { profileId: candidate.id })
      return {
        ok: false, terminated: false, failureKind: toCircuitFailureKind(typed), failureMessage: rawMsg,
        retryable: typed ? (typed.retryable || typed.kind === 'stall' || typed.kind === 'stream_drop') : true,
        status: typed?.status ?? null, retryAfterMs: typed?.retryAfterMs ?? null, hard: typed?.hard ?? false,
        profileFailureRecorded, providerFailure: typed, elapsedMs,
      }
    }
    const actions = extractActionsFromContent(result.content as ReadonlyArray<AssistantContentPart>, (field, droppedChars) => {
      bumpTraceCounter(deps, ASSISTANT_OUTPUT_TRUNCATED_COUNTER, { assetId: req.asset.assetId, turn: req.turn, field, droppedChars })
    })
    return { ok: true, terminated: false, actions: usage ? attachTurnUsage(actions, usage) : actions, elapsedMs }
  } catch (err) {
    const elapsedMs = Date.now() - attemptStartMs
    if (err instanceof BudgetExceededError) { deps.metrics.terminationReason = 'budget_exhausted'; return { ok: false, terminated: true, elapsedMs } }
    if (deps.signal.aborted || Date.now() >= deps.deadlineMs) { deps.metrics.terminationReason = Date.now() >= deps.deadlineMs ? 'timed_out' : 'aborted'; return { ok: false, terminated: true, elapsedMs } }
    if (req.signal?.aborted) return { ok: false, terminated: true, elapsedMs }
    if (attempt.preempted) return preemptedOutcome(elapsedMs)
    const typed = err instanceof ProviderFailureError ? err : classifyProviderFailure(err, { profileId: candidate.id })
    const rawMsg = err instanceof Error ? err.message : String(err)
    return {
      ok: false, terminated: false, failureKind: toCircuitFailureKind(typed), failureMessage: rawMsg,
      retryable: typed ? (typed.retryable || typed.kind === 'stall' || typed.kind === 'stream_drop') : true,
      status: typed?.status ?? null, retryAfterMs: typed?.retryAfterMs ?? null, hard: typed?.hard ?? false,
      profileFailureRecorded, providerFailure: typed, elapsedMs,
    }
  } finally {
    clearTimeout(hardTimer)
  }
}

/**
 * Single-profile retry: honor the provider's `Retry-After` (clamped by `computeProviderRetryBackoffMs` and the run
 * deadline) before re-sending to the same profile. Aborts end the wait early; the loop head re-checks run limits.
 */
async function waitRetryAfter(
  deps: V9TurnDriverDeps, req: Option7TurnRequest, profileId: string, kind: ProviderCircuitFailureKind, retryAfterMs: number,
): Promise<number> {
  const clampedMs = computeProviderRetryBackoffMs({ retryAfterMs, attempt: 1, baseMs: 0 })
  const waitMs = Math.max(0, Math.min(clampedMs, deps.deadlineMs - Date.now()))
  try {
    const message = `Option 7 v9 honoring Retry-After ${waitMs}ms on ${req.asset.assetId} turn ${req.turn}.`
    deps.storage.event(deps.run.id, 'v9.option7.provider_retry_after', message, {
      assetId: req.asset.assetId, turn: req.turn, profileId, failureKind: kind, retryAfterMs, waitMs,
    })
  } catch { /* telemetry is additive */ }
  if (waitMs <= 0) return 0
  const signal = AbortSignal.any(req.signal ? [deps.signal, req.signal] : [deps.signal])
  try {
    await sleep(waitMs, undefined, { signal })
  } catch (err) {
    if (!(err instanceof Error && err.name === 'AbortError')) throw err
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
  const spend = createLlmSpendLedger(input.storage, input.run.id, f => bumpTraceCounter(input, LLM_SPEND_PERSIST_FAILED_COUNTER, f))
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
  const circuitRouter = runProviderCircuit(deps.run.id)
  // Provider-stall deadline credit: discarded stall / 429 / 5xx hops extend the deadline this driver enforces.
  const stallCredit = createProviderStallCreditLedger({ baseDeadlineMs: deps.deadlineMs, maxDurationMs: deps.maxDurationMs })
  const kvPrefix = createKvPrefixGuard()
  /** Estimated prompt tokens of each conversation's last served request per profile (bounded by conversations x pool). */
  const servedPromptTokens = new Map<string, number>()
  const inFlight = new Map<string, Set<InFlightAttempt>>()
  /** Abort sibling attempts still silently waiting on a profile that just tripped on a stall. */
  const preemptSilentSiblings = (profileId: string, tripAtMs: number): number => {
    let preempted = 0
    for (const sibling of inFlight.get(profileId) ?? []) {
      if (!sibling.preemptible || sibling.live || sibling.preempted || sibling.startedAtMs >= tripAtMs) continue
      sibling.preempted = true
      preempted += 1
      sibling.controller.abort(new ProviderFailureError(PREEMPTED_MESSAGE, { kind: 'stall', emitted: false, retryable: true, hard: false, profileId }))
    }
    return preempted
  }
  let lastAllCoolingEventMs = 0
  const noteAllCooling = (req: Option7TurnRequest, profileIds: readonly string[]): void => {
    const now = Date.now()
    if (now - lastAllCoolingEventMs < 30_000) return
    lastAllCoolingEventMs = now
    try {
      deps.storage.event(deps.run.id, 'v9.option7.provider_cooldown_all_open', `Option 7 v9: every provider profile is cooling down; routing ${req.asset.assetId} turn ${req.turn} to the earliest-expiring profile.`, {
        assetId: req.asset.assetId, turn: req.turn, profileIds: [...profileIds],
        cooldownRemainingMs: profileIds.map(id => circuitRouter.cooldownRemainingMs(id)),
      })
    } catch { /* telemetry is additive */ }
  }
  // Swarm-start turn window: pre-swarm wall clock never shrinks the turn ceiling (the deadline still stops each turn).
  const turnBudgetUsd = deps.budgetUsd ?? Number(deps.run.budgetUsd)
  const { window: turnWindow, maxTurns: maxGlobalTurns } = resolveSwarmGlobalTurnCeiling({
    maxDurationMs: deps.maxDurationMs, deadlineMs: deps.deadlineMs, nowMs: Date.now(), budgetUsd: turnBudgetUsd,
  })
  const turnWindowMs = turnWindow.windowMs
  if (turnWindow.preSwarmShrinkAbsorbed) {
    try {
      deps.storage.event(deps.run.id, 'v9.turn_budget.swarm_window', `Option 7 v9 turn ceiling sized from the swarm window (${maxGlobalTurns} turns), not the ${turnWindow.remainingMs}ms left after pre-swarm stages.`, {
        maxTurns: maxGlobalTurns, windowMs: turnWindowMs, remainingMs: turnWindow.remainingMs, source: turnWindow.source,
      })
    } catch { /* telemetry is additive */ }
  }
  let logicalTurns = 0, turnCapReported = false
  // Structured truncation telemetry, emitted once: the host stop seam reads `terminationReason` to stop popping leads.
  const onTurnCap = (): readonly InvestigatorAction[] => {
    deps.metrics.terminationReason = 'budget_exhausted'
    if (!turnCapReported) {
      turnCapReported = true
      try {
        deps.storage.event(deps.run.id, 'v9.turn_budget.exhausted', `Option 7 v9 global turn ceiling reached (${maxGlobalTurns} turns).`, {
          maxTurns: maxGlobalTurns, maxDurationMs: turnWindowMs, ...(Number.isFinite(turnBudgetUsd) ? { budgetUsd: turnBudgetUsd } : {}),
        })
      } catch { /* telemetry is additive; the stop signal above is authoritative */ }
    }
    return Object.freeze([])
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
  const assertTurnBudget = () => {
    deps.assertRunLimit()
    if (logicalTurns > maxGlobalTurns) throw new BudgetExceededError('The v9 turn budget for this run was reached.')
  }

  const serveTurn = async (req: Option7TurnRequest, tally: LlmTurnTally): Promise<readonly InvestigatorAction[]> => {
    if (deps.checkRunLimit() !== null || req.signal?.aborted) return terminated()
    if (logicalTurns >= maxGlobalTurns) return onTurnCap()
    logicalTurns += 1
    const oneShotPlanner = isOneShotPlannerRequest(req)
    noteToolSurface(deps, req.toolNames)
    const sendReq = oneShotPlanner ? req : guardKvPrefix(req)
    const activePool = req.role === 'reasoning' && deps.reasoningPool && deps.reasoningPool.length > 0 ? deps.reasoningPool : deps.pool
    const sessionKey = v9SessionKey(deps.run.id, req.asset.assetId, req.branchId)
    // Prefill-aware first-event window: only the tail appended since this conversation's last served prompt ON THE
    // SAME profile is uncached (resolved per candidate below; a cold failover backup prefills everything).
    const promptTokens = estimateRequestTokens(sendReq.messages)
    const { ordered, allOpenFallback } = circuitRouter.orderCandidates(activePool, oneShotPlanner ? undefined : { sessionId: sessionKey })
    if (allOpenFallback && ordered.length > 1) noteAllCooling(req, ordered.map(c => c.id))
    const single = ordered.length === 1
    const plan = single ? [ordered[0]!, ordered[0]!] : [...ordered]
    const failureSummaries: string[] = []
    const overflowWindows: number[] = []
    let lastFailure: CandidateAttemptOutcome | null = null

    for (let i = 0; i < plan.length; i += 1) {
      if (deps.checkRunLimit() !== null || req.signal?.aborted) return terminated()
      const attemptDeps: V9TurnDriverDeps = { ...deps, deadlineMs: stallCredit.effectiveDeadlineMs() }
      const remainingMs = attemptDeps.deadlineMs - Date.now()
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
      const attempt: InFlightAttempt = { controller: new AbortController(), startedAtMs: Date.now(), preemptible: !oneShotPlanner, live: false, preempted: false }
      const siblings = inFlight.get(candidate.id) ?? new Set<InFlightAttempt>()
      inFlight.set(candidate.id, siblings.add(attempt))
      let outcome: CandidateAttemptOutcome
      try {
        const hasBackup = !single && i + 1 < plan.length
        const cachedPromptTokens = Math.min(promptTokens, servedPromptTokens.get(servedPrefixKey(sessionKey, candidate.id)) ?? 0)
        const prefill: CandidatePrefill = { cachedPromptTokens, uncachedPromptTokens: promptTokens - cachedPromptTokens }
        outcome = await runCandidateAttempt(
          attemptDeps, candidate, sendReq, sessionKey, remainingMs, assertTurnBudget, attempt, hasBackup, prefill, tally, spend,
        )
      } finally {
        siblings.delete(attempt)
        if (siblings.size === 0 && inFlight.get(candidate.id) === siblings) inFlight.delete(candidate.id)
      }
      if (outcome.terminated) return terminated()
      if (outcome.ok && outcome.actions) {
        circuitRouter.recordSuccess(candidate.id, oneShotPlanner ? undefined : sessionKey, { startedAtMs: attempt.startedAtMs })
        if (!oneShotPlanner) servedPromptTokens.set(servedPrefixKey(sessionKey, candidate.id), promptTokens)
        if (recorder) {
          // A write / redaction refusal never disrupts the live turn, but is counted (never silently erased).
          const toolLess = option7ActiveTools(sendReq.toolNames).length === 0
          try { recorder.recordTurn(req, outcome.actions, 'stop', { toolLess }) } catch (err) {
            bumpTraceCounter(deps, CASSETTE_RECORD_DROPPED_COUNTER, {
              assetId: req.asset.assetId, turn: req.turn, reason: err instanceof Error ? err.name : 'unknown',
            })
          }
        }
        return outcome.actions
      }
      lastFailure = outcome
      const kind = outcome.failureKind ?? 'other'
      const cleanMsg = redact(outcome.failureMessage ?? 'v9 provider turn failed', deps.secrets).slice(0, 180)
      // Only a prompt-size failure (`context_overflow`) on a large one-shot planner turn is isolated from the shared
      // circuit: stalls, rate limits, stream drops and 5xx are provider-health evidence and MUST trip the breaker.
      const isolatePlannerFailure = oneShotPlanner && kind === 'context_overflow'
      // A preempted attempt is the sibling's stall evidence, already recorded: never double-count it.
      let siblingsPreempted = 0
      if (!isolatePlannerFailure && !outcome.preempted) {
        const failureAtMs = Date.now()
        circuitRouter.recordFailure(candidate.id, {
          kind, status: outcome.status ?? null, retryAfterMs: outcome.retryAfterMs ?? null,
          ...(kind === 'stall_timeout' ? { isStallTimeout: true, stallDurationMs: outcome.elapsedMs } : {}),
          hard: outcome.hard ?? false,
        }, sessionKey)
        if (kind === 'stall_timeout' && circuitRouter.getProviderState(candidate.id) === 'OPEN') siblingsPreempted = preemptSilentSiblings(candidate.id, failureAtMs)
        if (!outcome.profileFailureRecorded) {
          // A driver-level stall abort carries no typed failure: hand `stall` over so the persisted circuit opens.
          const failureKind = outcome.providerFailure?.kind ?? (kind === 'stall_timeout' ? 'stall' : null)
          try {
            const meta = { failureKind, status: outcome.status ?? null }
            recordProfileFailure(candidate.id, cleanMsg, outcome.hard ?? false, deps.storage, meta)
          } catch { /* ignore */ }
        }
      }
      failureSummaries.push(`${candidate.name} [${kind}, ${outcome.elapsedMs}ms]: ${cleanMsg}`)
      if (kind === 'context_overflow') overflowWindows.push(resolveProviderRuntimePolicy(candidate).contextWindow)
      const nextCandidate = plan[i + 1]
      if (ordered.length === 1 && !outcome.retryable) break
      if (single && nextCandidate && outcome.retryAfterMs != null) {
        tally.bump(LLM_COUNTERS.retryWaitMs, await waitRetryAfter(attemptDeps, req, candidate.id, kind, outcome.retryAfterMs))
      }
      // A single-profile plan re-sends to the SAME profile (a retry); a multi-profile plan hops to the next one.
      if (nextCandidate) tally.bump(single ? LLM_COUNTERS.retries : LLM_COUNTERS.profileFailovers)
      const credit = nextCandidate ? stallCredit.credit({
        failureKind: kind, status: outcome.status ?? null,
        startedAtMs: attempt.startedAtMs, endedAtMs: attempt.startedAtMs + outcome.elapsedMs,
      }) : null
      if (credit && credit.creditedMs > 0) {
        tally.bump(PROVIDER_STALL_CREDIT_COUNTER, credit.creditedMs)
        try {
          const message = `Option 7 v9 credited ${credit.creditedMs}ms of discarded ${candidate.name} (${kind}) wait to the deadline.`
          deps.storage.event(deps.run.id, 'v9.option7.provider_stall_credit', message, {
            assetId: req.asset.assetId, turn: req.turn, profileId: candidate.id, failureKind: kind, ...credit,
          })
        } catch { /* telemetry is additive; the ledger's effective deadline stays authoritative */ }
      }
      if (nextCandidate) {
        try {
          deps.storage.event(deps.run.id, 'v9.option7.provider_failover', `Option 7 v9 failover on ${req.asset.assetId} turn ${req.turn}: ${candidate.name} (${kind}) -> ${nextCandidate.name}.`, {
            assetId: req.asset.assetId, turn: req.turn, fromProfileId: candidate.id, fromProfileName: candidate.name,
            toProfileId: nextCandidate.id, toProfileName: nextCandidate.name, failureKind: kind,
            attemptElapsedMs: outcome.elapsedMs, reason: cleanMsg,
            ...(isolatePlannerFailure ? { oneShotPlannerIsolated: true } : {}),
            ...(outcome.preempted ? { preemptedBySiblingStall: true } : {}),
            ...(siblingsPreempted > 0 ? { siblingsPreempted } : {}),
          })
        } catch { /* ignore */ }
      }
    }
    const failure = `v9 turn ${req.turn} (${req.asset.assetId}) failed across ${ordered.length} profile(s): ${failureSummaries.join(' | ')}`
    // Every candidate rejected the prompt size: a typed `context_overflow` lets the worker's ContextCompactor fold and
    // re-send this turn (one-shot planners keep the generic failure; they carry no foldable history).
    if (!oneShotPlanner && overflowWindows.length > 0 && overflowWindows.length === failureSummaries.length) {
      const contextWindow = Math.min(...overflowWindows)
      try {
        deps.storage.event(deps.run.id, 'v9.option7.context_overflow', `Option 7 v9 prompt overflowed every profile on ${req.asset.assetId} turn ${req.turn}.`, {
          assetId: req.asset.assetId, branchId: req.branchId, turn: req.turn, promptTokens, contextWindow,
          recoveryWindow: overflowHalveWindow(contextWindow),
        })
      } catch { /* telemetry is additive */ }
      throw new ProviderFailureError(failure, { kind: 'context_overflow', emitted: false, retryable: false, hard: false })
    }
    // Every profile failed: the last attempt's typed provider failure (status/kind) types the throw, so callers isolate
    // structurally; a stall carries kind `stall`; any other (non-provider) failure stays an untyped, fail-closed Error.
    const stalled = lastFailure?.failureKind === 'stall_timeout'
    const last = lastFailure?.providerFailure
      ?? (stalled ? new ProviderFailureError(lastFailure?.failureMessage ?? failure, { kind: 'stall' }) : null)
    if (last) {
      throw new ProviderFailureError(failure, {
        kind: last.kind, status: last.status, retryAfterMs: last.retryAfterMs, retryable: last.retryable, hard: last.hard, cause: last,
      })
    }
    throw new Error(failure)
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
