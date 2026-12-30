/**
 * Live turn output: maps one served assistant message to investigator actions (`extractActionsFromContent`) and tallies
 * the canonical per-turn LLM counters (`createLlmTurnTally` / `readTurnLlmCounters`) for `live-turn-driver.ts`.
 */
import { ASSISTANT_TURN_THINKING_MAX_CHARS } from '../run-safety-budgets.ts'
import { GROUPED_TOOL_REPLAY_INTERLEAVED_COUNTER } from '../runtime/llm/provider.ts'
import type { ProviderUsageTelemetryInput } from '../runtime/llm/token-telemetry.ts'
import { LLM_COUNTERS, LLM_FINISH_COUNTERS } from '../core/ports/llm-telemetry.ts'
import { attachAssistantOutput, markTextOnlySettle } from './live-transcript-writer.ts'
import { decodeServedParts, projectParts, type ServedContentPart } from './assistant-parts-codec.ts'
import type { TurnWireOrigin } from './engine-contracts.ts'
import type { InvestigatorAction } from './tools/index.ts'

/** Assistant-output field clipped at a run-safety ceiling (durable-transcript thinking prose only). */
type AssistantOutputField = 'thinking'

export type AssistantContentPart = ServedContentPart

/**
 * Map assistant content to investigator actions, carrying thinking + interleaved prose via `attachAssistantOutput`. The
 * reply is decoded losslessly (`decodeServedParts`): prose, verbatim reasoning blocks and every tool call ride unclipped
 * (Harness Law 1); only the durable-transcript thinking PROSE is bounded. A tool call whose streamed JSON arguments were
 * truncated/malformed keeps its name and carries the provider's full `argumentsError` instead of silently passing as
 * `{}`, so executors can answer with a structured `TOOL_ARGS_MALFORMED` error.
 */
export function extractActionsFromContent(
  content: ReadonlyArray<AssistantContentPart>,
  wire: TurnWireOrigin,
  onTruncated?: (field: AssistantOutputField, droppedChars: number) => void,
): InvestigatorAction[] {
  const { text, reasoning, calls } = projectParts(decodeServedParts(content))
  const actions = calls.map(
    (call): InvestigatorAction =>
      (call.args.kind === 'object'
        ? { ...call.args.value, tool: call.tool, callId: call.id }
        : {
            tool: call.tool,
            callId: call.id,
            argumentsError: call.args.error,
          }) as InvestigatorAction,
  )
  const thinkingProse = reasoning
    .filter(b => !b.redacted && b.thinking.trim())
    .map(b => b.thinking.trim())
    .join('\n')
  let thinking: string | undefined
  if (thinkingProse.length > ASSISTANT_TURN_THINKING_MAX_CHARS) {
    const dropped = thinkingProse.length - ASSISTANT_TURN_THINKING_MAX_CHARS
    onTruncated?.('thinking', dropped)
    const head = thinkingProse.slice(0, ASSISTANT_TURN_THINKING_MAX_CHARS)
    thinking = `${head}\n[host] truncated ${dropped} chars (thinking ceiling ${ASSISTANT_TURN_THINKING_MAX_CHARS})`
  } else if (thinkingProse) thinking = thinkingProse
  const settle = { tool: 'complete', summary: text || 'investigator settled' } as InvestigatorAction
  const out = actions.length > 0 ? actions : [markTextOnlySettle(settle)]
  return attachAssistantOutput(out, {
    ...(thinking ? { thinking } : {}),
    ...(text ? { text } : {}),
    ...(reasoning.length > 0 ? { reasoning: { wire, blocks: [...reasoning] } } : {}),
  })
}

/** Canonical `LLM_COUNTERS` / `LLM_FINISH_COUNTERS` deltas of ONE driver turn (provider attempts + driver retries / failovers). */
export type LlmTurnCounters = Readonly<Record<string, number>>

/** Driver -> turn-source channel: a turn's counters keyed by its outcome object (served / refused actions, or the throw). */
const TURN_LLM_COUNTERS = new WeakMap<object, LlmTurnCounters>()

/** Turn-source side: the canonical LLM counter deltas of the turn that produced `outcome` (its actions or its error). */
export function readTurnLlmCounters(outcome: unknown): LlmTurnCounters | undefined {
  return typeof outcome === 'object' && outcome !== null
    ? TURN_LLM_COUNTERS.get(outcome)
    : undefined
}

/** Re-key the counters of the turn that produced `from` onto `to`, a port response built from it (never overwrites). */
export function rekeyTurnLlmCounters<T extends object>(from: unknown, to: T): T {
  const counters = readTurnLlmCounters(from)
  if (counters !== undefined && !TURN_LLM_COUNTERS.has(to)) TURN_LLM_COUNTERS.set(to, counters)
  return to
}

export interface LlmTurnTally {
  bump(key: string, delta?: number): void
  /** One provider attempt's telemetry (tokens, finish bucket, refusal / empty, HTTP 429, provider-level retries). */
  observe(event: ProviderUsageTelemetryInput): void
  /** Attach the tally to the turn's outcome object (never overwrites an inner turn's own attachment). */
  seal(outcome: unknown): void
}

export function createLlmTurnTally(): LlmTurnTally {
  const counts = new Map<string, number>()
  const bump = (key: string, delta = 1): void => {
    if (Number.isFinite(delta) && delta > 0) counts.set(key, (counts.get(key) ?? 0) + delta)
  }
  const c = LLM_COUNTERS
  return {
    bump,
    observe: e => {
      if (e.finish !== undefined) {
        bump(c.calls)
        bump(LLM_FINISH_COUNTERS[e.finish])
      }
      bump(c.inputTokens, e.inputTokens ?? 0)
      bump(c.cachedInputTokens, e.cachedInputTokens ?? 0)
      bump(c.outputTokens, e.outputTokens ?? 0)
      bump(c.reasoningTokens, e.reasoningTokens ?? 0)
      bump(c.http429, typeof e.http429 === 'number' ? e.http429 : e.http429 ? 1 : 0)
      bump(c.retryWaitMs, Math.round(e.retryWaitMs ?? 0))
      bump(c.permitWaitMs, e.permitWaitMs ?? 0)
      if (e.retried) bump(c.retries, Math.max(1, e.retryCount ?? 0))
      if (e.refused) bump(c.refusals)
      if (e.empty) bump(c.emptyResponses)
      bump(GROUPED_TOOL_REPLAY_INTERLEAVED_COUNTER, e.groupedToolReplayInterleaved ?? 0)
    },
    seal: outcome => {
      if (
        counts.size === 0 ||
        typeof outcome !== 'object' ||
        outcome === null ||
        TURN_LLM_COUNTERS.has(outcome)
      )
        return
      TURN_LLM_COUNTERS.set(outcome, Object.freeze(Object.fromEntries(counts)))
    },
  }
}
