/**
 * Live turn output: maps one served assistant message to investigator actions (`extractActionsFromContent`) and tallies
 * the canonical per-turn LLM counters (`createLlmTurnTally` / `readTurnLlmCounters`) for `live-turn-driver.ts`.
 */
import {
  ASSISTANT_TURN_TEXT_MAX_CHARS,
  ASSISTANT_TURN_THINKING_MAX_CHARS,
  TOOL_ARGUMENTS_ERROR_MAX_CHARS,
} from '../run-safety-budgets.ts'
import { GROUPED_TOOL_REPLAY_INTERLEAVED_COUNTER } from '../runtime/llm/provider.ts'
import type { ProviderUsageTelemetryInput } from '../runtime/llm/token-telemetry.ts'
import { LLM_COUNTERS, LLM_FINISH_COUNTERS } from '../core/ports/llm-telemetry.ts'
import { attachAssistantOutput, markTextOnlySettle } from './live-transcript-writer.ts'
import type { InvestigatorAction } from './tools/index.ts'

/** Assistant-output fields clipped at a run-safety ceiling (reported through `extractActionsFromContent`'s `onTruncated`). */
type AssistantOutputField = 'text' | 'thinking' | 'argumentsError'

export type AssistantContentPart = {
  type: string
  name?: string
  id?: string
  arguments?: unknown
  argumentsError?: string
  text?: string
  thinking?: string
  redacted?: boolean
}

/**
 * Map assistant content to investigator actions, carrying thinking + interleaved prose via `attachAssistantOutput`. A tool
 * call whose streamed JSON arguments were truncated/malformed keeps its name and carries `argumentsError` (the provider's
 * repair hint) instead of silently passing as `{}`, so executors can answer with a structured `TOOL_ARGS_MALFORMED` error.
 */
export function extractActionsFromContent(
  content: ReadonlyArray<AssistantContentPart>,
  onTruncated?: (field: AssistantOutputField, droppedChars: number) => void,
): InvestigatorAction[] {
  const clip = (field: AssistantOutputField, value: string, max: number): string => {
    if (value.length <= max) return value
    onTruncated?.(field, value.length - max)
    return `${value.slice(0, max)}\n[host] truncated ${value.length - max} chars (${field} ceiling ${max})`
  }
  const actions: InvestigatorAction[] = [],
    textParts: string[] = [],
    thinkingParts: string[] = []
  for (const part of content) {
    if (part.type === 'toolCall' && typeof part.name === 'string') {
      const args =
        part.arguments && typeof part.arguments === 'object' && !Array.isArray(part.arguments)
          ? (part.arguments as Record<string, unknown>)
          : {}
      const rawError = typeof part.argumentsError === 'string' ? part.argumentsError.trim() : ''
      const argumentsError = rawError
        ? clip('argumentsError', rawError, TOOL_ARGUMENTS_ERROR_MAX_CHARS)
        : undefined
      actions.push({
        ...args,
        tool: part.name,
        callId: part.id,
        ...(argumentsError ? { argumentsError } : {}),
      } as InvestigatorAction)
    } else if (part.type === 'text' && typeof part.text === 'string' && part.text.trim()) {
      textParts.push(part.text.trim())
    } else if (
      part.type === 'thinking' &&
      part.redacted !== true &&
      typeof part.thinking === 'string' &&
      part.thinking.trim()
    ) {
      thinkingParts.push(part.thinking.trim())
    }
  }
  const text = clip('text', textParts.join('\n'), ASSISTANT_TURN_TEXT_MAX_CHARS)
  const thinking =
    thinkingParts.length > 0
      ? clip('thinking', thinkingParts.join('\n'), ASSISTANT_TURN_THINKING_MAX_CHARS)
      : undefined
  const settle = { tool: 'complete', summary: text || 'investigator settled' } as InvestigatorAction
  const out = actions.length > 0 ? actions : [markTextOnlySettle(settle)]
  return attachAssistantOutput(out, {
    ...(thinking ? { thinking } : {}),
    ...(text ? { text } : {}),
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
      bump(c.http429, typeof e.http429 === 'number' ? e.http429 : e.http429 ? 1 : 0)
      bump(c.retryWaitMs, Math.round(e.retryWaitMs ?? 0))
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
