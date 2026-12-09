/**
 * Structured tool-call metadata for `RuntimeTranscriptTurn` (shared by every coding-swarm engine).
 *
 * An assistant turn that only issues tool calls has empty prose; without its calls in the turn record, a durable
 * transcript sink cannot persist the turn (nothing to write) and tool-result rows lose their arguments. Every
 * engine therefore threads the provider's tool calls (call id + tool name + raw JSON argument string) on the
 * assistant turn, and the tool-result turn's `tool_call_id`, through `metadata` — regardless of whether the
 * assistant prose is empty.
 */

import type { Option7TurnEntry } from '../live-transcript-writer.ts'

/** One assistant tool call as carried in `RuntimeTranscriptTurn.metadata.toolCalls`. */
export interface TranscriptToolCall {
  readonly id: string
  readonly name: string
  /** The provider's raw JSON argument string (parsed + redacted by the durable sink). */
  readonly arguments: string
}

interface ToolCallLike {
  readonly id: string
  readonly function: { readonly name: string; readonly arguments: string }
}

/** `metadata` fields (`toolCalls` on assistant turns, `toolCallId` on tool-result turns) for one LLM message. */
export function toolCallTranscriptMetadata(msg: {
  readonly tool_calls?: readonly ToolCallLike[]
  readonly tool_call_id?: string
}): { toolCalls?: TranscriptToolCall[]; toolCallId?: string } {
  const calls = msg.tool_calls ?? []
  return {
    ...(calls.length > 0
      ? {
          toolCalls: calls.map(c => ({
            id: c.id,
            name: c.function.name,
            arguments: c.function.arguments,
          })),
        }
      : {}),
    ...(msg.tool_call_id ? { toolCallId: msg.tool_call_id } : {}),
  }
}

/** Ordered decode diagnostic for one `metadata.toolCalls` entry or tool result (never silently dropped). */
export type TranscriptToolCallDefect =
  | 'tool_call_missing_id'
  | 'tool_call_duplicate_id'
  | 'tool_call_malformed'
  | 'tool_call_unanswered'
  | 'tool_result_unmatched'

export interface TranscriptToolCallDiagnostic {
  readonly defect: TranscriptToolCallDefect
  /** Durable call id the defect is attached to (the deterministic fallback when the provider id was unusable). */
  readonly callId: string
}

/** Deterministic durable id for a call (or unmatched result) the provider id cannot name uniquely. */
export const transcriptFallbackCallId = (turnId: string, callIndex: number): string =>
  `${turnId}:${callIndex}`

/** Placeholder result for a call no tool-result turn answered before its assistant turn committed. */
export const UNANSWERED_TOOL_CALL_RESULT = '[no tool result recorded]'

interface DecodedCall {
  readonly id: string
  readonly providerId: string | undefined
  readonly name: string
  readonly arguments: Record<string, unknown>
  result?: { readonly content: string; readonly isError: boolean; readonly name?: string }
}

/** One tool-result turn as the pairing consumes it. */
export interface TranscriptToolResult {
  readonly toolCallId?: string
  readonly toolName?: string
  readonly content: string
  readonly isError: boolean
}

/** One assistant turn's tool calls paired with the tool results that follow it (consumer of the metadata above). */
export interface TranscriptTurnCalls {
  /** Pair a result with the first unanswered call carrying its `toolCallId` (no id: the first unanswered call). */
  addResult(result: TranscriptToolResult): void
  /**
   * Seal the turn: every call in call order (an unanswered one keeps its arguments, flagged as an error), then the
   * unmatched results in arrival order. Idempotent.
   */
  finish(): Option7TurnEntry[]
  /** Decode/pairing defects in the order they were observed. */
  readonly diagnostics: readonly TranscriptToolCallDiagnostic[]
}

const isNonEmptyString = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0

/**
 * Decode `metadata.toolCalls` for the assistant turn `turnId` (`${sessionId}:${turnIndex}`). Order is preserved; an
 * entry with no usable id, or one repeating an earlier id, keeps its slot under `${turnId}:${callIndex}` (never
 * collapsed into its twin); an unparseable argument string keeps its raw text (never a silent `{}`).
 */
export function readTranscriptToolCalls(
  metadata: Readonly<Record<string, unknown>> | undefined,
  turnId: string,
): TranscriptTurnCalls {
  const diagnostics: TranscriptToolCallDiagnostic[] = []
  const used = new Set<string>()
  const calls: DecodedCall[] = []
  const extras: Option7TurnEntry[] = []
  let sealed: Option7TurnEntry[] | null = null
  const raw = metadata?.['toolCalls']
  const list: unknown[] = raw === undefined ? [] : Array.isArray(raw) ? raw : [raw]
  list.forEach((c, index) => {
    const rec = (c && typeof c === 'object' ? c : {}) as Record<string, unknown>
    const providerId = isNonEmptyString(rec['id']) ? rec['id'] : undefined
    const fallback = transcriptFallbackCallId(turnId, index)
    const id = providerId !== undefined && !used.has(providerId) ? providerId : fallback
    used.add(id)
    if (providerId === undefined) diagnostics.push({ defect: 'tool_call_missing_id', callId: id })
    else if (id !== providerId) diagnostics.push({ defect: 'tool_call_duplicate_id', callId: id })
    const args = rec['arguments']
    if (!isNonEmptyString(rec['name']) || typeof args !== 'string')
      diagnostics.push({ defect: 'tool_call_malformed', callId: id })
    calls.push({
      id,
      providerId,
      name: isNonEmptyString(rec['name']) ? rec['name'] : 'tool',
      arguments:
        typeof args === 'string' ? parseCallArguments(args) : { malformedArguments: args ?? null },
    })
  })
  const toEntry = (call: DecodedCall): Option7TurnEntry => {
    const r = call.result
    return {
      callId: call.id,
      tool: r?.name ?? call.name,
      arguments: { ...call.arguments },
      result: r ? r.content : UNANSWERED_TOOL_CALL_RESULT,
      ...(!r || r.isError ? { isError: true } : {}),
    }
  }
  return {
    diagnostics,
    addResult(result) {
      const wanted = isNonEmptyString(result.toolCallId) ? result.toolCallId : undefined
      const call = calls.find(
        c => !c.result && (wanted === undefined || c.providerId === wanted || c.id === wanted),
      )
      if (call) {
        call.result = {
          content: result.content,
          isError: result.isError,
          ...(result.toolName ? { name: result.toolName } : {}),
        }
        return
      }
      const slot = calls.length + extras.length
      const id =
        wanted !== undefined && !used.has(wanted) ? wanted : transcriptFallbackCallId(turnId, slot)
      used.add(id)
      diagnostics.push({ defect: 'tool_result_unmatched', callId: id })
      extras.push({
        callId: id,
        tool: result.toolName ?? 'tool',
        arguments: {},
        result: result.content,
        ...(result.isError ? { isError: true } : {}),
      })
    },
    finish() {
      if (sealed) return sealed
      for (const c of calls)
        if (!c.result) diagnostics.push({ defect: 'tool_call_unanswered', callId: c.id })
      sealed = [...calls.map(toEntry), ...extras]
      return sealed
    },
  }
}

function parseCallArguments(raw: string): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(raw)
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed))
      return parsed as Record<string, unknown>
  } catch {
    // Not JSON: the worker already answered this call with a structured malformed-args tool error.
  }
  return { malformedArguments: raw }
}
