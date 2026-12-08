/**
 * Structured tool-call metadata for `RuntimeTranscriptTurn` (shared by every coding-swarm engine).
 *
 * An assistant turn that only issues tool calls has empty prose; without its calls in the turn record, a durable
 * transcript sink cannot persist the turn (nothing to write) and tool-result rows lose their arguments. Every
 * engine therefore threads the provider's tool calls (call id + tool name + raw JSON argument string) on the
 * assistant turn, and the tool-result turn's `tool_call_id`, through `metadata` — regardless of whether the
 * assistant prose is empty.
 */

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

/**
 * Consumer side of `toolCallTranscriptMetadata`: an assistant turn's calls keyed by call id, arguments parsed to the
 * object the durable sink records. An unparseable argument string keeps its raw text (never a silent `{}`).
 */
export function readTranscriptToolCalls(
  metadata: Readonly<Record<string, unknown>> | undefined,
): Map<string, Record<string, unknown>> {
  const out = new Map<string, Record<string, unknown>>()
  const calls = metadata?.['toolCalls']
  if (!Array.isArray(calls)) return out
  for (const c of calls as unknown[]) {
    const { id, arguments: raw } = (c ?? {}) as { id?: unknown; arguments?: unknown }
    if (typeof id !== 'string' || typeof raw !== 'string') continue
    out.set(id, parseCallArguments(raw))
  }
  return out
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
