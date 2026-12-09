/**
 * OpenAI-compatible wire payload builders (Chat Completions + Responses) for the hosted runtime LLM port.
 * Extracted from `kovo-scan-runtime-adapter.ts`; pure functions over runtime request types.
 */
import { withParallelToolCalls } from '../runtime/llm/parallel-tool-calls.ts'
import type {
  RuntimeLlmMessage,
  RuntimeLlmProfileConfig,
  RuntimeLlmRequest,
  RuntimeLlmToolCall,
} from './kovo-scan-runtime-adapter.ts'

/**
 * Guarantee strictly single-stringified JSON object arguments for `tool_calls[].function.arguments`.
 * Unwraps accidental double-stringified JSON strings (`"{\"a\":1}"` -> `'{"a":1}'`) and stringifies
 * raw objects once, so turn 2+ replay never double-encodes tool call arguments.
 */
export function normalizeToolCallArguments(raw: unknown): string {
  if (raw === null || raw === undefined) return '{}'
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (trimmed === '') return '{}'
    try {
      const parsed: unknown = JSON.parse(trimmed)
      if (typeof parsed === 'string') {
        const inner = parsed.trim()
        if (inner.startsWith('{') || inner.startsWith('[')) {
          try {
            const innerParsed: unknown = JSON.parse(inner)
            if (innerParsed && typeof innerParsed === 'object') return JSON.stringify(innerParsed)
          } catch {
            return inner
          }
        }
        return JSON.stringify({ value: parsed })
      }
      if (parsed && typeof parsed === 'object') return JSON.stringify(parsed)
      return JSON.stringify({ value: parsed })
    } catch {
      return trimmed
    }
  }
  if (typeof raw === 'object') return JSON.stringify(raw)
  return JSON.stringify({ value: raw })
}

function normalizeToolCalls(
  calls: readonly RuntimeLlmToolCall[] | undefined,
): RuntimeLlmToolCall[] {
  if (!calls || calls.length === 0) return []
  return calls.map((c, idx) => ({
    id: c.id || `call_${idx + 1}`,
    type: 'function',
    function: {
      name: c.function.name,
      arguments: normalizeToolCallArguments(c.function.arguments),
    },
  }))
}

/**
 * Chat Completions body. Any tool-bearing request opts into `parallel_tool_calls` via the shared
 * `withParallelToolCalls` policy (same primitive the production provider transport applies before egress).
 */
export function buildChatCompletionsPayload(
  config: RuntimeLlmProfileConfig,
  req: RuntimeLlmRequest,
): Record<string, unknown> {
  const effort = req.reasoningEffort ?? config.reasoningEffort ?? 'medium'
  const messages = req.messages.map(m => {
    if (m.role === 'assistant' && m.tool_calls && m.tool_calls.length > 0) {
      return {
        role: 'assistant',
        content: m.content ?? null,
        tool_calls: normalizeToolCalls(m.tool_calls),
      }
    }
    if (m.role === 'tool') {
      return {
        role: 'tool',
        tool_call_id: m.tool_call_id ?? '',
        content: m.content ?? '',
      }
    }
    return {
      role: m.role,
      content: m.content ?? '',
      ...(m.name ? { name: m.name } : {}),
    }
  })
  return withParallelToolCalls('chat-completions', {
    model: config.model,
    messages,
    ...(req.maxOutputTokens !== undefined ? { max_tokens: req.maxOutputTokens } : {}),
    reasoning: { effort },
    ...(req.temperature !== undefined ? { temperature: req.temperature } : {}),
    ...(req.tools && req.tools.length > 0
      ? { tools: req.tools, tool_choice: req.toolChoice ?? 'auto' }
      : {}),
  })
}

/**
 * Serialize chat-style messages into a Responses API `input` array.
 *
 * Each assistant `function_call` is immediately followed by its matching `function_call_output`
 * (`[fc1, out1, fc2, out2]`): some Responses endpoints reject a multi-tool turn grouped as
 * `[fc1, fc2, out1, out2]` with HTTP 400 `invalid_request_error`, while the interleaved order is
 * accepted everywhere. Pairing is by `call_id` against the contiguous `tool` messages that follow the
 * assistant turn. Assistant text stays before the first call; calls without a result keep their slot;
 * unmatched (orphan) `tool` messages keep their original relative order after the turn. Nothing is dropped.
 */
export function buildResponsesInput(
  messages: readonly RuntimeLlmMessage[],
): Record<string, unknown>[] {
  const input: Record<string, unknown>[] = []
  const toolOutput = (m: RuntimeLlmMessage): Record<string, unknown> => ({
    type: 'function_call_output',
    call_id: m.tool_call_id ?? '',
    output: m.content ?? '',
  })
  let i = 0
  while (i < messages.length) {
    const m = messages[i]!
    i++
    if (m.role === 'tool') {
      input.push(toolOutput(m))
      continue
    }
    if (m.role !== 'assistant' || !m.tool_calls || m.tool_calls.length === 0) {
      input.push({ role: m.role, content: m.content ?? '' })
      continue
    }
    if (m.content) input.push({ role: 'assistant', content: m.content })
    const results: RuntimeLlmMessage[] = []
    while (i < messages.length && messages[i]!.role === 'tool') results.push(messages[i++]!)
    const claimed = new Set<number>()
    for (const tc of normalizeToolCalls(m.tool_calls)) {
      input.push({
        type: 'function_call',
        call_id: tc.id,
        name: tc.function.name,
        arguments: tc.function.arguments,
      })
      const at = results.findIndex((r, k) => !claimed.has(k) && r.tool_call_id === tc.id)
      if (at < 0) continue
      claimed.add(at)
      input.push(toolOutput(results[at]!))
    }
    results.forEach((r, k) => {
      if (!claimed.has(k)) input.push(toolOutput(r))
    })
  }
  return input
}

export function buildResponsesPayload(
  config: RuntimeLlmProfileConfig,
  req: RuntimeLlmRequest,
): Record<string, unknown> {
  const effort = req.reasoningEffort ?? config.reasoningEffort ?? 'medium'
  const input = buildResponsesInput(req.messages)
  const tools = (req.tools ?? []).map(t => ({
    type: 'function',
    name: t.function.name,
    description: t.function.description,
    parameters: t.function.parameters,
  }))
  return withParallelToolCalls('responses', {
    model: config.model,
    input,
    ...(req.maxOutputTokens !== undefined ? { max_output_tokens: req.maxOutputTokens } : {}),
    reasoning: { effort },
    ...(req.temperature !== undefined ? { temperature: req.temperature } : {}),
    ...(tools.length > 0 ? { tools, tool_choice: req.toolChoice ?? 'auto' } : {}),
  })
}
