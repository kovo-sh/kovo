/**
 * Provider stream liveness decoder: does ONE parsed upstream SSE data frame carry substantive model output?
 *
 * `makeFetch` disarms the first-event (first-substantive-token) timer, (re)arms the idle timer and reports
 * `onStreamActivity` ONLY on a substantive frame, so a provider that answers `response.created` / `message_start` /
 * `ping` / empty keepalive deltas but never produces a token stalls into a typed `stall` failover instead of holding
 * the turn hostage. Pure wire-protocol decoding over the three supported shapes (Responses, Chat Completions,
 * Messages); SSE comment frames carry no data and never reach this decoder.
 */

/**
 * Responses-protocol terminal events (completion or typed failure: either ends the first-token wait) and
 * Messages-protocol events carrying output (deltas) or completion; `message_start` / `content_block_start` / `ping`
 * do not.
 */
function isOutputOrTerminalEventType(type: string): boolean {
  switch (type) {
    case 'response.completed':
    case 'response.incomplete':
    case 'response.failed':
    case 'error':
    case 'content_block_delta':
    case 'content_block_stop':
    case 'message_delta':
    case 'message_stop':
      return true
    default:
      return false
  }
}

const nonEmpty = (value: unknown): boolean => {
  if (typeof value === 'string') return value.length > 0
  if (Array.isArray(value)) return value.length > 0
  if (value && typeof value === 'object') return Object.keys(value).length > 0
  return typeof value === 'number' || typeof value === 'boolean'
}

/**
 * True when ONE parsed upstream SSE data frame is a provider error frame: a Responses / Messages `error` or
 * `response.failed` event, or a Chat Completions chunk (no `type` field) carrying a top-level `error` object (the
 * OpenRouter / vLLM in-stream error shape). The single decoder both the liveness check and `makeFetch`'s typed
 * failure recording read, so a frame that ends the first-token wait is never counted as a healthy turn.
 */
export function isStreamErrorFrame(data: Record<string, unknown> | '[DONE]'): boolean {
  if (data === '[DONE]') return false
  if (typeof data.type === 'string') return data.type === 'error' || data.type === 'response.failed'
  return data.error !== undefined && data.error !== null
}

/** Chat Completions chunk: a choice with a finish reason or any non-empty delta field beyond `role`. */
function chatChunkIsSubstantive(data: Record<string, unknown>): boolean {
  if (isStreamErrorFrame(data)) return true
  const choices = Array.isArray(data.choices) ? (data.choices as unknown[]) : []
  // A usage-only chunk (`choices: []`) closes a stream whose finish chunk already arrived.
  if (choices.length === 0) return data.usage !== undefined && data.usage !== null
  return choices.some(choice => {
    if (!choice || typeof choice !== 'object') return false
    const c = choice as { finish_reason?: unknown; delta?: unknown }
    if (c.finish_reason !== undefined && c.finish_reason !== null) return true
    if (!c.delta || typeof c.delta !== 'object') return false
    return Object.entries(c.delta as Record<string, unknown>).some(
      ([field, value]) => field !== 'role' && nonEmpty(value),
    )
  })
}

/** True when the frame carries a text / reasoning / tool-call delta, an output item, or the stream's completion. */
export function isSubstantiveStreamFrame(data: Record<string, unknown> | '[DONE]'): boolean {
  if (data === '[DONE]') return true
  const type = typeof data.type === 'string' ? data.type : null
  if (type === null) return chatChunkIsSubstantive(data)
  if (isOutputOrTerminalEventType(type)) return true
  if (type.endsWith('.delta')) return nonEmpty(data.delta)
  // `response.output_item.done` / `*.done` close a streamed part (some gateways emit only these, never deltas).
  return type.startsWith('response.') && type.endsWith('.done')
}
