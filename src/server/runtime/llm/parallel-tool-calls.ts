/**
 * Parallel tool calls: the one authoritative outbound policy shared by the production provider transport
 * (`makeFetch` in `provider.ts`) and the hosted runtime wire builders (`kovo-scan-runtime-llm-wire.ts`).
 *
 * Any tool-bearing request opts into `parallel_tool_calls: true`: the swarm loops dispatch the independent
 * calls of one turn concurrently and append their results in call-index order (`runToolCallBatch`).
 *
 * Protocol scope:
 *   - `chat-completions` / `responses`: top-level `parallel_tool_calls` boolean (OpenAI-compatible contract).
 *     Only added when `tools` is a NON-empty array (an empty `tools: []`, e.g. tool-history compat, is left
 *     alone because endpoints reject `parallel_tool_calls` without tools).
 *   - `messages` (Anthropic): no such field; parallel tool use is already the default and is only ever turned
 *     OFF via `tool_choice.disable_parallel_tool_use`, so the body is left untouched.
 *
 * Only a top-level request option is added (never message/tool content), so byte-stable prompt prefixes and
 * the outbound integrity guard (which compares SDK payload vs. scrubbed payload, before this runs) are unaffected.
 * An explicit caller-provided `parallel_tool_calls` value is respected.
 */
import { assertNever } from '../../run-status.ts'
import type { ProviderProtocol } from '../../../domain.ts'

export const PARALLEL_TOOL_CALLS_FIELD = 'parallel_tool_calls'

/** True when `protocol` carries parallel tool calls as the top-level `parallel_tool_calls` request option. */
export function acceptsParallelToolCallsField(protocol: ProviderProtocol): boolean {
  switch (protocol) {
    case 'chat-completions':
    case 'responses':
      return true
    case 'messages':
      return false
    default:
      return assertNever(protocol, 'Unknown provider protocol')
  }
}

/**
 * Return `payload` with `parallel_tool_calls: true` when the protocol accepts the field, the body carries a
 * non-empty `tools` array, and no explicit value is present; otherwise return the SAME object (identity
 * signals "unchanged" so callers can skip re-serialization).
 */
export function withParallelToolCalls<T extends Record<string, unknown>>(
  protocol: ProviderProtocol,
  payload: T,
): T {
  if (!acceptsParallelToolCallsField(protocol)) return payload
  if (!Array.isArray(payload.tools) || payload.tools.length === 0) return payload
  if (Object.hasOwn(payload, PARALLEL_TOOL_CALLS_FIELD)) return payload
  return { ...payload, [PARALLEL_TOOL_CALLS_FIELD]: true }
}
