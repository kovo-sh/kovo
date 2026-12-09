/**
 * In-worker subagent telemetry for `scripts/dispatch-worker.mjs`: `createSubagentInvocationCounter()`
 * counts DISTINCT subagent invocations seen in Claude Code `stream-json` frames (root `Agent` / `Task`
 * tool_use ids ∪ subagent `parent_tool_use_id` roots). The preamble copy (subagent parallelism block +
 * Worker-Speed Rules) lives once in `scripts/lib/dispatch-velocity-preamble.mts`.
 */

/** Built-in tool names that launch a Claude Code subagent. */
export const SUBAGENT_TOOL_NAMES: readonly string[] = Object.freeze(['Agent', 'Task'])

/** Stateful distinct-invocation counter over parsed stream-json frames. */
interface SubagentInvocationCounter {
  observe(frame: unknown): void
  count(): number
}

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object'

function contentBlocks(frame: Record<string, unknown>): unknown[] {
  const message = frame.message
  const content = isRecord(message) ? message.content : undefined
  return Array.isArray(content) ? content : []
}

/**
 * Stateful counter. `observe(frame)` accepts one parsed stream-json frame; `count()` returns the
 * number of distinct subagent invocations (0 when none). An `Agent` tool_use id and the
 * `parent_tool_use_id` its subagent frames carry are the same id, so they dedupe.
 */
export function createSubagentInvocationCounter(): SubagentInvocationCounter {
  const ids = new Set<string>()
  function observe(frame: unknown): void {
    if (!isRecord(frame)) return
    const parent = frame.parent_tool_use_id
    if (typeof parent === 'string' && parent.length > 0) ids.add(parent)
    if (frame.type !== 'assistant') return
    for (const block of contentBlocks(frame)) {
      if (
        isRecord(block) &&
        block.type === 'tool_use' &&
        typeof block.name === 'string' &&
        SUBAGENT_TOOL_NAMES.includes(block.name) &&
        typeof block.id === 'string' &&
        block.id
      ) {
        ids.add(block.id)
      }
    }
  }
  return { observe, count: () => ids.size }
}
