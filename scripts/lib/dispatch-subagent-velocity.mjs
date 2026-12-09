/**
 * In-worker subagent telemetry for `scripts/dispatch-worker.mjs`: `createSubagentInvocationCounter()`
 * counts DISTINCT subagent invocations seen in Claude Code `stream-json` frames (root `Agent` / `Task`
 * tool_use ids ∪ subagent `parent_tool_use_id` roots). The preamble copy (subagent parallelism block +
 * Worker-Speed Rules) lives once in `scripts/lib/dispatch-velocity-preamble.mts`.
 */

/** Built-in tool names that launch a Claude Code subagent. */
export const SUBAGENT_TOOL_NAMES = Object.freeze(['Agent', 'Task'])

function contentBlocks(frame) {
  const content = frame?.message?.content
  return Array.isArray(content) ? content : []
}

/**
 * Stateful counter. `observe(frame)` accepts one parsed stream-json frame; `count()` returns the
 * number of distinct subagent invocations (0 when none). An `Agent` tool_use id and the
 * `parent_tool_use_id` its subagent frames carry are the same id, so they dedupe.
 */
export function createSubagentInvocationCounter() {
  const ids = new Set()
  function observe(frame) {
    if (!frame || typeof frame !== 'object') return
    const parent = frame.parent_tool_use_id
    if (typeof parent === 'string' && parent.length > 0) ids.add(parent)
    if (frame.type !== 'assistant') return
    for (const block of contentBlocks(frame)) {
      if (
        block?.type === 'tool_use' &&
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
