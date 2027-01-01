/**
 * `llm` with a scripted sub-worker's closing prose handed over as a session ends: by `end_task`, whose summary it is. The
 * Root's replies, a cut reply and every tool call stay as scripted.
 */
import { END_TASK_TOOL } from '../../src/server/engine/coding-swarm/tool-surface.ts'
import type { SwarmLlmPort } from '../../src/server/engine/coding-swarm/worker-loop.ts'

const { name } = END_TASK_TOOL.function

export function endsByTask(llm: SwarmLlmPort): SwarmLlmPort {
  let ended = 0
  const complete: SwarmLlmPort['complete'] = async req => {
    const res = await llm.complete(req)
    const child = req.tools?.some(t => t.function.name === name) ?? false
    if (!child || res.toolCalls.length > 0 || res.finishReason !== 'stop' || res.text === '')
      return res
    const call = { name, arguments: JSON.stringify({ summary: res.text }) }
    return {
      ...{ ...res, text: '', finishReason: 'tool_calls' },
      toolCalls: [{ id: `end-${++ended}`, type: 'function', function: call }],
    }
  }
  return { ...llm, complete }
}
