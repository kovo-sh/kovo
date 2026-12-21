/**
 * The live binder's fresh-context span-claim check (`span-claim-check.ts`): ONE one-shot model call per would-be
 * `judged` verdict, on the attorney's own model pool (the run's configured scan model; Flash-only policy enforced by
 * `attorneyPoolOf`), with a system prompt + one user message and the single `report_span_check` tool. It sees none of
 * the attorney's conversation, case file or label. A reply without exactly one decodable `report_span_check` call is
 * `unverifiable` (the runner then abstains, fail closed).
 */
import type { SwarmLlmPort, SwarmLlmToolDef } from '../engine/coding-swarm/swarm-llm-types.ts'
import {
  decodeSpanClaimReport,
  SPAN_CLAIM_SYSTEM_PROMPT,
  SPAN_CLAIM_TOOL,
  SPAN_CLAIM_TOOL_NAME,
  spanClaimUserMessageOf,
  type SpanClaimCheck,
} from '../verify/policy-corroboration/span-claim-check.ts'

/** The pi-ai `Tool` shape the turn driver declares (`{ name, description, parameters }`). */
type SpanClaimPiTool = typeof SPAN_CLAIM_TOOL

const SPAN_CLAIM_TOOL_DEF: SwarmLlmToolDef = {
  type: 'function',
  function: {
    name: SPAN_CLAIM_TOOL.name,
    description: SPAN_CLAIM_TOOL.description,
    parameters: SPAN_CLAIM_TOOL.parameters,
  },
}

/**
 * The live `model` check over a per-call LLM port factory (`llmOf` builds the port with the turn driver declaring
 * exactly `[SPAN_CLAIM_TOOL]`, cancelled by the call's signal).
 */
export function liveSpanClaimCheckOf(
  llmOf: (tool: SpanClaimPiTool, signal: AbortSignal) => SwarmLlmPort,
): SpanClaimCheck {
  return {
    kind: 'model',
    verify: async (input, signal) => {
      const res = await llmOf(SPAN_CLAIM_TOOL, signal).complete({
        messages: [
          { role: 'system', content: SPAN_CLAIM_SYSTEM_PROMPT },
          { role: 'user', content: spanClaimUserMessageOf(input) },
        ],
        tools: [SPAN_CLAIM_TOOL_DEF],
        toolChoice: 'required',
        signal,
      })
      const calls = res.toolCalls.filter(c => c.function.name === SPAN_CLAIM_TOOL_NAME)
      const [call] = calls
      if (call === undefined || calls.length !== 1)
        return {
          kind: 'unverifiable',
          detail: `${calls.length} ${SPAN_CLAIM_TOOL_NAME} calls (finish ${res.finishReason ?? 'none'})`,
        }
      return decodeSpanClaimReport(call.function.arguments)
    },
  }
}
