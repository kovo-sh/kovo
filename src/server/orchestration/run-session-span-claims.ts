/**
 * The live binder's fresh-context span-claim check (`span-claim-check.ts`): ONE one-shot model call per would-be
 * Tier 2 `judged` or Tier 3 `source_evidenced` verdict, on the reviewer's own model pool (the run's configured scan
 * model; Flash-only policy enforced by `attorneyPoolOf`), with a system prompt + one user message and the single
 * `report_span_check` tool. It sees none of the reviewer's conversation, case file or label. A reply without exactly one
 * decodable `report_span_check` call is `unverifiable` (the runner then abstains, fail closed).
 *
 * A reply that filed NO report settled nothing, so the same claims are asked once more. Every filed report is final,
 * a contradicted, undecodable or duplicated one included: re-asking those would re-roll a verdict until it passes.
 * A claim is held only while its call is live: an identical overlapping claim is refused `unverifiable`, and a failed,
 * aborted or unsettled one releases its hold, so a later retry is served.
 */
import type { FactCheckWatch } from '../observability/post-loop-verdict-records.ts'
import type { SwarmLlmPort, SwarmLlmToolDef } from '../engine/coding-swarm/swarm-llm-types.ts'
import {
  decodeSpanClaimReport,
  SPAN_CLAIM_TOOL,
  SPAN_CLAIM_TOOL_NAME,
  spanClaimSystemPromptOf,
  spanClaimUserMessageOf,
  type SpanClaimCheckEnd,
  type SpanClaimCheckInput,
  type SpanClaimFinding,
} from '../verify/policy-corroboration/span-claim-check.ts'
import { orWallEnd } from './review-failure.ts'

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

/** One check call's whole input: a system prompt and one user message (fresh context, no conversation). */
export interface SpanClaimMessages {
  readonly system: string
  readonly user: string
}

/** The check's messages over the attorney's argued facts. */
export const judgedSpanClaimMessagesOf = (input: SpanClaimCheckInput): SpanClaimMessages => ({
  system: spanClaimSystemPromptOf(input.review, input.scope),
  user: spanClaimUserMessageOf(input),
})

/**
 * The live check over a per-call LLM port factory (`llmOf` builds the port with the turn driver declaring
 * exactly `[SPAN_CLAIM_TOOL]`, cancelled by the call's signal). `messagesOf` states the claims.
 */
export function liveSpanClaimCheckOf<Input>(
  llmOf: (tool: SpanClaimPiTool, signal: AbortSignal) => SwarmLlmPort,
  messagesOf: (input: Input) => SpanClaimMessages,
): {
  readonly verify: (
    input: Input,
    signal: AbortSignal,
    watch: FactCheckWatch,
  ) => Promise<SpanClaimCheckEnd>
} {
  const live = new Set<string>()
  const ask = async (
    { system, user }: SpanClaimMessages,
    signal: AbortSignal,
    watch: FactCheckWatch,
  ) => {
    const res = await watch({ system, user }, () =>
      llmOf(SPAN_CLAIM_TOOL, signal).complete({
        messages: [
          { role: 'system', content: system },
          { role: 'user', content: user },
        ],
        tools: [SPAN_CLAIM_TOOL_DEF],
        toolChoice: 'required',
        signal,
      }),
    )
    const reports = res.toolCalls.filter(c => c.function.name === SPAN_CLAIM_TOOL_NAME)
    return { reports, finishReason: res.finishReason }
  }
  const check = async (
    input: Input,
    signal: AbortSignal,
    watch: FactCheckWatch,
  ): Promise<SpanClaimFinding> => {
    const messages = messagesOf(input)
    const claim = JSON.stringify([messages.system, messages.user])
    if (live.has(claim))
      return { kind: 'unverifiable', detail: 'an identical span claim is already being checked' }
    live.add(claim)
    try {
      let reply = await ask(messages, signal, watch)
      if (reply.reports.length === 0 && !signal.aborted) reply = await ask(messages, signal, watch)
      const [report] = reply.reports
      if (report === undefined || reply.reports.length !== 1)
        return {
          kind: 'unverifiable',
          detail:
            `${reply.reports.length} ${SPAN_CLAIM_TOOL_NAME} calls ` +
            `(finish ${reply.finishReason ?? 'none'})`,
        }
      return decodeSpanClaimReport(report.function.arguments)
    } finally {
      live.delete(claim)
    }
  }
  return { verify: (input, signal, watch) => orWallEnd(() => check(input, signal, watch)) }
}
