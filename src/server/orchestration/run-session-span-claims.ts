/**
 * The live binder's fresh-context span-claim check (`span-claim-check.ts`): ONE one-shot model call per would-be
 * Tier 2 `judged` or Tier 3 `source_evidenced` verdict, on the reviewer's own model pool (the run's configured scan
 * model; Flash-only policy enforced by `attorneyPoolOf`), with a system prompt + one user message and the single
 * `report_span_check` tool. It sees none of the reviewer's conversation, case file or label. A reply without exactly one
 * decodable `report_span_check` call is `unverifiable` (the runner then abstains, fail closed).
 *
 * A reply that filed NO report, or a lone one whose arguments are no JSON object, settled nothing, so the same claims are
 * asked once more; the reply to a garbled report's retry is final. A lone report that says `consistent` and still lists
 * contradictions is answered once, in the same conversation, for the model to correct; the corrected call is final. Every
 * other filed report is final at once, a contradicted, schema-invalid or duplicated one included: re-asking those would
 * re-roll a verdict until it passes.
 * A claim is held only while its call is live: an identical overlapping claim is refused `unverifiable`, and a failed,
 * aborted or unsettled one releases its hold, so a later retry is served.
 */
import type { FactCheckWatch } from '../observability/post-loop-verdict-records.ts'
import type {
  SwarmLlmMessage,
  SwarmLlmPort,
  SwarmLlmResponse,
  SwarmLlmToolDef,
} from '../engine/coding-swarm/swarm-llm-types.ts'
import { historyToolArguments } from '../engine/assistant-parts-codec.ts'
import {
  decodeSpanClaimReport,
  isSelfContradictingReport,
  SELF_CONTRADICTING_REPORT_NUDGE,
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

/** The reply and the host's answer to each of its calls, as the conversation continues after a self-contradicting report. */
const correctionTurnOf = (reply: SwarmLlmResponse): readonly SwarmLlmMessage[] => [
  {
    ...{ role: 'assistant', content: reply.text, tool_calls: reply.toolCalls },
    ...(reply.reasoning ? { reasoning: reply.reasoning } : {}),
  },
  ...reply.toolCalls.map(({ id }): SwarmLlmMessage => ({
    ...{ role: 'tool', tool_call_id: id, content: SELF_CONTRADICTING_REPORT_NUDGE },
  })),
]

/** Whether the lone report's arguments are no JSON object (cut or malformed), so no verdict was read from them. */
const isGarbled = (reports: SwarmLlmResponse['toolCalls']): boolean => {
  const [report] = reports
  return (
    report !== undefined &&
    reports.length === 1 &&
    historyToolArguments(report.function.arguments).kind === 'malformed'
  )
}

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
    corrects: SwarmLlmResponse | null = null,
  ) => {
    // The timeline already holds the first prompt and its reply, so a correction records only the text it adds.
    const said = corrects === null ? user : SELF_CONTRADICTING_REPORT_NUDGE
    const res = await watch({ system, user: said }, () =>
      llmOf(SPAN_CLAIM_TOOL, signal).complete({
        messages: [
          { role: 'system', content: system },
          { role: 'user', content: user },
          ...(corrects === null ? [] : correctionTurnOf(corrects)),
        ],
        tools: [SPAN_CLAIM_TOOL_DEF],
        toolChoice: 'required',
        signal,
      }),
    )
    const reports = res.toolCalls.filter(c => c.function.name === SPAN_CLAIM_TOOL_NAME)
    return { reports, res }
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
      const garbled = isGarbled(reply.reports)
      if ((reply.reports.length === 0 || garbled) && !signal.aborted)
        reply = await ask(messages, signal, watch)
      const [filed] = reply.reports
      if (
        !garbled &&
        filed !== undefined &&
        reply.reports.length === 1 &&
        isSelfContradictingReport(filed.function.arguments) &&
        !signal.aborted
      )
        reply = await ask(messages, signal, watch, reply.res)
      const [report] = reply.reports
      if (report === undefined || reply.reports.length !== 1)
        return {
          kind: 'unverifiable',
          detail:
            `${reply.reports.length} ${SPAN_CLAIM_TOOL_NAME} calls ` +
            `(finish ${reply.res.finishReason ?? 'none'})`,
        }
      return decodeSpanClaimReport(report.function.arguments)
    } finally {
      live.delete(claim)
    }
  }
  return { verify: (input, signal, watch) => orWallEnd(() => check(input, signal, watch)) }
}
