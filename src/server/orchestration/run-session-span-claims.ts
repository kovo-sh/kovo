/**
 * The live binder's fresh-context span-claim check (`span-claim-check.ts`): ONE one-shot model call per would-be
 * Tier 2 `judged` or Tier 3 `source_evidenced` verdict, on the reviewer's own model pool (the run's configured scan
 * model; Flash-only policy enforced by `attorneyPoolOf`), with a system prompt + one user message and the single
 * `report_span_check` tool. It sees none of the reviewer's conversation, case file or label.
 *
 * A reply no single report can be read from (`decode_failed`) settled nothing, so the same claims are asked once more in a
 * fresh context, and that reply is final. Every report that could be read is final at once: asking again would re-roll a
 * verdict until it passes.
 * A claim is held only while its call is live: an identical overlapping claim is refused `decode_failed`, and a failed,
 * aborted or unsettled one releases its hold, so a later retry is served.
 */
import { assertNever } from '../../shared/run-status.ts'
import type { FactCheckWatch } from '../observability/post-loop-verdict-records.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
  SwarmLlmToolDef,
} from '../engine/coding-swarm/swarm-llm-types.ts'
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

type FiledReports = SwarmLlmResponse['toolCalls']

/**
 * What one reply reported. Several reports in one reply are no single report, but the gravest finding among them stands: a
 * contradiction filed beside another call is never re-asked.
 */
function findingOf(reports: FiledReports, finishReason: string | null): SpanClaimFinding {
  const findings = reports.map(report => decodeSpanClaimReport(report.function.arguments))
  const [only] = findings
  if (only !== undefined && findings.length === 1) return only
  return (
    findings.find(f => f.kind === 'contradicted') ??
    findings.find(f => f.kind === 'self_inconsistent') ??
    findings.find(f => f.kind === 'not_established') ?? {
      kind: 'decode_failed',
      detail: `${reports.length} ${SPAN_CLAIM_TOOL_NAME} calls (finish ${finishReason ?? 'none'})`,
    }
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
  ): Promise<SpanClaimFinding> => {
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
    return findingOf(reports, res.finishReason)
  }
  const check = async (
    input: Input,
    signal: AbortSignal,
    watch: FactCheckWatch,
  ): Promise<SpanClaimFinding> => {
    const messages = messagesOf(input)
    const claim = JSON.stringify([messages.system, messages.user])
    if (live.has(claim))
      return { kind: 'decode_failed', detail: 'an identical span claim is already being checked' }
    live.add(claim)
    try {
      const first = await ask(messages, signal, watch)
      switch (first.kind) {
        case 'consistent':
        case 'contradicted':
        case 'self_inconsistent':
        case 'not_established':
          return first
        case 'decode_failed':
          return signal.aborted ? first : await ask(messages, signal, watch)
        default:
          return assertNever(first, 'SpanClaimFinding')
      }
    } finally {
      live.delete(claim)
    }
  }
  return { verify: (input, signal, watch) => orWallEnd(() => check(input, signal, watch)) }
}
