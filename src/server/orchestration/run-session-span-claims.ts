/**
 * The live binder's fresh-context span-claim check (`span-claim-check.ts`): ONE one-shot model call per would-be
 * Tier 2 `judged` or Tier 3 `source_evidenced` verdict, on the reviewer's own model pool (the run's configured scan
 * model; Flash-only policy enforced by `attorneyPoolOf`), with a system prompt + one user message and the single
 * `report_span_check` tool. It sees none of the reviewer's conversation, case file or label.
 *
 * A reply no single report can be read from, or whose contradiction quotes neither the cited lines nor the probe
 * (`decode_failed`), settled nothing, so the same claims are asked again in a
 * fresh context, with `REPORT_FORMAT_REMINDER` after them, until `SWARM_EMPTY_RESPONSE_RETRIES` re-asks are spent. Every
 * other report is final at once: asking again would re-roll a verdict until it passes.
 *
 * A reply cut at the provider's output ceiling (`length`) spent its room on reading, so the same prompt would overflow
 * again: it is re-asked once, with the compact projection of the probe. A second cut ends the check `decode_failed`.
 * A claim is held only while its call is live: an identical overlapping claim is refused `decode_failed`, and a failed,
 * aborted or unsettled one releases its hold, so a later retry is served.
 */
import { assertNever } from '../../shared/run-status.ts'
import { SWARM_EMPTY_RESPONSE_RETRIES } from '../core/budgets/run-safety-budgets-swarm.ts'
import type { FactCheckWatch } from '../observability/post-loop-verdict-records.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
  SwarmLlmToolDef,
} from '../engine/coding-swarm/swarm-llm-types.ts'
import {
  decodeSpanClaimReport,
  SPAN_CLAIM_SYSTEM_PROMPT,
  SPAN_CLAIM_TOOL,
  SPAN_CLAIM_TOOL_NAME,
  spanClaimPromptOf,
  type SpanClaimCheckEnd,
  type SpanClaimCheckInput,
  type SpanClaimFinding,
} from '../verify/policy-corroboration/span-claim-check.ts'
import {
  QUOTE_SOURCE_RULE,
  quotableTextsOf,
} from '../verify/policy-corroboration/span-claim-quotes.ts'
import type { ProbeProjection } from '../verify/policy-corroboration/span-claim-probe-fit.ts'
import { orLimitEnd } from './review-failure.ts'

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
  /** The evidence texts a reported contradiction must quote (`quotableTextsOf`): read by the host, never sent. */
  readonly quotable: () => readonly string[]
}

/** States the claims of `input`, with as much of each recorded body as `projection` shows. */
export type SpanClaimMessagesOf<Input> = (
  input: Input,
  projection: ProbeProjection,
) => SpanClaimMessages

/** The check's messages over the attorney's argued facts. */
export const judgedSpanClaimMessagesOf: SpanClaimMessagesOf<SpanClaimCheckInput> = (
  input,
  projection,
) => {
  const { user, probeJson } = spanClaimPromptOf(input, projection)
  return {
    system: SPAN_CLAIM_SYSTEM_PROMPT,
    user,
    quotable: () => quotableTextsOf(input.citedSpans, probeJson),
  }
}

/** Ends a re-asked check's user message. It states the reply's form alone, so it favors no verdict. */
const REPORT_FORMAT_REMINDER = `\
REPLY FORMAT: reply with exactly one ${SPAN_CLAIM_TOOL_NAME} tool call and no other text. Its arguments are one complete
JSON object that matches the tool's schema, with no other keys. In it, ${QUOTE_SOURCE_RULE}.`

const remindedOf = ({ user, ...rest }: SpanClaimMessages): SpanClaimMessages => ({
  ...rest,
  user: `${user}\n\n${REPORT_FORMAT_REMINDER}`,
})

/** Ends the message of a check whose output ran out. It asks for a shorter answer alone, so it favors no verdict. */
const OUTPUT_LIMIT_REMINDER = `\
OUTPUT LIMIT: an earlier reply to this request ran out of output before its report was complete. Check each claim once and
reply with exactly one ${SPAN_CLAIM_TOOL_NAME} tool call.`

const shortenedOf = ({ user, ...rest }: SpanClaimMessages): SpanClaimMessages => ({
  ...rest,
  user: `${user}\n\n${OUTPUT_LIMIT_REMINDER}`,
})

/** What one reply came to: a finding, or an answer the provider cut before it settled one. */
type Reply = SpanClaimFinding | { readonly kind: 'output_exhausted'; readonly detail: string }

/**
 * A finding of a cut reply stands only when it withholds: it names its evidence or its open claims. A cut `consistent` may
 * have lost what would have followed it.
 */
function cutReplyOf(finding: SpanClaimFinding): Reply {
  switch (finding.kind) {
    case 'contradicted':
    case 'not_established':
      return finding
    case 'consistent':
      return { kind: 'output_exhausted', detail: 'output_exhausted: consistent (finish length)' }
    case 'decode_failed':
      return { kind: 'output_exhausted', detail: `output_exhausted: ${finding.detail}` }
    default:
      return assertNever(finding, 'SpanClaimFinding')
  }
}

const settledOf = (reply: Reply): SpanClaimFinding =>
  reply.kind === 'output_exhausted' ? { kind: 'decode_failed', detail: reply.detail } : reply

type FiledReports = SwarmLlmResponse['toolCalls']

/**
 * What one reply reported. Several reports in one reply are no single report, but the gravest finding among them stands: a
 * contradiction filed beside another call is never re-asked.
 */
function findingOf(
  reports: FiledReports,
  finishReason: string | null,
  quotable: () => readonly string[],
): SpanClaimFinding {
  const findings = reports.map(r => decodeSpanClaimReport(r.function.arguments, quotable))
  const [only] = findings
  if (only !== undefined && findings.length === 1) return only
  return (
    findings.find(f => f.kind === 'contradicted') ??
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
  messagesOf: SpanClaimMessagesOf<Input>,
): {
  readonly verify: (
    input: Input,
    signal: AbortSignal,
    watch: FactCheckWatch,
  ) => Promise<SpanClaimCheckEnd>
} {
  const live = new Set<string>()
  const ask = async (
    { system, user, quotable }: SpanClaimMessages,
    signal: AbortSignal,
    watch: FactCheckWatch,
  ): Promise<Reply> => {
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
    const finding = findingOf(reports, res.finishReason, quotable)
    return res.finishReason === 'length' ? cutReplyOf(finding) : finding
  }
  const check = async (
    input: Input,
    signal: AbortSignal,
    watch: FactCheckWatch,
  ): Promise<SpanClaimFinding> => {
    let messages = messagesOf(input, 'standard')
    let projection: ProbeProjection = 'standard'
    const claim = JSON.stringify([messages.system, messages.user])
    if (live.has(claim))
      return { kind: 'decode_failed', detail: 'an identical span claim is already being checked' }
    live.add(claim)
    try {
      let reply = await ask(messages, signal, watch)
      for (let retry = 0; retry < SWARM_EMPTY_RESPONSE_RETRIES; retry += 1) {
        switch (reply.kind) {
          case 'consistent':
          case 'contradicted':
          case 'not_established':
            return reply
          case 'decode_failed':
            if (signal.aborted) return reply
            reply = await ask(remindedOf(messages), signal, watch)
            break
          case 'output_exhausted':
            if (signal.aborted || projection === 'compact') return settledOf(reply)
            projection = 'compact'
            messages = shortenedOf(messagesOf(input, projection))
            reply = await ask(messages, signal, watch)
            break
          default:
            return assertNever(reply, 'Reply')
        }
      }
      return settledOf(reply)
    } finally {
      live.delete(claim)
    }
  }
  return { verify: (input, signal, watch) => orLimitEnd(() => check(input, signal, watch)) }
}
