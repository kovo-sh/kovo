/**
 * The live binder's fresh-context span-claim check (`span-claim-check.ts`): one short model conversation per would-be
 * Tier 2 `judged` verdict, on the reviewer's own model pool (the run's configured scan
 * model; Flash-only policy enforced by `attorneyPoolOf`), with a system prompt + one user message and the
 * `report_span_check` tool. It sees none of the reviewer's conversation, case file or label.
 *
 * Most checks report in their first reply. One whose claim turns on an omitted body or an adjacent line may read it first
 * (`fact-check-tools.ts`): the conversation only grows, and no count of reads is set. It ends on the report, on a limit of
 * the pass, or when the same read is asked twice: the check is then told to report, and a reply that does not is
 * `decode_failed`. A `consistent` filed beside a read did not see its result, so it is not taken.
 *
 * An acquittal that claims a policy disclaimer is asked its own question the same way (`policy-disclaimer-check.ts`), and
 * so is one of an observed increase in access, from the cited lines alone (`privilege-ceiling-check.ts`).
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
import { createHash } from 'node:crypto'
import { SPAN_CLAIM_REQUEST_MAX_BYTES } from '../core/budgets/run-safety-budgets-llm.ts'
import { SWARM_EMPTY_RESPONSE_RETRIES } from '../core/budgets/run-safety-budgets-swarm.ts'
import type {
  FactCheckReadRecord,
  FactCheckWatch,
} from '../observability/post-loop-verdict-records.ts'
import type {
  SwarmLlmMessage,
  SwarmLlmPort,
  SwarmLlmResponse,
  SwarmLlmToolCall,
  SwarmLlmToolDef,
} from '../engine/coding-swarm/swarm-llm-types.ts'
import {
  decodeFactCheckRead,
  executeFactCheckTool,
  factCheckReadText,
  isFactCheckRead,
  type FactCheckToolContext,
} from '../verify/policy-corroboration/fact-check-tools.ts'
import {
  decodePolicyDisclaimerReport,
  POLICY_DISCLAIMER_SYSTEM_PROMPT,
  POLICY_DISCLAIMER_TOOLS,
  policyDisclaimerPromptOf,
} from '../verify/policy-corroboration/policy-disclaimer-check.ts'
import {
  decodePrivilegeCeilingReport,
  PRIVILEGE_CEILING_SYSTEM_PROMPT,
  PRIVILEGE_CEILING_TOOLS,
  privilegeCeilingPromptOf,
} from '../verify/policy-corroboration/privilege-ceiling-check.ts'
import {
  decodeConvictionReport,
  owedQuotesOf,
  SPAN_CLAIM_SYSTEM_PROMPT,
  SPAN_CLAIM_TOOL_NAME,
  spanClaimPromptOf,
  spanClaimToolsOf,
  type SpanClaimCheckEnd,
  type SpanClaimCheckInput,
  type SpanClaimFinding,
  type SpanClaimTools,
  type decodeSpanClaimReport,
} from '../verify/policy-corroboration/span-claim-check.ts'
import {
  QUOTE_SOURCE_RULE,
  quotableTextsOf,
} from '../verify/policy-corroboration/span-claim-quotes.ts'
import {
  requestBytesOf,
  type ProbeProjection,
} from '../verify/policy-corroboration/span-claim-probe-fit.ts'
import { orLimitEnd } from './review-failure.ts'

/** The pi-ai `Tool` shapes the turn driver declares (`{ name, description, parameters }`). */
type SpanClaimPiTools = SpanClaimTools[number][]

const toolDefsOf = (tools: SpanClaimTools): readonly SwarmLlmToolDef[] =>
  tools.map(({ name, description, parameters }) => ({
    type: 'function',
    function: { name, description, parameters },
  }))

/** What one check starts from: a system prompt and one user message (fresh context). */
export interface SpanClaimMessages {
  readonly system: string
  readonly user: string
  /** What the check may call (`spanClaimToolsOf`). */
  readonly tools: SpanClaimTools
  /** The evidence texts a reported contradiction must quote (`quotableTextsOf`): read by the host, never sent. */
  readonly quotable: () => readonly string[]
  /** How one report's raw arguments are read against the evidence texts it may quote. */
  readonly decode: typeof decodeSpanClaimReport
}

/** States the claims of `input`, with as much of each recorded body as `projection` shows. */
export type SpanClaimMessagesOf<Input> = (
  input: Input,
  projection: ProbeProjection,
) => SpanClaimMessages

/** The check's messages over the attorney's argued facts, or over the policy text or ceiling its acquittal rests on. */
export const judgedSpanClaimMessagesOf: SpanClaimMessagesOf<SpanClaimCheckInput> = (
  input,
  projection,
) => {
  switch (input.kind) {
    case 'conviction': {
      const { user, probeJson } = spanClaimPromptOf(input, projection)
      return {
        system: SPAN_CLAIM_SYSTEM_PROMPT,
        user,
        tools: spanClaimToolsOf(input.effectDataClass, input.citedDefectClass, owedQuotesOf(input)),
        quotable: () => quotableTextsOf(input.citedSpans, probeJson),
        decode: decodeConvictionReport(input),
      }
    }
    case 'policy_disclaimer_acquittal': {
      const { citedSpans, policySpans } = input
      const { user, probeJson } = policyDisclaimerPromptOf(input, projection)
      return {
        system: POLICY_DISCLAIMER_SYSTEM_PROMPT,
        user,
        tools: POLICY_DISCLAIMER_TOOLS,
        quotable: () => [
          ...policySpans.map(s => s.text),
          ...quotableTextsOf(citedSpans, probeJson),
        ],
        decode: (raw, quotable) => decodePolicyDisclaimerReport(raw, quotable, policySpans),
      }
    }
    case 'privilege_ceiling_acquittal': {
      const { citedSpans } = input
      return {
        system: PRIVILEGE_CEILING_SYSTEM_PROMPT,
        user: privilegeCeilingPromptOf(input),
        tools: PRIVILEGE_CEILING_TOOLS,
        quotable: () => citedSpans.map(s => s.text),
        decode: (raw, quotable) => decodePrivilegeCeilingReport(raw, quotable, citedSpans),
      }
    }
    default:
      return assertNever(input, 'SpanClaimCheckInput')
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
  decode: SpanClaimMessages['decode'],
): SpanClaimFinding {
  const findings = reports.map(r => decode(r.function.arguments, quotable))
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

/** Whether a finding names evidence or an open claim: it stands, whatever was still to be read. */
const withholds = ({ kind }: SpanClaimFinding): boolean =>
  kind === 'contradicted' || kind === 'not_established'

/** What a `consistent` filed beside a read comes to once no turn is left to serve that read. */
const UNREAD_CONSISTENT: SpanClaimFinding = {
  kind: 'decode_failed',
  detail: 'consistent report filed beside unread tool call after mustReport',
}

/** One conversation's id: its opening, so that no other claim shares its provider session or frozen prefix. */
const conversationIdOf = ({ system, user }: SpanClaimMessages): string =>
  `span-check.${createHash('sha256')
    .update(JSON.stringify([system, user]))
    .digest('hex')}`

const bytesOf = (value: unknown): number => Buffer.byteLength(JSON.stringify(value))

const REPORT_NOW = `call ${SPAN_CLAIM_TOOL_NAME} now with the evidence you have.`
const REPEATED_READ = `You already made this exact read, and its result stands above: ${REPORT_NOW}`
const EARLY_REPORT = `Not taken: this reply also asked to read. Read the results, then call ${SPAN_CLAIM_TOOL_NAME} again.`

/** The reads of one conversation, which already takes `openingBytes`. */
function openReads(context: FactCheckToolContext, openingBytes: number) {
  const seen = new Set<string>()
  const records: FactCheckReadRecord[] = []
  const texts: string[] = []
  let bytes = openingBytes
  let mustReport = false
  /** One read's result. One the request has no room for is refused with its size, never cut. */
  const read = ({ name, arguments: raw }: SwarmLlmToolCall['function']): string => {
    const decoded = decodeFactCheckRead(name, raw)
    const key = decoded.kind === 'read' ? JSON.stringify(decoded.call) : `${name} ${raw}`
    const record = (ok: boolean, result: string): string => {
      records.push({ name, arguments: raw, ok, result })
      return result
    }
    if (seen.has(key)) {
      mustReport = true
      return record(false, REPEATED_READ)
    }
    seen.add(key)
    if (decoded.kind === 'malformed') return record(false, `${name} read nothing: ${decoded.error}`)
    const served = executeFactCheckTool(decoded.call, context)
    const shown = factCheckReadText(decoded.call, served)
    const left = SPAN_CLAIM_REQUEST_MAX_BYTES - bytes
    if (requestBytesOf(shown) > left)
      return record(
        false,
        `${name} read nothing: the result takes ${requestBytesOf(shown)} bytes and ${Math.max(0, left)} are left. ` +
          `Read less, or ${REPORT_NOW}`,
      )
    if (served.ok) texts.push(served.text)
    return record(served.ok, shown)
  }
  const resultOf = ({ function: called }: SwarmLlmToolCall): string => {
    if (called.name === SPAN_CLAIM_TOOL_NAME) return EARLY_REPORT
    return isFactCheckRead(called.name) ? read(called) : `unknown tool ${called.name}`
  }
  return {
    records: records as readonly FactCheckReadRecord[],
    /** What the reads returned: a contradiction may quote it. */
    texts: texts as readonly string[],
    /** The next reply is the last one: a read was repeated. */
    get mustReport(): boolean {
      return mustReport
    },
    /** What a reply that asked to read adds to the conversation: the reply itself and one result per call. */
    answered: (res: SwarmLlmResponse): readonly SwarmLlmMessage[] => {
      const reply: SwarmLlmMessage = {
        role: 'assistant',
        content: res.text,
        tool_calls: res.toolCalls,
        ...(res.reasoning ? { reasoning: res.reasoning } : {}),
      }
      bytes += bytesOf(reply)
      const results = res.toolCalls.map((call): SwarmLlmMessage => {
        const content = resultOf(call)
        bytes += requestBytesOf(content)
        return { role: 'tool', tool_call_id: call.id, content }
      })
      return [reply, ...results]
    },
  }
}

/**
 * The live check over a per-call LLM port factory (`llmOf` builds the port with the turn driver declaring
 * exactly the tools of the messages, cancelled by the call's signal). `messagesOf` states the claims, and `contextOf` names what the
 * check's reads are served from.
 */
export function liveSpanClaimCheckOf<Input>(
  llmOf: (tools: SpanClaimPiTools, signal: AbortSignal) => SwarmLlmPort,
  messagesOf: SpanClaimMessagesOf<Input>,
  contextOf: (input: Input) => FactCheckToolContext,
): {
  readonly verify: (
    input: Input,
    signal: AbortSignal,
    watch: FactCheckWatch,
  ) => Promise<SpanClaimCheckEnd>
} {
  const live = new Set<string>()
  const ask = async (
    opening: SpanClaimMessages,
    context: FactCheckToolContext,
    signal: AbortSignal,
    watch: FactCheckWatch,
  ): Promise<Reply> => {
    const { system, user } = opening
    const llm = llmOf([...opening.tools], signal)
    const tools = toolDefsOf(opening.tools)
    const id = conversationIdOf(opening)
    const messages: SwarmLlmMessage[] = [
      { role: 'system', content: system },
      { role: 'user', content: user },
    ]
    const reads = openReads(context, bytesOf([messages, tools]))
    const quotable = (): readonly string[] => [...opening.quotable(), ...reads.texts]
    for (let turn = 0; ; turn += 1) {
      const [first, ...later] = reads.records
      const res = await watch(
        { system, user, ...(first === undefined ? {} : { reads: [first, ...later] }) },
        () =>
          llm.complete({
            messages: [...messages],
            tools,
            toolChoice: 'required',
            conversation: { id, turn },
            signal,
          }),
      )
      const reports = res.toolCalls.filter(c => c.function.name === SPAN_CLAIM_TOOL_NAME)
      const finding = findingOf(reports, res.finishReason, quotable, opening.decode)
      if (res.finishReason === 'length') return cutReplyOf(finding)
      const isReading = res.toolCalls.some(c => isFactCheckRead(c.function.name))
      if (!isReading || withholds(finding)) return finding
      if (reads.mustReport) return finding.kind === 'consistent' ? UNREAD_CONSISTENT : finding
      messages.push(...reads.answered(res))
    }
  }
  const check = async (
    input: Input,
    signal: AbortSignal,
    watch: FactCheckWatch,
  ): Promise<SpanClaimFinding> => {
    const context = contextOf(input)
    let messages = messagesOf(input, 'standard')
    let projection: ProbeProjection = 'standard'
    const claim = JSON.stringify([messages.system, messages.user])
    if (live.has(claim))
      return { kind: 'decode_failed', detail: 'an identical span claim is already being checked' }
    live.add(claim)
    try {
      let reply = await ask(messages, context, signal, watch)
      for (let retry = 0; retry < SWARM_EMPTY_RESPONSE_RETRIES; retry += 1) {
        switch (reply.kind) {
          case 'consistent':
          case 'contradicted':
          case 'not_established':
            return reply
          case 'decode_failed':
            if (signal.aborted) return reply
            reply = await ask(remindedOf(messages), context, signal, watch)
            break
          case 'output_exhausted':
            if (signal.aborted || projection === 'compact') return settledOf(reply)
            projection = 'compact'
            messages = shortenedOf(messagesOf(input, projection))
            reply = await ask(messages, context, signal, watch)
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
