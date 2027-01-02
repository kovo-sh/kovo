/**
 * The `submit_verdict` handling of ONE live review conversation: the structural decoder (`decodeSubmitVerdict`,
 * resubmission after every malformed call or uncited finding), and ONE resubmission each for a finding and for an `open`
 * verdict whose citations the host could not verify.
 *
 * A call is read as a verdict only when it is the ONLY tool call of its assistant turn. Beside any other call it was
 * written before that call's result existed (a source read or a second verdict), so it cannot rest on it: it is answered
 * with a tool result asking for a verdict on its own, and is never read.
 *
 * The same arguments sent again in the next verdict turn, with nothing read in between, and rejected word for word as
 * before are zero progress: the model neither read more nor changed anything, so the conversation ends `unfinished`.
 * Changed arguments that earn the same text are progress: a rejection names only the first fault, so a verdict with
 * several is often corrected in steps.
 *
 * A finding the host gate would settle `span_unverified` or `shipped_credential_unverified` is answered once with each
 * rejected `path:start-end`, the attestor's reason and, for an out-of-range span, the committed file's line count. The
 * conversation stays append-only, and the next valid verdict ends it unconditionally: `settleTier2Assessment` verifies it
 * again with the same attestor and stays the sole, unchanged fail-closed gate.
 */
import { isDeepStrictEqual } from 'node:util'
import {
  checkSubmitVerdictCall,
  type AttorneyBrief,
  type AttorneyInvocation,
  type SubmitVerdictCall,
} from './attorney-runner.ts'
import { presentedValueGapOf, surfacedConfidenceOf, type ReviewerReply } from './reviewer-reply.ts'
import {
  rejectedSpanText,
  verifyCitedSpans,
  type PinnedRepo,
  type SourceLiveness,
} from './span-attestor.ts'
import { decodeSubmitVerdict, SUBMIT_VERDICT_TOOL_NAME } from './submit-verdict.ts'

/** The run's pinned intake commit and liveness grammar: the same pair `runTier2JudgedPass` settles with. */
export interface CitationSource {
  readonly repo: PinnedRepo
  readonly liveness: SourceLiveness
}

/** One submission's answer; `unfinished`: it ends the conversation without a verdict (a rejected call repeated). */
type VerdictSubmission =
  | SubmitVerdictCall
  | { readonly kind: 'unfinished'; readonly invocation: AttorneyInvocation }

export interface VerdictSubmissions {
  /**
   * Check one raw `submit_verdict` call of a turn that made `turnToolCalls` tool calls in total: `accepted` and
   * `unfinished` end the conversation, `rejected` is its tool result.
   */
  readonly submit: (turnToolCalls: number, rawArguments: string) => VerdictSubmission
  /** One turn's tool calls are all answered; `explored`: a `bash` call, or a read of the omitted exchanges, was among them. */
  readonly turnEnded: (explored: boolean) => void
  /** What the conversation settles with when it ends without an accepted call. */
  readonly unfinished: () => AttorneyInvocation
}

/** One rejected call: what was sent, and the text it got back. */
interface Rejection {
  readonly args: unknown
  readonly toolResult: string
}

/** The arguments as compared between calls: key order and spacing never matter; undecodable JSON is its own text. */
function comparedArgumentsOf(rawArguments: string): unknown {
  try {
    return JSON.parse(rawArguments)
  } catch {
    return rawArguments // `checkSubmitVerdictCall` reports the syntax error to the model
  }
}

/** What the citations of a decoded verdict still owe, in words (`null`: nothing). It favors no level. */
function citationFaultOf(
  { gatedCredential }: AttorneyBrief,
  { repo, liveness }: CitationSource,
  reply: ReviewerReply,
): string | null {
  const { confidence, citations } = reply
  const surfaces = surfacedConfidenceOf(confidence) !== null
  if (!surfaces && confidence !== 'open') return null
  const checks = verifyCitedSpans(liveness, repo, citations)
  const rejected = checks.flatMap(c => (c.kind === 'rejected' ? [`  ${rejectedSpanText(c)}`] : []))
  if (!surfaces)
    return rejected.length < checks.length
      ? null
      : [
          'rejected (acquittal_uncited): no citation of yours resolves onto executable source at the intake commit:',
          ...rejected,
          'Cite the production lines (the rule, or the handler itself) that show why.',
        ].join('\n')
  if (rejected.length > 0)
    return [
      `rejected (span_unverified): ${rejected.length} of ${checks.length} cited spans did not resolve at the intake commit:`,
      ...rejected,
      'Re-read the cited files and correct or remove every such citation.',
    ].join('\n')
  const shipped = presentedValueGapOf(reply, checks, gatedCredential)
  return shipped === null
    ? null
    : [
        `rejected (shipped_credential_unverified): ${shipped}.`,
        'If production source commits the value as a literal, cite the line that holds it. If each deployment or operator sets ' +
          'the value, or only a test, a seed, a document or an example holds it, the guard accepted a credential by design. If the code compares it with no secret and takes it as who the ' +
          'caller is, state presentedValue claimed_identity and cite the lines that trust it.',
      ].join('\n')
}

const notSoleCall = (turnToolCalls: number): SubmitVerdictCall => ({
  kind: 'rejected',
  toolResult:
    `${SUBMIT_VERDICT_TOOL_NAME} rejected (not_sole_tool_call): this turn made ${turnToolCalls} tool calls, so the ` +
    `verdict was written before their results. Read them, then call ${SUBMIT_VERDICT_TOOL_NAME} as the only tool ` +
    'call of a turn.',
  invocation: { kind: 'no_verdict', detail: 'verdict_not_sole_tool_call' },
})

const UNCITED_FINDING =
  `${SUBMIT_VERDICT_TOOL_NAME} rejected (no_citation): high and medium cite the executable production lines they rest on, the ` +
  `handler first. Fix it and call ${SUBMIT_VERDICT_TOOL_NAME} again.`

export function createVerdictSubmissions(
  brief: AttorneyBrief,
  source: CitationSource,
): VerdictSubmissions {
  let lastRejected: AttorneyInvocation | null = null
  /** The kinds of verdict already asked once for citations that hold. */
  const asked = new Set<'finding' | 'open'>()
  /** The rejection this turn got, and the one an earlier turn got with no exploration since (`null`: none). */
  let turnRejection: Rejection | null = null
  let standingRejection: Rejection | null = null
  const unfinished = (): AttorneyInvocation =>
    lastRejected ?? { kind: 'no_verdict', detail: `ended_without_${SUBMIT_VERDICT_TOOL_NAME}` }
  const check = (turnToolCalls: number, rawArguments: string): SubmitVerdictCall => {
    if (turnToolCalls !== 1) return notSoleCall(turnToolCalls)
    const checked = checkSubmitVerdictCall(brief, rawArguments)
    const { invocation } = checked
    const rejected = (toolResult: string): SubmitVerdictCall => {
      lastRejected = invocation
      return { kind: 'rejected', toolResult, invocation }
    }
    if (checked.kind === 'rejected') return rejected(checked.toolResult)
    const decoded =
      invocation.kind === 'submitted' ? decodeSubmitVerdict(invocation.args, brief) : null
    if (decoded?.kind !== 'parsed') return checked
    const { reply } = decoded
    const kind = reply.confidence === 'open' ? 'open' : 'finding'
    if (surfacedConfidenceOf(reply.confidence) !== null && reply.citations.length === 0)
      return rejected(UNCITED_FINDING)
    const fault = asked.has(kind) ? null : citationFaultOf(brief, source, reply)
    if (fault === null) return checked
    asked.add(kind)
    return rejected(
      `${SUBMIT_VERDICT_TOOL_NAME} ${fault}\nCall ${SUBMIT_VERDICT_TOOL_NAME} again with the confidence the source ` +
        'supports. This is asked once: your next valid verdict is final.',
    )
  }
  return {
    submit: (turnToolCalls, rawArguments) => {
      const call = check(turnToolCalls, rawArguments)
      if (call.kind === 'accepted') return call
      const rejection: Rejection = {
        args: comparedArgumentsOf(rawArguments),
        toolResult: call.toolResult,
      }
      if (isDeepStrictEqual(rejection, standingRejection))
        return { kind: 'unfinished', invocation: unfinished() }
      turnRejection = rejection
      return call
    },
    turnEnded: explored => {
      if (explored) standingRejection = null
      else standingRejection = turnRejection ?? standingRejection
      turnRejection = null
    },
    unfinished,
  }
}
