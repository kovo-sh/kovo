/**
 * The `submit_verdict` handling of ONE live Defense-Attorney conversation: the structural decoder
 * (`checkSubmitVerdictCall`, resubmission after every malformed call), a sticky self-contradiction, and exactly ONE
 * span-verification resubmission.
 *
 * A conviction that contradicts its own structured fact (`selfContradictionOf`, e.g. `checked_and_held`) admits the
 * access is open. The admission stands: the call is rejected once, and any later conviction, or a second contradiction,
 * ends the conversation without a verdict (it abstains). Only an acquittal or `INSUFFICIENT_EVIDENCE` may follow, so the
 * fact can never be flipped until the same conviction passes.
 *
 * A structurally valid verdict that the host gate would settle `abstain.span_unverified` (every other condition met,
 * one or more cited spans fail to resolve at the pinned intake commit) is answered once with a tool result naming each
 * rejected `path:start-end`, the attestor's reason and, for an out-of-range span, the committed file's line count. The
 * conversation stays append-only (the prefix the model already saw is never rewritten). The next valid verdict ends
 * the conversation unconditionally: `judge` re-verifies it with the same attestor and `settleTier2Assessment` stays the
 * sole, unchanged fail-closed gate (a resubmission that still cites an unverifiable span abstains).
 */
import { assertNever } from '../../../shared/run-status.ts'
import {
  checkSubmitVerdictCall,
  type AttorneyBrief,
  type AttorneyInvocation,
  type SubmitVerdictCall,
} from './attorney-runner.ts'
import {
  verifyCitedSpans,
  type PinnedRepo,
  type SourceLiveness,
  type SpanVerification,
} from './span-attestor.ts'
import {
  decodeSubmitVerdict,
  selfContradictionOf,
  SUBMIT_VERDICT_TOOL_NAME,
} from './submit-verdict.ts'
import { settleTier2Assessment } from './verdict.ts'

/** The run's pinned intake commit and liveness grammar: the same pair `runTier2JudgedPass` settles with. */
export interface CitationSource {
  readonly repo: PinnedRepo
  readonly liveness: SourceLiveness
}

export interface VerdictSubmissions {
  /** Check one raw `submit_verdict` call: `accepted` ends the conversation, `rejected` is its tool result. */
  readonly submit: (rawArguments: string) => SubmitVerdictCall
  /** A call the turn guard refused (`judged-turn-verdict-guard.ts`): never a verdict, but its admission still stands. */
  readonly withhold: (rawArguments: string) => void
  /** What the conversation settles with when it ends without an accepted call. */
  readonly unfinished: () => AttorneyInvocation
}

/** The first self-contradiction of the conversation (`none` until one is submitted; never cleared). */
type Admission = { readonly kind: 'none' } | { readonly kind: 'admitted'; readonly detail: string }

type SpanRetry = 'available' | 'spent'

type RejectedSpan = Extract<SpanVerification, { kind: 'rejected' }>

function rejectedSpanLine(check: RejectedSpan): string {
  const { path, startLine, endLine } = check.citation
  const at = `${path}:${startLine}-${endLine}`
  switch (check.reason) {
    case 'line_range':
      return `${at}: line_range (${path} has ${check.fileLineCount} lines at the intake commit)`
    case 'not_a_committed_file':
      return `${at}: not_a_committed_file (no regular file at this path in the intake commit)`
    case 'path_escape':
      return `${at}: path_escape (path must be repo-relative, normalized, without "..")`
    case 'blob_over_ceiling':
      return `${at}: blob_over_ceiling (the file is too large to cite)`
    case 'prose_only':
      return `${at}: prose_only (the span holds no executable source line: comments, blanks or prose only)`
    default:
      return assertNever(check, 'RejectedSpan')
  }
}

/** The one-shot retry text when the host gate would abstain ONLY for unverified spans; else `null`. */
function spanRetryTextOf(
  brief: AttorneyBrief,
  source: CitationSource,
  args: unknown,
): string | null {
  const parse = decodeSubmitVerdict(args, brief.labels)
  if (parse.kind !== 'parsed') return null
  const checks = verifyCitedSpans(source.liveness, source.repo, parse.reply.citations)
  // The authoritative gate decides: only `span_unverified` (label, steelman, citation count all pass) is retried.
  const settled = settleTier2Assessment({
    operation: brief.leadId,
    packetSha256: '',
    outcome: { kind: 'replied', reply: parse.reply, checks },
    // The runner never opens a conversation for a wire-gate refusal: every submission here already passed it.
    wireGate: { ok: true },
  })
  if (settled.tier !== 'abstain' || settled.reason !== 'span_unverified') return null
  const rejected = checks.flatMap(c => (c.kind === 'rejected' ? [c] : []))
  return [
    `${SUBMIT_VERDICT_TOOL_NAME} rejected (span_unverified): ${rejected.length} of ${checks.length} cited spans ` +
      'did not resolve at the intake commit:',
    ...rejected.map(c => `  ${rejectedSpanLine(c)}`),
    `Re-read the cited files, then call ${SUBMIT_VERDICT_TOOL_NAME} again with every citation corrected or removed. ` +
      'This is the only span resubmission: if any citation still fails to resolve, the verdict abstains.',
  ].join('\n')
}

/** The conversation ends with no verdict: its conviction contradicts a fact it admitted earlier. */
const stickyContradiction = (detail: string): SubmitVerdictCall => ({
  kind: 'accepted',
  invocation: { kind: 'failed', detail: `sticky_contradiction: ${detail}` },
})

/**
 * One conversation's submissions: resubmission after every malformed call, one rejection for a self-contradiction (then
 * sticky), at most one span-verification resubmission.
 */
export function createVerdictSubmissions(
  brief: AttorneyBrief,
  source: CitationSource,
): VerdictSubmissions {
  let lastRejected: AttorneyInvocation | null = null
  let spanRetry: SpanRetry = 'available'
  let admission: Admission = { kind: 'none' }
  const read = (rawArguments: string) => {
    const checked = checkSubmitVerdictCall(brief, rawArguments)
    const decoded =
      checked.invocation.kind === 'submitted'
        ? decodeSubmitVerdict(checked.invocation.args, brief.labels)
        : null
    return { checked, decoded, admitted: decoded === null ? null : selfContradictionOf(decoded) }
  }
  return {
    withhold: rawArguments => {
      const { admitted } = read(rawArguments)
      if (admitted !== null && admission.kind === 'none')
        admission = { kind: 'admitted', detail: admitted }
    },
    submit: rawArguments => {
      const { checked, decoded, admitted } = read(rawArguments)
      const convicts =
        decoded?.kind === 'parsed' && decoded.reply.label === 'EXPLICIT_RESTRICTION_VIOLATED'
      if (admission.kind === 'admitted' && (admitted !== null || convicts))
        return stickyContradiction(admission.detail)
      if (admitted !== null) admission = { kind: 'admitted', detail: admitted }
      if (checked.kind === 'rejected') {
        lastRejected = checked.invocation
        return checked
      }
      if (spanRetry === 'spent' || checked.invocation.kind !== 'submitted') return checked
      const retry = spanRetryTextOf(brief, source, checked.invocation.args)
      if (retry === null) return checked
      spanRetry = 'spent'
      lastRejected = checked.invocation
      return { kind: 'rejected', toolResult: retry, invocation: checked.invocation }
    },
    unfinished: () =>
      lastRejected ?? { kind: 'failed', detail: `ended_without_${SUBMIT_VERDICT_TOOL_NAME}` },
  }
}
