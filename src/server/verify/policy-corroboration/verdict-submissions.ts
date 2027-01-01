/**
 * The `submit_verdict` handling of ONE live Defense-Attorney conversation: the structural decoder
 * (`checkSubmitVerdictCall`, resubmission after every malformed call), the same resubmission for a conviction citing
 * nothing, a sticky self-contradiction, exactly ONE span-verification resubmission, and exactly ONE question to an
 * acquittal that lacks its own evidence (`acquittalGapsOf`: a cited line that resolves, an answer to every recorded
 * refusal of this actor on the same entity, and a grant that decides what the violation case claims). One repeated without it ends the conversation, and the host gate abstains.
 *
 * A call is read as a verdict only when it is the ONLY tool call of its assistant turn. Beside any other call it was
 * written before that call's result existed (a source read or a second verdict), so it cannot rest on it: it is answered
 * with a tool result asking for a verdict on its own, and is never read: it settles nothing and admits nothing.
 *
 * A conviction that contradicts its own structured fact (`selfContradictionOf`, e.g. `checked_and_held`) admits the
 * access is open. The admission stands: the call is rejected once, and any later conviction, or a second contradiction,
 * ends the conversation without a verdict (it abstains). Only an acquittal or `INSUFFICIENT_EVIDENCE` may follow, so the
 * fact can never be flipped until the same conviction passes. A basis its premise does not offer (`not_offered`) admits
 * nothing, so that call is only corrected.
 *
 * The same arguments sent again in the next verdict turn, with nothing read in between, and rejected word for word as
 * before are zero progress: the model neither read more nor changed anything, so the conversation ends `unfinished`.
 * Changed arguments that earn the same text are progress: a rejection names only the first fault, so a verdict with
 * several is often corrected in steps.
 *
 * A structurally valid verdict that the host gate would settle `abstain.span_unverified` (every other condition met,
 * one or more cited spans fail to resolve at the pinned intake commit) is answered once with a tool result naming each
 * rejected `path:start-end`, the attestor's reason and, for an out-of-range span, the committed file's line count. The
 * conversation stays append-only (the prefix the model already saw is never rewritten). The next valid verdict ends
 * the conversation unconditionally, and one whose spans all resolve but whose restriction lines never name its
 * `primaryEntity` (`entityGapOf`) spends that same one resubmission. Answering that by leaving the entity out takes nothing
 * back: the new call settles, with its own citations, under the entity last stated. A conviction on a shipped credential
 * whose literal no cited production line holds spends it too.
 * `judge` re-verifies it with the same attestor and `settleTier2Assessment` stays the
 * sole, unchanged fail-closed gate (a resubmission that still cites an unverifiable span abstains).
 */
import { isDeepStrictEqual } from 'node:util'
import { assertNever } from '../../../shared/run-status.ts'
import {
  checkSubmitVerdictCall,
  type AttorneyBrief,
  type AttorneyInvocation,
  type SubmitVerdictCall,
} from './attorney-runner.ts'
import {
  rejectedSpanText,
  verifyCitedSpans,
  type PinnedRepo,
  type SourceLiveness,
  type SpanVerification,
} from './span-attestor.ts'
import {
  decodeSubmitVerdict,
  missingRoleRejectionOf,
  selfContradictionOf,
  SUBMIT_VERDICT_TOOL_NAME,
  submitVerdictRejectionText,
} from './submit-verdict.ts'
import { shippedCredentialGapOf } from './shipped-credential-literal.ts'
import { entityGapOf, entityGapText } from './primary-entity.ts'
import {
  acquittalGapsOf,
  conflictingDenialText,
  type AcquittalGap,
  type DefenseAttorneyReply,
} from './reviewer-reply.ts'
import { restrictsSameEntity, settlingCheckOf } from './verdict-facts-shared.ts'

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

/** The first self-contradiction submitted as the sole call of its turn (`none` until then; never cleared). */
type Admission = { readonly kind: 'none' } | { readonly kind: 'admitted'; readonly detail: string }

type OneShot = 'available' | 'spent'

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

/** The one resubmission a conviction is asked for: a span that resolves, or a restriction line that names its entity. */
type ConvictionRetry =
  | { readonly asks: 'span'; readonly text: string }
  | { readonly asks: 'entity'; readonly entity: string; readonly text: string }

/** What a conviction whose restriction lines do not name its stated entity is told once (`null`: `entityGapOf` finds none). */
function entityRetryOf(
  reply: DefenseAttorneyReply,
  checks: readonly SpanVerification[],
): ConvictionRetry | null {
  const gap = entityGapOf(reply, checks)
  if (gap === null) return null
  const text = [
    `${SUBMIT_VERDICT_TOOL_NAME} rejected (entity_unnamed): ${entityGapText(gap)}.`,
    'primaryEntity is the entity this operation itself reads or changes, spelled as the code spells it. If code restricts ' +
      'that entity, cite as restriction a range that includes the executable line naming it (e.g. its model, table, policy ' +
      'or route). If the restriction you found is on another entity, it does not restrict this operation.',
    `Call ${SUBMIT_VERDICT_TOOL_NAME} again. This is asked once: your next valid verdict is final.`,
  ].join('\n')
  return { asks: 'entity', entity: gap.entity, text }
}

/** What a conviction on a shipped credential whose literal its citations do not hold is told once. */
function shippedCredentialRetryOf(
  brief: AttorneyBrief,
  reply: DefenseAttorneyReply,
  checks: readonly SpanVerification[],
): ConvictionRetry | null {
  const gap = shippedCredentialGapOf(reply, checks, brief.gatedCredential)
  if (gap === null) return null
  const text = [
    `${SUBMIT_VERDICT_TOOL_NAME} rejected (shipped_credential_unverified): ${gap}.`,
    'If production source commits the value as a quoted string literal, cite the line that holds it. If each deployment or ' +
      'operator sets the value, or only a test, a seed, a document or an example holds it, the guard accepted a credential ' +
      'by design.',
    `Call ${SUBMIT_VERDICT_TOOL_NAME} again with the label the source supports. This is asked once: your next valid verdict ` +
      'is final.',
  ].join('\n')
  return { asks: 'span', text }
}

/**
 * The one-shot retry when the host gate would abstain ONLY for unverified spans, an unnamed entity or a shipped credential
 * the cited lines do not hold; else `null`.
 */
function convictionRetryOf(
  brief: AttorneyBrief,
  source: CitationSource,
  args: unknown,
): ConvictionRetry | null {
  const parse = decodeSubmitVerdict(args, brief)
  if (parse.kind !== 'parsed') return null
  const { label, steelmanDefense, citations } = parse.reply
  // Another label, or a blank steelman, abstains whatever its spans resolve to: nothing a corrected span could change.
  if (label !== 'EXPLICIT_RESTRICTION_VIOLATED' || steelmanDefense.trim() === '') return null
  const checks = verifyCitedSpans(source.liveness, source.repo, citations)
  const rejected = checks.flatMap(c => (c.kind === 'rejected' ? [c] : []))
  if (rejected.length === 0)
    return (
      entityRetryOf(parse.reply, checks) ?? shippedCredentialRetryOf(brief, parse.reply, checks)
    )
  const text = [
    `${SUBMIT_VERDICT_TOOL_NAME} rejected (span_unverified): ${rejected.length} of ${checks.length} cited spans ` +
      'did not resolve at the intake commit:',
    ...rejected.map(c => `  ${rejectedSpanText(c)}`),
    `Re-read the cited files, then call ${SUBMIT_VERDICT_TOOL_NAME} again with every citation corrected or removed. ` +
      'This is the only span resubmission: if any citation still fails to resolve, the verdict abstains.',
  ].join('\n')
  return { asks: 'span', text }
}

/** What one gap of an acquittal asks for: a lead line, then its details. */
function gapQuestionOf(gap: AcquittalGap, checks: readonly SpanVerification[]): readonly string[] {
  switch (gap.reason) {
    case 'acquittal_uncited':
      return [
        'no citation of yours resolves onto executable source at the intake commit. Cite the production lines (the rule, ' +
          'or the handler itself) that permit the executed branch.',
        ...checks.flatMap(c => (c.kind === 'rejected' ? [`  ${rejectedSpanText(c)}`] : [])),
      ]
    case 'acquittal_conflict_unaddressed':
      return [
        'the case file records refusals of this very actor on the same entity that you left unaddressed:',
        ...gap.unaddressed.map(d => `  ${conflictingDenialText(d)}`),
        'Read the code that refused each one. If the executed branch still permits this exchange, say why in ' +
          'addressedDenials.',
      ]
    case 'acquittal_grant_unstated':
      return [
        'executedBranchPolicy authorized_by_role_or_scope rests on a grant, and acquittalGrant does not say what ' +
          'violationCase claims (claim) and what the cited check decides (decides). Read that check, then state both.',
      ]
    case 'acquittal_privilege_ceiling_unverified':
      return [
        `the observed increase in access needs a cited privilege_ceiling check. Look for ${settlingCheckOf('privilege_ceiling')}.`,
        'If you find it, cite the executable lines and set both claim and decides in acquittalGrant to privilege_ceiling.',
      ]
    case 'acquittal_grant_off_claim':
      return [
        `violationCase claims ${gap.claim}, but the check you cite decides ${gap.decides}: ` +
          `${settlingCheckOf(gap.decides)} does not settle it.`,
        `Look for ${settlingCheckOf(gap.claim)}. If it permits this exchange, cite it and restate acquittalGrant.`,
      ]
    default:
      return assertNever(gap, 'AcquittalGap')
  }
}

/** What an acquittal without its evidence is asked once, every gap in one text; `null`: it owes none. It favors no label. */
function acquittalQuestionOf(
  brief: AttorneyBrief,
  source: CitationSource,
  reply: DefenseAttorneyReply,
): string | null {
  const checks = verifyCitedSpans(source.liveness, source.repo, reply.citations)
  const owed = acquittalGapsOf(reply, checks, brief)
  if (owed.length === 0) return null
  return [
    ...owed.flatMap(gap => {
      const [lead, ...details] = gapQuestionOf(gap, checks)
      return [`${SUBMIT_VERDICT_TOOL_NAME} held (${gap.reason}): ${lead}`, ...details]
    }),
    `Call ${SUBMIT_VERDICT_TOOL_NAME} again with the label the source supports. This is asked once: your next valid ` +
      'verdict is final.',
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

/** The conversation ends with no verdict: its conviction contradicts a fact it admitted earlier. */
const stickyContradiction = (detail: string): SubmitVerdictCall => ({
  kind: 'accepted',
  invocation: { kind: 'no_verdict', detail: `sticky_contradiction: ${detail}` },
})

/**
 * One conversation's submissions: resubmission after every malformed call or uncited conviction, one rejection for a
 * self-contradiction (then sticky), at most one span-verification resubmission and one question for an acquittal's missing evidence.
 */
export function createVerdictSubmissions(
  brief: AttorneyBrief,
  source: CitationSource,
): VerdictSubmissions {
  let lastRejected: AttorneyInvocation | null = null
  let spanRetry: OneShot = 'available'
  /** The entity last stated since a conviction was asked to cite a line naming its own (`null`: none was asked). */
  let heldEntity: string | null = null
  let acquittalQuestion: OneShot = 'available'
  let admission: Admission = { kind: 'none' }
  /** The rejection this turn got, and the one an earlier turn got with no exploration since (`null`: none). */
  let turnRejection: Rejection | null = null
  let standingRejection: Rejection | null = null
  const unfinished = (): AttorneyInvocation =>
    lastRejected ?? { kind: 'no_verdict', detail: `ended_without_${SUBMIT_VERDICT_TOOL_NAME}` }
  const read = (rawArguments: string) => {
    const checked = checkSubmitVerdictCall(brief, rawArguments)
    const decoded =
      checked.invocation.kind === 'submitted'
        ? decodeSubmitVerdict(checked.invocation.args, brief)
        : null
    return { checked, decoded, admitted: decoded === null ? null : selfContradictionOf(decoded) }
  }
  /** A same-entity conviction that leaves its entity out, after it was asked about one, still answers for that one. */
  const underHeldEntity = (
    invocation: AttorneyInvocation,
    reply: DefenseAttorneyReply,
  ): AttorneyInvocation => {
    if (
      heldEntity === null ||
      invocation.kind !== 'submitted' ||
      reply.label !== 'EXPLICIT_RESTRICTION_VIOLATED' ||
      !restrictsSameEntity(reply.restrictionBasis)
    )
      return invocation
    if (reply.primaryEntity.kind === 'stated') {
      heldEntity = reply.primaryEntity.name
      return invocation
    }
    return {
      kind: 'submitted',
      args: { ...(invocation.args as object), primaryEntity: heldEntity },
    }
  }
  const check = (turnToolCalls: number, rawArguments: string): SubmitVerdictCall => {
    if (turnToolCalls !== 1) return notSoleCall(turnToolCalls)
    const { checked, decoded, admitted } = read(rawArguments)
    // A conviction that only lacks a citation role or its defect class, or cites a document beside it, is still a conviction
    // (nothing else earns these reasons).
    const convicts =
      (decoded?.kind === 'parsed' && decoded.reply.label === 'EXPLICIT_RESTRICTION_VIOLATED') ||
      (decoded?.kind === 'fact_rejected' &&
        (decoded.fault === 'missing_role' ||
          decoded.fault === 'missing_defect_class' ||
          decoded.fault === 'misplaced_disclaimer'))
    if (admission.kind === 'admitted' && (admitted !== null || convicts))
      return stickyContradiction(admission.detail)
    if (admitted !== null) admission = { kind: 'admitted', detail: admitted }
    if (checked.kind === 'rejected') {
      lastRejected = checked.invocation
      return checked
    }
    // The decoder leaves a conviction citing nothing to the host gate (`no_citation`); while the model can still
    // answer, it is told which roles are missing, exactly like a conviction citing one side.
    const uncited = decoded?.kind === 'parsed' ? missingRoleRejectionOf(decoded.reply) : null
    if (uncited !== null) {
      const { invocation } = checked
      lastRejected = invocation
      return {
        kind: 'rejected',
        toolResult: submitVerdictRejectionText(uncited, brief),
        invocation,
      }
    }
    const question =
      acquittalQuestion === 'available' && decoded?.kind === 'parsed'
        ? acquittalQuestionOf(brief, source, decoded.reply)
        : null
    if (question !== null) {
      acquittalQuestion = 'spent'
      lastRejected = checked.invocation
      return { kind: 'rejected', toolResult: question, invocation: checked.invocation }
    }
    if (decoded?.kind !== 'parsed' || checked.invocation.kind !== 'submitted') return checked
    if (spanRetry === 'spent')
      return { kind: 'accepted', invocation: underHeldEntity(checked.invocation, decoded.reply) }
    const retry = convictionRetryOf(brief, source, checked.invocation.args)
    if (retry === null) return checked
    spanRetry = 'spent'
    lastRejected = checked.invocation
    if (retry.asks === 'entity') heldEntity = retry.entity
    return { kind: 'rejected', toolResult: retry.text, invocation: checked.invocation }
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
