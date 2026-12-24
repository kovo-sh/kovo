/**
 * The Tier 3 Source-Evidenced pass over its selected candidates, pure over its ports (the live run close binds the
 * reviewer; nothing here opens a sandbox, a model client or the store).
 *
 * Per candidate the host builds the blind brief, runs ONE reviewer conversation, decodes its verdict fail closed,
 * resolves every citation at the pinned intake commit and, only for a defect whose citations all resolved, asks the
 * independent span-claim check. `settleSourceEvidencedVerdict` is the single gate; only its branded verdict is handed to
 * `record`. No review count is capped: `lanes` bounds how many sandboxes are open at once, and the pass ends at the
 * caller's signal (its registered wall), reporting every candidate it never finished as `wall_exhausted`.
 */
import { createHash } from 'node:crypto'
import { runBoundedParallel } from '../../core/budgets/run-safety-budgets-parallel.ts'
import type { NamedSecret } from '../../redact.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { AttorneyNetwork } from '../policy-corroboration/case-file.ts'
import { hostDrawOf, shuffled, type HostRandomSource } from '../policy-corroboration/host-draw.ts'
import type { PostRunExchange } from '../policy-corroboration/post-run-exchanges.ts'
import {
  maskedSpanText,
  verifyCitedSpans,
  type PinnedRepo,
  type SourceLiveness,
} from '../policy-corroboration/span-attestor.ts'
import type { SpanClaimFinding } from '../policy-corroboration/span-claim-check.ts'
import { factScopeOf, type ReviewPremise } from '../policy-corroboration/verdict-facts-shared.ts'
import { reviewedOperationOf } from '../policy-corroboration/wire-facts.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import {
  sourceCaseOf,
  sourceReviewerSystemPromptOf,
  type SourceCase,
  type SourceSpanClaims,
} from './case-file.ts'
import type { SourceEvidenceCandidate } from './intake.ts'
import {
  decodeSourceEvidenceVerdict,
  SOURCE_EVIDENCE_LABELS,
  submitSourceEvidenceTool,
  type SourceEvidenceInvocation,
  type SourceEvidenceToolSchema,
} from './submit-verdict.ts'
import {
  settleSourceEvidencedVerdict,
  type SettledSourceEvidence,
  type SourceEvidenceIntakeRef,
  type SourceEvidenceLabel,
  type SourceEvidenceOutcome,
  type SourceEvidenceReply,
  type SourceEvidenceSettlement,
  type SourceEvidenceSpanClaim,
} from '../policy-corroboration/tier3-verdict-mint.ts'

/** The reviewer's ENTIRE input. */
export interface SourceEvidenceBrief {
  readonly leadId: string
  readonly system: string
  readonly caseFile: string
  readonly verdictTool: SourceEvidenceToolSchema
  /** The label permutation `verdictTool` offers (the decoder's allowlist). */
  readonly labels: readonly SourceEvidenceLabel[]
  /** Which fact values `verdictTool` offers, and what the host decoded the request as. */
  readonly premise: ReviewPremise
}

/** The injected reviewer: one fresh conversation per brief, and the fresh-context check over its cited spans. */
export interface SourceReviewerPort {
  readonly review: (
    brief: SourceEvidenceBrief,
    signal: AbortSignal,
  ) => Promise<{
    readonly end: SourceEvidenceInvocation
    readonly postRun: readonly PostRunExchange[]
  }>
  readonly checkSpanClaims: (
    claims: SourceSpanClaims,
    signal: AbortSignal,
  ) => Promise<SpanClaimFinding>
}

export interface Tier3SourceEvidencePass {
  readonly repo: PinnedRepo
  readonly candidates: readonly SourceEvidenceCandidate[]
  readonly reviewer: SourceReviewerPort
  readonly network: AttorneyNetwork
  readonly personaLabelOf: (handle: string) => string | null
  readonly record: (candidate: SourceEvidenceCandidate, verdict: SettledSourceEvidence) => void
  readonly liveness: SourceLiveness
  readonly random: HostRandomSource
  readonly secrets: readonly NamedSecret[]
  /** Reviewer sandboxes open at once (the run's worker lanes); further candidates wait, none is dropped. */
  readonly lanes: number
  readonly signal: AbortSignal
}

export type SourceEvidenceResult =
  | { readonly kind: 'source_evidenced' }
  | {
      readonly kind: 'abstain'
      readonly settlement: Extract<SourceEvidenceSettlement, { kind: 'abstain' }>
      /** The decoded reply (`null`: the conversation failed or its last call was malformed). */
      readonly reply: SourceEvidenceReply | null
    }
  | { readonly kind: 'wall_exhausted' }
  | { readonly kind: 'faulted'; readonly errorName: string }

export interface SourceEvidenceReview {
  readonly candidate: SourceEvidenceCandidate
  readonly result: SourceEvidenceResult
}

const intakeRefOf = (candidate: SourceEvidenceCandidate): SourceEvidenceIntakeRef => {
  switch (candidate.kind) {
    case 'board_lead':
      return { intakeSource: 'board_lead', wireWitness: null }
    case 'kernel_reject':
      return { intakeSource: 'kernel_reject_unreviewed', wireWitness: candidate.witness }
    default:
      return assertNever(candidate, 'SourceEvidenceCandidate')
  }
}

/** A recorded probe is decoded; a named route is a read only by a safe method, and any other claim states nothing. */
function premiseOf(candidate: SourceEvidenceCandidate): ReviewPremise {
  const scope = factScopeOf(candidate.vulnClass)
  switch (candidate.kind) {
    case 'kernel_reject':
      return { scope, operation: reviewedOperationOf(candidate.snapshot) }
    case 'board_lead': {
      const read = candidate.routed && isSafeMethod(candidate.subject.method)
      return { scope, operation: read ? 'read' : 'unstated' }
    }
    default:
      return assertNever(candidate, 'SourceEvidenceCandidate')
  }
}

const spanClaimOf = (finding: SpanClaimFinding): SourceEvidenceSpanClaim => {
  switch (finding.kind) {
    case 'consistent':
      return finding
    case 'contradicted':
      return { kind: 'mismatch', detail: finding.detail }
    case 'unverifiable':
      return { kind: 'check_failed', detail: finding.detail }
    default:
      return assertNever(finding, 'SpanClaimFinding')
  }
}

const messageOf = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** Decode, resolve every citation, and (only for a defect citing nothing but verified spans) run the claim check. */
async function outcomeOf(
  pass: Tier3SourceEvidencePass,
  candidate: SourceEvidenceCandidate,
  brief: SourceEvidenceBrief,
  probe: SourceCase['probe'],
): Promise<SourceEvidenceOutcome> {
  let conversation: Awaited<ReturnType<SourceReviewerPort['review']>>
  try {
    conversation = await pass.reviewer.review(brief, pass.signal)
  } catch (err) {
    return { kind: 'failed', detail: messageOf(err) }
  }
  const { end, postRun } = conversation
  if (end.kind === 'failed') return end
  const decoded = decodeSourceEvidenceVerdict(end.args, brief.labels, brief.premise)
  if (decoded.kind !== 'parsed') return decoded
  const { reply } = decoded
  const checks = verifyCitedSpans(pass.liveness, pass.repo, reply.citations)
  const spans = checks.flatMap((c, i) =>
    c.kind === 'verified' ? [{ ...c.span, role: reply.citations[i]!.role }] : [],
  )
  if (reply.label !== 'SOURCE_EVIDENCED_DEFECT' || spans.length !== checks.length)
    return {
      kind: 'replied',
      reply,
      checks,
      spanClaim: { kind: 'check_failed', detail: 'not_run' },
    }
  const { method, pathTemplate } = candidate.subject
  // The label and the reason no runtime proof exists are no claims about the cited bytes.
  const {
    label: _label,
    citations: _citations,
    missingRuntimeProofReason: _reason,
    ...claims
  } = reply
  let spanClaim: SourceEvidenceSpanClaim
  try {
    spanClaim = spanClaimOf(
      await pass.reviewer.checkSpanClaims(
        {
          operation: `${method.toUpperCase()} ${pathTemplate}`,
          ...claims,
          citedSpans: spans.map(span => ({
            path: span.path,
            startLine: span.startLine,
            endLine: span.endLine,
            role: span.role,
            text: maskedSpanText(pass.liveness, pass.repo, span),
          })),
          probe,
          postRun,
        },
        pass.signal,
      ),
    )
  } catch (err) {
    spanClaim = { kind: 'check_failed', detail: messageOf(err) }
  }
  return { kind: 'replied', reply, checks, spanClaim }
}

async function reviewOne(
  pass: Tier3SourceEvidencePass,
  candidate: SourceEvidenceCandidate,
  brief: SourceEvidenceBrief,
  probe: SourceCase['probe'],
): Promise<SourceEvidenceResult> {
  const outcome = await outcomeOf(pass, candidate, brief, probe)
  const settlement = settleSourceEvidencedVerdict({
    intake: intakeRefOf(candidate),
    vulnClass: candidate.vulnClass,
    operation: brief.premise.operation,
    intakeCommitSha: pass.repo.intakeHeadSha,
    packetSha256: createHash('sha256').update(JSON.stringify(brief)).digest('hex'),
    outcome,
  })
  // Already reported unfinished at the abort: a late verdict is never persisted behind the summary.
  if (pass.signal.aborted) return { kind: 'wall_exhausted' }
  switch (settlement.kind) {
    case 'source_evidenced':
      pass.record(candidate, settlement.verdict)
      return { kind: 'source_evidenced' }
    case 'abstain':
      return {
        kind: 'abstain',
        settlement,
        reply: outcome.kind === 'replied' ? outcome.reply : null,
      }
    default:
      return assertNever(settlement, 'SourceEvidenceSettlement')
  }
}

/** Review every candidate (each one settles on its own; the pass resolves at the abort). */
export async function runTier3SourceEvidencePass(
  pass: Tier3SourceEvidencePass,
): Promise<readonly SourceEvidenceReview[]> {
  const draw = hostDrawOf(pass.random)
  const system = sourceReviewerSystemPromptOf(pass.network)
  let onAbort = (): void => undefined
  const aborted = new Promise<SourceEvidenceResult>(resolve => {
    onAbort = () => resolve({ kind: 'wall_exhausted' })
    if (pass.signal.aborted) onAbort()
    else pass.signal.addEventListener('abort', onAbort, { once: true })
  })
  const review = async (candidate: SourceEvidenceCandidate): Promise<SourceEvidenceResult> => {
    try {
      const labels = shuffled(SOURCE_EVIDENCE_LABELS, draw)
      const premise = premiseOf(candidate)
      const { caseFile, probe } = sourceCaseOf(candidate, {
        secrets: pass.secrets,
        draw,
        personaLabelOf: pass.personaLabelOf,
      })
      const brief: SourceEvidenceBrief = {
        leadId: candidate.subject.sourceLeadRef,
        system,
        caseFile,
        verdictTool: submitSourceEvidenceTool(labels, premise.scope),
        labels,
        premise,
      }
      return await reviewOne(pass, candidate, brief, probe)
    } catch (err) {
      return { kind: 'faulted', errorName: err instanceof Error ? err.name : typeof err }
    }
  }
  try {
    const settled = await runBoundedParallel(
      pass.candidates,
      pass.lanes,
      candidate => Promise.race([review(candidate), aborted]),
      { signal: pass.signal },
    )
    // `review` never rejects, so a failed record is a candidate the abort kept from starting.
    return settled.map((r, i) => ({
      candidate: pass.candidates[i]!,
      result: r.ok ? r.value : { kind: 'wall_exhausted' },
    }))
  } finally {
    pass.signal.removeEventListener('abort', onAbort)
  }
}
