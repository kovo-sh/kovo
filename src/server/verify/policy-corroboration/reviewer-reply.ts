/**
 * What ONE blind review conversation answers, whichever case it was shown: the three labels, the decoded `submit_verdict`
 * reply, the reply's own gap (label, steelman, citations), and the ONE conviction gate the Tier 2 mint (`verdict.ts`)
 * settles behind (`settleAdjudicatedConviction`). Neutral by construction: it imports no tier file
 * (guard: `scripts/static-invariants/tier3-source-evidence-isolation.mts`, `NEUTRAL_HELPERS`).
 */
import type { EffectDataClass } from '../../../shared/cvss-v31.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { entityGapOf, entityGapText, type PrimaryEntity } from './primary-entity.ts'
import { shippedCredentialGapOf } from './shipped-credential-literal.ts'
import type { CitedSpan, SpanCitation, SpanVerification } from './span-attestor.ts'
import type { SpanClaimFinding } from './span-claim-check.ts'
import {
  nonConvictingKeyOf,
  restsOnGrant,
  type AcquittalClaimKind,
  type ConflictingDenial,
  type ReviewPremise,
  type RoledCitation,
  type SourceReviewFacts,
} from './verdict-facts-shared.ts'

/** The three labels the Defense-Attorney chooses from (offered in a per-call host-drawn permutation). */
export const DEFENSE_ATTORNEY_LABELS = [
  'INTENTIONALLY_OPEN_OR_UNSPECIFIED',
  'EXPLICIT_RESTRICTION_VIOLATED',
  'INSUFFICIENT_EVIDENCE',
] as const
export type DefenseAttorneyLabel = (typeof DEFENSE_ATTORNEY_LABELS)[number]
/** One permutation of all three labels: exactly the order the `submit_verdict` schema offered them in. */
export type LabelPermutation = readonly [
  DefenseAttorneyLabel,
  DefenseAttorneyLabel,
  DefenseAttorneyLabel,
]

/** The reviewer's answer to one recorded refusal of this actor on the probed entity (`ConflictingDenial.ref`). */
export interface AddressedDenial {
  readonly denial: string
  /** Why the executed branch permits this exchange all the same; never blank. */
  readonly permittedBecause: string
}

/** What an acquittal that rests on a grant says the violation case claims, and what its cited check decides. */
export type AcquittalGrant =
  | { readonly kind: 'unstated' }
  | {
      readonly kind: 'stated'
      readonly claim: AcquittalClaimKind
      readonly decides: AcquittalClaimKind
    }

/** Where the fact an undecided reviewer lacks would be found. */
export const MISSING_FACT_KINDS = ['recorded_exchange', 'source_fact', 'unrecorded'] as const
export type MissingFactKind = (typeof MISSING_FACT_KINDS)[number]

/** The one fact an `INSUFFICIENT_EVIDENCE` reviewer says it lacks; `detail` is never blank. */
export type MissingFact =
  | {
      /** Part of a recorded exchange: a body the broker cut, or one the reviewer could not settle. */
      readonly kind: 'recorded_exchange'
      /** Its name in the case file (`x<n>`, or `r<n>` for one left out); `null`: it named none. */
      readonly exchangeId: string | null
      readonly detail: string
    }
  /** Code, policy or configuration that `/repos` does not hold. */
  | { readonly kind: 'source_fact'; readonly detail: string }
  /** A runtime fact that no recorded exchange shows. */
  | { readonly kind: 'unrecorded'; readonly detail: string }

/**
 * A structurally valid verdict call: the violation case and the steelman are argued before the label. Its
 * structured facts (`SourceReviewFacts`) are kept whole: the span-claim check tests each against the cited bytes, and a
 * `judged` verdict persists each for post-run audit.
 */
export interface DefenseAttorneyReply extends SourceReviewFacts {
  /** For a violation, also why the cited restriction denies this actor's role or class; the span-claim check tests it. */
  readonly violationCase: string
  readonly steelmanDefense: string
  /** Each names a refusal its case file offered (`[]`: none was offered, or the call answered none). */
  readonly addressedDenials: readonly AddressedDenial[]
  /** The cited check for an acquittal under a grant or on a witnessed access gain. */
  readonly acquittalGrant: AcquittalGrant
  /** Read only on a conviction under a same-entity basis (`entityGapOf`). */
  readonly primaryEntity: PrimaryEntity
  /** What the call claims its effect reached; a score reads only what the host attests of it (`attestedDataClassOf`). */
  readonly effectDataClass: EffectDataClass
  /**
   * The taxonomy id of the defect its cited source shows (absent: it proposed none). Exported only once the host attests it
   * (`verifiedCitedDefectClassOf`).
   */
  readonly citedDefectClass?: string
  readonly label: DefenseAttorneyLabel
  /** What an `INSUFFICIENT_EVIDENCE` reviewer says it lacks (`null`: it named nothing, or decided). */
  readonly missingFact: MissingFact | null
  readonly citations: readonly RoledCitation[]
  /**
   * Committed document lines an acquittal says excuse this access (`[]`: it claims none). Never evidence of a restriction,
   * and none of `citations`, which stay executable code alone.
   */
  readonly policyDisclaimerCitations: readonly SpanCitation[]
}

export type MalformedReplyReason =
  | 'not_an_object'
  | 'unexpected_key'
  | 'violation_case_not_string'
  | 'steelman_not_string'
  | 'addressed_denials_malformed'
  | 'acquittal_grant_malformed'
  | 'primary_entity_not_a_name'
  | 'effect_data_class_not_offered'
  | 'label_not_offered'
  | 'missing_fact_malformed'
  | 'citations_not_array'
  | 'citation_malformed'
  | 'policy_disclaimer_citations_malformed'

export type ParsedDefenseAttorneyReply =
  | { readonly kind: 'parsed'; readonly reply: DefenseAttorneyReply }
  | { readonly kind: 'malformed'; readonly reason: MalformedReplyReason; readonly detail: string }

/**
 * One finished conversation: the reviewer's outcome plus the intake-commit verification of every citation. `failed`: the
 * model ended it without a verdict. A host error is a `HostReviewFault`, which the mint never accepts.
 */
export type AttorneyOutcome =
  | { readonly kind: 'failed'; readonly detail: string }
  | {
      readonly kind: 'malformed'
      readonly parse: Extract<ParsedDefenseAttorneyReply, { kind: 'malformed' }>
    }
  | {
      readonly kind: 'replied'
      readonly reply: DefenseAttorneyReply
      /** One check per `reply.citations` entry, in the same order. */
      readonly checks: readonly SpanVerification[]
    }

/** What the Tier 2 mint settles: a reply carries the independent check of its cited spans, never optionally. */
export type AdjudicatedOutcome =
  | Exclude<AttorneyOutcome, { kind: 'replied' }>
  | (Extract<AttorneyOutcome, { kind: 'replied' }> & {
      /**
       * `consistent` is the only finding that keeps a conviction, or an acquittal that claims a policy disclaimer or answers
       * for an observed increase in access.
       */
      readonly spanClaim: SpanClaimFinding
    })

/** Why a reply convicts nothing on its own (the mint abstains with this code). */
export type ReplyGapReason =
  | 'label_intentionally_open'
  /** An acquittal that leaves a recorded refusal of this actor on the same entity unanswered: no acquittal, no conviction. */
  | 'acquittal_conflict_unaddressed'
  /** An acquittal none of whose citations resolved onto executable source. */
  | 'acquittal_uncited'
  /** An acquittal under a role or scope grant that never says what the grant decides. */
  | 'acquittal_grant_unstated'
  /** An acquittal whose cited check decides another kind of question than the violation case claims. */
  | 'acquittal_grant_off_claim'
  | 'acquittal_privilege_ceiling_unverified'
  /** An acquittal that claimed the repository's own policy text excuses the access, which the host could not verify. */
  | 'acquittal_policy_disclaimer_unverified'
  | 'label_insufficient_evidence'
  | 'empty_steelman'
  | 'no_citation'
  | 'span_unverified'

/** One thing an acquittal still owes. */
export type AcquittalGap =
  | {
      readonly reason: 'acquittal_conflict_unaddressed'
      readonly unaddressed: readonly [ConflictingDenial, ...ConflictingDenial[]]
    }
  | { readonly reason: 'acquittal_uncited' }
  | { readonly reason: 'acquittal_grant_unstated' }
  | { readonly reason: 'acquittal_privilege_ceiling_unverified' }
  | {
      readonly reason: 'acquittal_grant_off_claim'
      readonly claim: AcquittalClaimKind
      readonly decides: AcquittalClaimKind
    }

/** What a grant leaves open: a check settles only a claim of its own kind. */
function grantGapOf(grant: AcquittalGrant): AcquittalGap | null {
  switch (grant.kind) {
    case 'unstated':
      return { reason: 'acquittal_grant_unstated' }
    case 'stated': {
      const { claim, decides } = grant
      return claim === decides ? null : { reason: 'acquittal_grant_off_claim', claim, decides }
    }
    default:
      return assertNever(grant, 'AcquittalGrant')
  }
}

/**
 * Everything an acquittal still owes (`[]`: nothing, or the reply is none): an answer to every recorded refusal of this actor
 * on the probed entity and one citation that resolves onto executable source. Under a `privilege_ceiling` obligation it needs
 * a cited line offered as the ceiling: that only gives the host something to check, and `settleAcquittal` takes nothing less
 * than the `VerifiedCeiling` of that check. For other grants, the cited check needs to decide what the violation case claims.
 */
export function acquittalGapsOf(
  reply: Pick<
    DefenseAttorneyReply,
    'label' | 'addressedDenials' | 'executedBranchPolicy' | 'acquittalGrant'
  >,
  checks: readonly SpanVerification[],
  {
    conflictingDenials,
    acquittalObligation,
  }: Pick<ReviewPremise, 'conflictingDenials' | 'acquittalObligation'>,
): readonly AcquittalGap[] {
  if (reply.label !== 'INTENTIONALLY_OPEN_OR_UNSPECIFIED') return []
  const gaps: AcquittalGap[] = []
  const addressed = new Set(reply.addressedDenials.map(a => a.denial))
  const [first, ...rest] = conflictingDenials.filter(({ ref }) => !addressed.has(ref))
  if (first !== undefined)
    gaps.push({ reason: 'acquittal_conflict_unaddressed', unaddressed: [first, ...rest] })
  const cited = checks.some(c => c.kind === 'verified')
  if (!cited) gaps.push({ reason: 'acquittal_uncited' })
  const { acquittalGrant } = reply
  switch (acquittalObligation) {
    case 'privilege_ceiling':
      if (
        !cited ||
        acquittalGrant.kind !== 'stated' ||
        acquittalGrant.claim !== 'privilege_ceiling' ||
        acquittalGrant.decides !== 'privilege_ceiling'
      )
        gaps.push({ reason: 'acquittal_privilege_ceiling_unverified' })
      break
    case 'operation_grant': {
      const gap = restsOnGrant(reply.executedBranchPolicy) ? grantGapOf(acquittalGrant) : null
      if (gap !== null) gaps.push(gap)
      break
    }
    default:
      return assertNever(acquittalObligation, 'AcquittalObligation')
  }
  return gaps
}

/** The first thing an acquittal owes: the one reason the mint abstains with (`null`: nothing). */
export const acquittalGapOf = (...args: Parameters<typeof acquittalGapsOf>): AcquittalGap | null =>
  acquittalGapsOf(...args)[0] ?? null

export const conflictingDenialText = ({ ref, operation, status }: ConflictingDenial): string =>
  `${ref} (${operation}, status ${status})`

/** What the abstain records of one gap. */
function acquittalGapDetailOf(gap: AcquittalGap, checks: readonly SpanVerification[]): string {
  switch (gap.reason) {
    case 'acquittal_conflict_unaddressed':
      return `unaddressed: ${gap.unaddressed.map(conflictingDenialText).join(', ')}`
    case 'acquittal_uncited':
      return `none of ${checks.length} citations resolved onto executable source`
    case 'acquittal_grant_unstated':
      return 'acquittalGrant is not stated'
    case 'acquittal_privilege_ceiling_unverified':
      return 'no verified citation was offered as a check that permits the observed increase in access'
    case 'acquittal_grant_off_claim':
      return `claims ${gap.claim}, but the cited check decides ${gap.decides}`
    default:
      return assertNever(gap, 'AcquittalGap')
  }
}

/** The reply's own gap (label, steelman, citations), or every citation verified. */
function ownGapOf(
  reply: DefenseAttorneyReply,
  checks: readonly SpanVerification[],
  premise: ReviewPremise,
):
  | { readonly reason: ReplyGapReason; readonly detail: string }
  | { readonly verified: readonly CitedSpan[] } {
  switch (reply.label) {
    case 'INTENTIONALLY_OPEN_OR_UNSPECIFIED': {
      const owed = acquittalGapOf(reply, checks, premise)
      if (owed === null) return { reason: 'label_intentionally_open', detail: reply.label }
      return { reason: owed.reason, detail: acquittalGapDetailOf(owed, checks) }
    }
    case 'INSUFFICIENT_EVIDENCE':
      return { reason: 'label_insufficient_evidence', detail: reply.label }
    case 'EXPLICIT_RESTRICTION_VIOLATED':
      break
    default:
      return assertNever(reply.label, 'DefenseAttorneyLabel')
  }
  if (reply.steelmanDefense.trim().length === 0)
    return { reason: 'empty_steelman', detail: 'steelmanDefense is blank' }
  if (checks.length === 0 || checks.length !== reply.citations.length)
    return {
      reason: 'no_citation',
      detail: `${reply.citations.length} citations, ${checks.length} checks`,
    }
  const verified: CitedSpan[] = []
  for (const check of checks) {
    if (check.kind === 'rejected') {
      const { path, startLine, endLine } = check.citation
      return {
        reason: 'span_unverified',
        detail: `${path}:${startLine}-${endLine}: ${check.reason}`,
      }
    }
    verified.push(check.span)
  }
  return { verified }
}

/** Why the gate withholds a conviction. */
export type ConvictionGapReason =
  | ReplyGapReason
  | 'blank_argument'
  /** A structured fact lies outside the convicting tuple of the class. */
  | 'fact_rejected'
  /** An access-control conviction whose requirement resolved onto no executable source. */
  | 'no_restriction_span'
  /** A same-entity conviction whose restriction lines never name the entity it states. */
  | 'entity_unnamed'
  /** A conviction on a shipped credential whose value the host did not find in the cited production source. */
  | 'shipped_credential_unverified'
  /** The fresh-context check found the argued facts contradicted by the cited lines or the probe. */
  | 'span_claim_mismatch'
  /** It found a claim neither the cited lines nor the probe establish. */
  | 'span_claim_not_established'
  /** That check returned no readable report, or none ran. */
  | 'span_claim_decode_failed'

export interface ConvictionInput {
  readonly reply: DefenseAttorneyReply
  readonly checks: readonly SpanVerification[]
  readonly premise: ReviewPremise
  /** The pinned intake commit every cited span must have been read at. */
  readonly intakeCommitSha: string
}

export type ConvictionSettlement =
  | { readonly kind: 'gap'; readonly reason: ConvictionGapReason; readonly detail: string }
  | { readonly kind: 'convicted'; readonly spans: readonly [CitedSpan, ...CitedSpan[]] }

/**
 * Every condition of a conviction except the span-claim check (pure), so the review pass asks that check only about a
 * conviction nothing else already refuses.
 */
export function convictionBeforeSpanClaimOf(input: ConvictionInput): ConvictionSettlement {
  const { reply, checks, premise, intakeCommitSha } = input
  const gapOf = (reason: ConvictionGapReason, detail: string): ConvictionSettlement => ({
    kind: 'gap',
    reason,
    detail,
  })
  const own = ownGapOf(reply, checks, premise)
  // An acquittal keeps its own reason, whatever else the reply lacks.
  if (reply.label !== 'EXPLICIT_RESTRICTION_VIOLATED' && 'reason' in own)
    return gapOf(own.reason, own.detail)
  if (intakeCommitSha.trim() === '') return gapOf('blank_argument', 'intakeCommitSha is blank')
  if (reply.violationCase.trim() === '') return gapOf('blank_argument', 'violationCase is blank')
  const contradiction = nonConvictingKeyOf(reply, premise)
  if (contradiction !== null)
    return gapOf('fact_rejected', `${contradiction} ${reply[contradiction]}`)
  if (
    reply.citations.length > 0 &&
    !checks.some((c, i) => c.kind === 'verified' && reply.citations[i]?.role === 'restriction')
  )
    return gapOf(
      'no_restriction_span',
      'no restriction citation resolved onto executable source' +
        ('reason' in own ? ` (${own.detail})` : ''),
    )
  if ('reason' in own) return gapOf(own.reason, own.detail)
  const elsewhere = own.verified.find(s => s.commitSha !== intakeCommitSha)
  if (elsewhere !== undefined)
    return gapOf(
      'span_unverified',
      `${elsewhere.path}: resolved at ${elsewhere.commitSha}, not the pinned ${intakeCommitSha}`,
    )
  const entityGap = entityGapOf(reply, checks)
  if (entityGap !== null) return gapOf('entity_unnamed', entityGapText(entityGap))
  const shippedGap = shippedCredentialGapOf(reply, checks, premise.gatedCredential)
  if (shippedGap !== null) return gapOf('shipped_credential_unverified', shippedGap)
  const [first, ...rest] = own.verified
  return first === undefined
    ? gapOf('no_citation', 'no verified span')
    : { kind: 'convicted', spans: [first, ...rest] }
}

/**
 * An acquittal that owes nothing else. One of an observed increase in access stands only on a ceiling the host minted,
 * whatever the reviewer calls its citation. One that claims a policy disclaimer stands only on the check's report that quotes the
 * boundary the text disclaims: untrusted repository text never acquits on the reviewer's word.
 */
function settleAcquittal(
  open: Extract<ConvictionSettlement, { kind: 'gap' }>,
  {
    reply: { policyDisclaimerCitations },
    premise: { acquittalObligation },
    spanClaim,
  }: ConvictionInput & { readonly spanClaim: SpanClaimFinding },
): ConvictionSettlement {
  if (
    acquittalObligation === 'privilege_ceiling' &&
    (spanClaim.kind !== 'consistent' || !spanClaim.verifiedCeiling)
  )
    return {
      kind: 'gap',
      reason: 'acquittal_privilege_ceiling_unverified',
      detail:
        'no cited line was verified as a ceiling' +
        (spanClaim.kind === 'consistent' ? '' : `: ${spanClaim.detail}`),
    }
  if (policyDisclaimerCitations.length === 0) return open
  if (spanClaim.kind === 'consistent' && spanClaim.disclaimedBoundaryQuote !== undefined) {
    const at = policyDisclaimerCitations.map(c => `${c.path}:${c.startLine}-${c.endLine}`)
    const quote = JSON.stringify(spanClaim.disclaimedBoundaryQuote)
    return { ...open, detail: `${open.detail}: ${at.join(', ')} disclaims ${quote}` }
  }
  return {
    kind: 'gap',
    reason: 'acquittal_policy_disclaimer_unverified',
    detail: spanClaim.kind === 'consistent' ? 'the check quoted no boundary' : spanClaim.detail,
  }
}

/** The ONE conviction gate (pure) the Tier 2 mint settles behind: `convicted` only on every condition above it. */
export function settleAdjudicatedConviction(
  input: ConvictionInput & { readonly spanClaim: SpanClaimFinding },
): ConvictionSettlement {
  const argued = convictionBeforeSpanClaimOf(input)
  const { spanClaim } = input
  if (argued.kind === 'gap')
    return argued.reason === 'label_intentionally_open' ? settleAcquittal(argued, input) : argued
  switch (spanClaim.kind) {
    case 'consistent':
      return argued
    case 'contradicted':
      return { kind: 'gap', reason: 'span_claim_mismatch', detail: spanClaim.detail }
    case 'not_established':
      return { kind: 'gap', reason: 'span_claim_not_established', detail: spanClaim.detail }
    case 'decode_failed':
      return { kind: 'gap', reason: 'span_claim_decode_failed', detail: spanClaim.detail }
    default:
      return assertNever(spanClaim, 'SpanClaimFinding')
  }
}
