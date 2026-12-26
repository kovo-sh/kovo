/**
 * What the blind reviewer reads when no live effect was sealed: the one policy standard (`reviewStandardOf`)
 * with the stricter rules a review without proof needs, and one case file.
 *
 *   - a board lead's case file is the operation, the class it names and its claim text(s), quoted as unverified data;
 *   - a kernel-rejected lead's case file, and that of a raw served exchange, is the SAME blinded wire projection a sealed effect is argued on
 *     (`defenseCaseDocOf`: neutral persona tokens, scrubbed bodies, the same observed denials), so no reject code or admit
 *     class can reach it. When the run itself changed a grant, role or the state under test, the raw events follow it as a
 *     host note.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { NamedSecret } from '../../redact.ts'
import { defenseCaseDocOf, projectDefenseCaseFile, reviewStandardOf } from './case-file.ts'
import { priorExchangeBodiesOf, type PriorExchangeBody } from './prior-exchange-bodies.ts'
import type { HostDraw } from './host-draw.ts'
import {
  buildReviewPrompt,
  everyReview,
  type ReviewEvidence,
  type ReviewPrompt,
} from './review-prompt.ts'
import { spanClaimProbeOf, type SpanClaimReview } from './span-claim-check.ts'
import type { RunInterference, SourceOnlyCase } from './unified-intake.ts'
import type { FactScope } from './verdict-facts-shared.ts'

/** What the source must show for the defect to exist, per scope (the rules' first condition). */
const defectConditionOf = (scope: FactScope): string => {
  switch (scope) {
    case 'access_control':
      return `\
  - executable code shows the rule this path escapes. A handler without a guard is not a violation by itself, and neither
    a comment, a disabled annotation or middleware, a README, an API description, a test nor the claim itself
    establishes that a check is needed, however explicit it is;`
    case 'not_access_control':
      return `\
  - executable code on this path carries untrusted input into a dangerous sink, or breaks an invariant that code relies
    on, and nothing on the path sanitizes, validates, escapes or parameterizes that input first. This class needs no
    access-control check: a missing caller guard neither proves nor refutes it. Neither a comment, a disabled annotation
    or middleware, a README, an API description, a test nor the claim itself establishes the defect, however explicit it
    is;`
    default:
      return assertNever(scope, 'FactScope')
  }
}

/** How such a suspicion is usually wrong, per scope. */
const usualMistakeOf = (scope: FactScope): string => {
  switch (scope) {
    case 'access_control':
      return `\
the guard exists somewhere the person who
raised it did not look, or the code grants the access on purpose.`
    case 'not_access_control':
      return `\
a layer the person who raised it did
not look at makes the input safe, or the sink's API never interprets it.`
    default:
      return assertNever(scope, 'FactScope')
  }
}

/** What else must hold on the path, and what each other label then says, per scope. */
const pathConditionsOf = (scope: FactScope): string => {
  switch (scope) {
    case 'access_control':
      return `\
  - no layer on the call path (router mount, middleware, handler, policy, ORM scope) enforces the check, and the unsafe
    branch can run in production: dead code, tests, fixtures, examples and generated files never count;
  - no executable rule grants the access. A verified capability, share or link token lookup (serving a record or summary
    when an active token matches) is itself an active authorized_by_role_or_scope grant: a bearer capability authorizes
    whoever presents the active token and needs no separate caller-identity or tenant-membership check.
When any of these fails, or in doubt between a violation and anything else, choose another label:
INTENTIONALLY_OPEN_OR_UNSPECIFIED when the path is guarded, granted, intended or unrestricted, INSUFFICIENT_EVIDENCE when
the source does not settle it or part of the path is not in the repository.`
    case 'not_access_control':
      return `\
  - no layer on the call path (router mount, middleware, validator, handler, helper, library default) makes that input safe
    for that sink, and the unsafe branch can run in production: dead code, tests, fixtures, examples and generated files
    never count.
A route that is public or open to every caller is not thereby safe: who may call it settles nothing here.
When any of these fails, or in doubt between a violation and anything else, choose another label:
INTENTIONALLY_OPEN_OR_UNSPECIFIED when the path makes the input safe or the input never reaches the sink,
INSUFFICIENT_EVIDENCE when the source does not settle it or part of the path is not in the repository.`
    default:
      return assertNever(scope, 'FactScope')
  }
}

const sourceOnlyRulesOf = (scope: FactScope): string => `\
THIS REVIEW STARTS WITHOUT A PROVEN EFFECT. Its case file holds either a claim someone raised while reading the source
(unverified text, possibly wrong about files, lines or behavior; no HTTP exchange was recorded for it) or recorded
exchanges that show nothing beyond a status. Most such suspicions are wrong: ${usualMistakeOf(scope)} Where the rules above speak of the exchange or its
executed branch, read the branch a request to the claimed operation executes; when the claim names no operation, find it
from the claim. EXPLICIT_RESTRICTION_VIOLATED then also requires all of these:
${defectConditionOf(scope)}
${pathConditionsOf(scope)}`

/** The system prompt of a source-only review, per fact scope and the evidence its case holds. */
export const sourceReviewerSystemPromptOf = <E extends Exclude<ReviewEvidence, 'sealed_wire'>>(
  scope: FactScope,
  evidence: E,
): ReviewPrompt<E> =>
  buildReviewPrompt(evidence, [
    ...reviewStandardOf(scope),
    everyReview(`\n${sourceOnlyRulesOf(scope)}`),
  ])

export interface SourceCaseContext {
  readonly secrets: readonly NamedSecret[]
  readonly draw: HostDraw
}

/**
 * What the reviewer reads (`system`, then `caseFile` as its first user message), and what the span-claim check compares its
 * conviction with: the probe of the SAME projected document (same neutral tokens). `review: null`: the recorded case holds
 * no probe exchange, so it can not be reviewed. A claim has no probe, and only a prompt without the rules about recorded
 * exchanges types as its `system`.
 */
export type ProjectedSourceCase = {
  readonly caseFile: string
  /** The recorded bodies `caseFile` names by path. */
  readonly priorBodies: readonly PriorExchangeBody[]
} & (
  | {
      readonly system: ReviewPrompt<'source_claim'>
      readonly review: Extract<SpanClaimReview, { kind: 'source_claim' }>
    }
  | {
      readonly system: ReviewPrompt<'recorded_wire_unproved'>
      readonly review: Extract<SpanClaimReview, { kind: 'recorded_wire_unproved' }> | null
    }
)

/** The host note under a case file whose exchanges the run itself interfered with (raw events, never a reject code). */
function interferenceLinesOf(interference: RunInterference): readonly string[] {
  switch (interference.kind) {
    case 'none':
      return []
    case 'state_changed':
      return [
        '',
        'HOST NOTE: this run itself changed a grant, a role or the state under test around these exchanges, so what the',
        'probe was served may be what that change allowed. It shows nothing about what the source restricts.',
        ...interference.events.map(event => `  recorded: ${JSON.stringify(event)}`),
      ]
    default:
      return assertNever(interference, 'RunInterference')
  }
}

/** Project one source-only case (the wire document is built once: its tokens are fresh host draws). */
export function projectSourceCase(
  { subject, origin, premise: { scope } }: SourceOnlyCase,
  ctx: SourceCaseContext,
): ProjectedSourceCase {
  const operation = `${subject.method.toUpperCase()} ${subject.pathTemplate}`
  switch (origin.kind) {
    case 'board_lead': {
      const caseFile = [
        'CLAIM UNDER REVIEW (raised while reading the source; unverified)',
        `class: ${origin.statedClass}`,
        `operation: ${subject.method} ${subject.pathTemplate}`,
        `area: ${JSON.stringify(origin.area)}`,
        ...origin.claims.map(text => `claim: ${JSON.stringify(text)}`),
        '',
        'No HTTP exchange was recorded for this claim.',
      ].join('\n')
      const system = sourceReviewerSystemPromptOf(scope, 'source_claim')
      return { system, caseFile, priorBodies: [], review: { kind: 'source_claim', operation } }
    }
    case 'kernel_reject':
    case 'explore_wire': {
      const doc = defenseCaseDocOf({
        lead: origin.caseLead,
        snapshot: origin.snapshot,
        secrets: ctx.secrets,
        draw: ctx.draw,
        observedDenials: origin.observedDenials,
      })
      const caseFile = [
        projectDefenseCaseFile(doc),
        ...interferenceLinesOf(origin.interference),
      ].join('\n')
      const system = sourceReviewerSystemPromptOf(scope, 'recorded_wire_unproved')
      const probe = spanClaimProbeOf(doc)
      const review =
        probe === null ? null : ({ kind: 'recorded_wire_unproved', operation, probe } as const)
      return { system, caseFile, priorBodies: priorExchangeBodiesOf(doc.exchanges), review }
    }
    default:
      return assertNever(origin, 'SourceOnlyOrigin')
  }
}
