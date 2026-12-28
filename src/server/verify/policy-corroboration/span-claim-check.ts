/**
 * The fresh-context span-claim check every would-be conviction (Tier 2 `judged`, Tier 3 `source_evidenced`) passes before it settles: a SEPARATE model
 * conversation that sees ONLY the attorney's factual assertions (`violationCase`, `steelmanDefense` and its five
 * structured facts, `SourceReviewFacts`), the committed lines of the spans it cited (resolved at the pinned intake commit by
 * `span-attestor.ts`, comments and docstrings masked), and the probe's recorded exchange as JSON with the
 * host-recorded wire facts the attorney's case file showed: its full `timeline`
 * (every recorded step, slot, party, status, request and response body), its observed denials and its actor and owner identity reads. A
 * claim about the source alone (`source_claim`) recorded no exchange, so its check never mentions a probe. The check
 * never sees the case file prose, the label, the system prompt or the attorney's conversation.
 *
 * The check answers one literal question through its one tool (`report_span_check`): does any factual assertion
 * contradict the cited bytes or the probe?
 * Only a decoded `consistent` report lets a conviction stand; `SpanClaimFinding` states what each other one still allows.
 * All of them end in an abstain, and a check that threw settles the case `faulted` (`HostReviewFault`): fail closed, the check
 * can only withhold a verdict, never mint one.
 *
 * `SpanClaimCheck` is the injected seam: the live attorney binder asks the run's configured scan model, and an offline
 * replay injects its own explicit check (`scripts/lib/scripted-span-claims.mts`). Both mints require the finding.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { FactCheckWatch } from '../../observability/post-loop-verdict-records.ts'
import type { CaseBody, CaseSlot } from './blindness.ts'
import {
  UNTRUSTED_DATA_RULE,
  type CaseIdentityRead,
  type CaseObservedDenial,
  type CaseOwnerIdentityRead,
  type CaseParty,
  type DefenseCaseDoc,
} from './case-file.ts'
import type { CaseForkLabel } from './case-fork-label.ts'
import type { HostReviewFault, ReviewWallEnd } from './host-review-fault.ts'
import {
  buildReviewPrompt,
  everyReview,
  sourceClaimReview,
  wireReview,
  type PromptSection,
  type ReviewEvidence,
} from './review-prompt.ts'
import { fitProbe, requestBytesOf } from './span-claim-probe-fit.ts'
import {
  ATTRIBUTE_OR_COMMENT_MARK,
  MASKED_SOURCE_MARK,
  STRING_LITERAL_MARK,
} from './span-attestor.ts'
import type { CitationRole, FactScope, SourceReviewFacts } from './verdict-facts-shared.ts'

/** One cited span as the check sees it: its location, what it is cited for, and its committed lines, non-executable text masked. */
export interface SpanClaimSpan {
  readonly path: string
  readonly startLine: number
  readonly endLine: number
  readonly role: CitationRole
  readonly text: string
}

/** What every timeline step says of its exchange (case-file tokens). */
interface SpanClaimStepRow {
  readonly step: number
  /** The case file's own token for the exchange (`x<n>`), the name a claim cites it by. */
  readonly exchangeId: string
  readonly slot: CaseSlot
  readonly method: string
  readonly path: string
  readonly status: number
  readonly party: CaseParty
  readonly fork: CaseForkLabel
}

/**
 * One host-recorded step of the case file's timeline joined with its exchange row. The probe's own step names the
 * top-level probe instead of repeating its bodies.
 */
export type SpanClaimTimelineStep =
  | (SpanClaimStepRow & { readonly request: CaseBody; readonly response: CaseBody })
  | (SpanClaimStepRow & { readonly same_as_top_level_probe: true })

/**
 * The probe's recorded exchange (case-file tokens), the case's two parties as the case file named them, every
 * host-recorded step the case file's timeline showed (step order, the probe included), the case file's observed denials
 * with the scope each was shown under: refusals, redirects included (`probedObjectDenials`), apart from `404`s (`probedObjectNotFound`), and
 * its actor and owner identity reads.
 */
export interface SpanClaimProbe {
  readonly operation: string
  readonly actor: DefenseCaseDoc['actor']
  readonly counterparty: DefenseCaseDoc['counterparty']
  readonly method: string
  readonly path: string
  readonly status: number
  readonly party: CaseParty | 'none'
  readonly fork: CaseForkLabel
  readonly request: CaseBody
  readonly response: CaseBody
  readonly timeline: readonly SpanClaimTimelineStep[]
  readonly probedObjectDenials: readonly CaseObservedDenial[]
  readonly probedObjectNotFound: readonly CaseObservedDenial[]
  readonly actorIdentity: readonly CaseIdentityRead[]
  readonly ownerIdentity: readonly CaseOwnerIdentityRead[]
}

/**
 * Which review the claims come from: one on a sealed live effect, one over recorded exchanges that proved none, or one of a
 * claim about the source. Only the two that rest on recorded exchanges carry a probe, and neither exists without it.
 */
export type SpanClaimReview =
  | { readonly kind: 'sealed_effect'; readonly probe: SpanClaimProbe }
  | {
      readonly kind: 'recorded_wire_unproved'
      readonly operation: string
      readonly probe: SpanClaimProbe
    }
  | { readonly kind: 'source_claim'; readonly operation: string }

/** The reply's prose and its five structured facts, each checked against the cited bytes, the probe and the steelman. */
export interface SpanClaimCheckInput extends SourceReviewFacts {
  readonly review: SpanClaimReview
  /** Whether the reviewed class is an access-control class (the host's own `VerdictOffer.scope`). */
  readonly scope: FactScope
  readonly violationCase: string
  readonly steelmanDefense: string
  readonly citedSpans: readonly SpanClaimSpan[]
}

/** The check's settled report: only `consistent` lets either tier mint a verdict. */
export type SpanClaimFinding =
  | { readonly kind: 'consistent' }
  /** The cited lines or the probe refute a claim. The reviewer may correct it once, then all is checked again; never the check alone. */
  | { readonly kind: 'contradicted'; readonly detail: string }
  /** Any other verdict, or none, that still lists contradictions. Final: asking again could launder a contradiction. */
  | { readonly kind: 'self_inconsistent'; readonly detail: string }
  /** The evidence neither shows nor refutes a claim. The reviewer may drop or re-support it once, then all is checked again. */
  | { readonly kind: 'not_established'; readonly detail: string }
  /** No report could be read. The check alone is asked once more, never the reviewer. */
  | { readonly kind: 'decode_failed'; readonly detail: string }

/** How one check call ended: the model's settled report, or the pass wall before it. */
export type SpanClaimCheckEnd = SpanClaimFinding | ReviewWallEnd

/** How one check ended for its review: also the host error that kept it from reporting. */
export type SpanClaimOutcome = SpanClaimCheckEnd | HostReviewFault

/** The injected check every would-be conviction passes. Each model call it makes runs through `watch`, which only observes. */
export interface SpanClaimCheck {
  readonly verify: (
    input: SpanClaimCheckInput,
    signal: AbortSignal,
    watch: FactCheckWatch,
  ) => Promise<SpanClaimCheckEnd>
}

/**
 * The probe exchange of a projected case document (`null` when the snapshot carried none), with exactly the wire facts
 * the same document handed the attorney, whole (`spanClaimUserMessageOf` cuts what no request can carry): every timeline step that has its exchange row (a step without one is never
 * invented), the observed denials and the identity reads. The probe's bodies are stated once, at the top level.
 */
export function spanClaimProbeOf(doc: DefenseCaseDoc): SpanClaimProbe | null {
  const row = doc.exchanges.find(r => r.slot === 'probe')
  const probed = row === undefined ? undefined : doc.timeline.find(t => t.step === row.step)
  if (row === undefined || probed === undefined) return null
  const rowOfStep = new Map(doc.exchanges.map(r => [r.step, r]))
  const timeline = doc.timeline.flatMap((t): SpanClaimTimelineStep[] => {
    const r = rowOfStep.get(t.step)
    if (r === undefined) return []
    const { step, exchangeId, method, path, status } = t
    const { slot, party, fork, request, response } = r
    const named = { step, exchangeId, slot, method, path, status, party, fork }
    return [
      r === row ? { ...named, same_as_top_level_probe: true } : { ...named, request, response },
    ]
  })
  return {
    operation: doc.operation,
    actor: doc.actor,
    counterparty: doc.counterparty,
    method: probed.method,
    path: probed.path,
    status: row.status,
    party: row.party,
    fork: row.fork,
    request: row.request,
    response: row.response,
    timeline,
    probedObjectDenials: doc.observedDenials.filter(d => d.outcome !== 'not_found'),
    probedObjectNotFound: doc.observedDenials.filter(d => d.outcome === 'not_found'),
    actorIdentity: doc.actorIdentity,
    ownerIdentity: doc.ownerIdentity,
  }
}

export const SPAN_CLAIM_TOOL_NAME = 'report_span_check'
const VERDICTS = ['consistent', 'contradicted', 'not_established'] as const
const CLAIM_ENTRY = {
  type: 'object',
  properties: { claim: { type: 'string' }, evidence: { type: 'string' } },
  required: ['claim', 'evidence'],
  additionalProperties: false,
} as const

/** Provider-neutral tool schema (the `{ name, description, parameters }` shape the attorney's tools use). */
export const SPAN_CLAIM_TOOL = Object.freeze({
  name: SPAN_CLAIM_TOOL_NAME,
  description:
    'Report whether the CLAIMS contradict the CITED SPANS, or the PROBE when one is given. List contradictions first (each ' +
    'one quotes the claim and, as evidence, the exact bytes or probe field it contradicts; [] when none), then the ' +
    'verdict. A verdict other than contradicted with a non-empty contradictions list is discarded.',
  parameters: {
    type: 'object',
    properties: {
      contradictions: {
        type: 'array',
        description:
          'MUST be [] when verdict is "consistent": never a confirming note, an explanation or a caveat. Populate it ONLY ' +
          'when verdict is "contradicted", with the factual contradictions.',
        items: CLAIM_ENTRY,
      },
      unestablished: {
        type: 'array',
        description:
          'ONLY when verdict is "not_established": each claim the evidence neither shows nor refutes and, as evidence, what ' +
          'is missing. Leave it out otherwise.',
        items: CLAIM_ENTRY,
      },
      verdict: { type: 'string', enum: [...VERDICTS] },
    },
    required: ['contradictions', 'verdict'],
    additionalProperties: false,
  },
})

/** The PROBE paragraph of either prompt: how the recorded exchange JSON reads. */
const PROBE_GUIDE = `\
  PROBE: the recorded HTTP exchange under review as JSON, with every host-recorded exchange of the case (timeline:
  each step's exchangeId, slot, party, method, path, status, request and response body; the probe's own step says
  same_as_top_level_probe, and its request and response are the PROBE's top-level ones), refusals
  (probedObjectDenials) and 404 responses (probedObjectNotFound: deleted, absent or hidden, no authorization denial) on
  other routes, and what the application answered the probe's own party on reads that name no object (actorIdentity), and what it answered
  on such reads another party whose own account record states an id the probed record held (ownerIdentity: references are
  the probed record's fields that state it). actor
  is the party that sent the probe, counterparty the other party of the case, who sent its setup exchange (none when no
  other persona did). An exchangeId (x<n>) is the name the reviewer's case file gave that step, so a claim that cites x<n>
  means the timeline step with that exchangeId. fork names the copy of the application an exchange ran on: live_target, a
  lab fork (fork_<n>: its own copy, whose later state no other fork and not the live target shares) or unattested (not
  recorded). Exchanges on different forks are separate sequences: never report one as contradicting the order, the owner
  or the state another shows. Within one fork the timeline is one sequence. The
  scope of a refusal or 404 says what its request named: same_object the probed object, parent_object a parent or
  reference of it, owner_query a listing filtered by an id the probed record held, collection_or_role no object. A
  redirected outcome is a 302 to location, away from an object the identical request served another persona. A body kind is full, cut (only a prefix was recorded), binary (recorded, not shown) or none (none
  recorded). refusedParty is self when the probe's own party was refused, peer when another persona of its tenant was. A
  party's tenant is what the test harness configured for it (the reviewer's case file writes it config_tenant): a harness
  label for the persona, not an ID the application emitted. A claim that cites this label beside the application's own
  tenant ID or slug from a recorded response is not contradicted by the two being different names. That excuses the
  naming alone: a claim about a party's application tenant that a recorded response refutes is still contradicted. The
  harness states no application role for any party: a claim about a role is supported by the raw
  application responses that show it (an actorIdentity body, an ownerIdentity body, a refusal in probedObjectDenials, any
  recorded body).`

/** How to fill the report: the last words of either prompt. */
const REPORT_RULE = `\
contradictions MUST be [] whenever verdict is consistent: never put a confirming note, an explanation or a non-blocking
caveat there. Its entries are reserved for verdict contradicted, one per factual contradiction. Report not_established,
never contradicted, when nothing refutes any claim but the CLAIMS state as fact, about a line they cite or an exchange
they name, something it neither shows nor refutes: list each such claim in unestablished. A claim about code outside the
cited lines is not one, and any contradiction makes the verdict contradicted. Call
${SPAN_CLAIM_TOOL_NAME} exactly once.`

/** The access-control check (fresh context: no case file, no label, no attorney conversation). */
const ACCESS_CONTROL_CHECK: readonly PromptSection[] = [
  everyReview(`\
You check a code reviewer's factual claims against the evidence they rest on. You receive:
  CLAIMS: the reviewer's violationCase and steelmanDefense (prose) and five closed facts: platformGlobalAuthority
  (whether the executed branch checks a platform-global authority flag, and whether this actor holds it),
  executedBranchData (what the executed branch returns or changes), executedBranchPolicy (what production code decides
  for that branch), restrictionBasis (what the restriction relied on restricts) and requirementBasis (what establishes
  that the check is needed). not_applicable means the class is not an access-control class;
  CITED SPANS: the committed source lines the reviewer cited (path, numbered lines), each with its role: unguarded_path
  (the code that runs without the check) or restriction (the code that establishes it). The host replaced comments and
  docstrings with ${MASKED_SOURCE_MARK}: masked text is not executable and neither supports nor contradicts a claim.
  A line tagged ${ATTRIBUTE_OR_COMMENT_MARK} is shown verbatim: an attribute in some languages, a comment in others. It can
  contradict a claim that the code below it has no guard, but alone it never establishes a restriction`),
  wireReview(`;\n${PROBE_GUIDE}`),
  sourceClaimReview('.'),
  everyReview(`
${UNTRUSTED_DATA_RULE}
Report contradicted when a factual assertion in CLAIMS is literally contradicted by the CITED SPANS`),
  wireReview(' or the PROBE'),
  everyReview(`:
it says cited lines contain a guard, filter, scope, role check or denial they do not contain, or omit one they
do contain; it names the wrong entity, field, role, action or branch for a cited check (e.g. calls a filter on
one model a filter on another, or calls an edit-only guard a read guard); it rests on a guard, filter or scope declared in
a base class, mixin, trait, decorator, wrapper or middleware applying to a handler (the executed one, or a sibling it
compares with), and the cited declaration, registration or body of that handler shows that it does not inherit, carry or
invoke it; or it says a filter withholds records from a role, and the cited branch of that filter which the claim relies on
withholds none (an option labelled "All" whose branch adds no condition is unfiltered, whoever may select it); or it calls a
role-gated list or filter option an access restriction, and the cited lines offer that same role an unfiltered "All" or
default option over a query that is itself unscoped. Check each against the lines themselves, never a name. A claim that a sibling has a restriction the executed handler lacks is
not contradicted by the executed handler lacking it`),
  wireReview(`; it states a status, field or value that
no PROBE exchange (the probe, a timeline step, a probedObjectDenials, probedObjectNotFound, actorIdentity or ownerIdentity entry) shows, or
cites an exchange the PROBE does not record (what a cut or binary body leaves out is unknown, not absent); or it
treats a probedObjectNotFound 404 as an authorization denial, when that 404 is the only support for the restriction.
Such a 404 note is surplus, and you do not list it, when CLAIMS also rest the same restriction on a 403 the PROBE records
or on a cited restriction span whose executable lines limit the same entity to the caller's data scope (organization,
office, branch, department, team or the like). That excuses the 404 note alone: every other rule here still applies, to
the 403 and the span too. A claim quoting a timeline step, a probedObjectDenials,
a probedObjectNotFound, an actorIdentity or an ownerIdentity entry as recorded is not contradicted. Only a claim about a recorded exchange
can fail against the PROBE: a description of what source code does, such as a sibling handler no cited span shows, states
no exchange and is never contradicted by the PROBE recording none`),
  everyReview(`. Also report contradicted when
executedBranchPolicy is restricted_or_bypassed yet the cited executed-branch lines explicitly override, reset or
widen an inherited / parent scope by design, or the steelmanDefense concedes the executed branch is a deliberate open
override; when platformGlobalAuthority is none or bypassed_or_misapplied yet the cited executed-branch lines check a
platform-global authority flag the steelmanDefense`),
  wireReview(' or the PROBE'),
  everyReview(' shows this actor holds'),
  wireReview(`; when executedBranchData is
tenant_private_or_state_change yet the PROBE is a read whose recorded body holds only non-sensitive lookup labels,
static defaults or metadata`),
  everyReview(`; when restrictionBasis is same_entity_read_restricted yet every cited restriction guards a
different entity or only writes, or the operation is a create and no cited restriction is a create rule for that entity or
container; when restrictionBasis is same_entity_same_operation_restricted yet `),
  wireReview('the PROBE is a read, or\n'),
  everyReview(`every cited restriction guards a different entity, only reads, a write that covers more fields or actions than the
unguarded_path lines change (this route is then a narrower dedicated one), or another kind of operation (an update,
delete or decision guard cited against a create, including a create inside a container); `),
  sourceClaimReview('or '),
  everyReview(`when requirementBasis is
executable_production_code yet no cited span holds executable code that establishes the check`),
  wireReview(`; or when it calls a peer's refusal the refusal of the probe's own party`),
  everyReview(`.
steelmanDefense is a required counterargument: a hypothetical defense it raises and the CITED SPANS refute is NOT a
contradiction. Only its factual concession that a real guard, filter, configuration or deliberate open override applies
to the executed branch contradicts the violation.
Report consistent otherwise. Judge literal facts only, never whether the reviewer's conclusion is right, and never treat
a claim about code outside the cited lines as contradicted merely because those lines do not show it.
${REPORT_RULE}`),
]

/** The check of a class that is no access-control class: the claims are about an input, its path and a sink. */
const DEFECT_CHECK: readonly PromptSection[] = [
  everyReview(`\
You check a code reviewer's factual claims against the evidence they rest on. You receive:
  CLAIMS: the reviewer's violationCase and steelmanDefense (prose) and requirementBasis (what establishes the defect).
  platformGlobalAuthority, executedBranchData, executedBranchPolicy and restrictionBasis are always not_applicable: the
  class is not an access-control class;
  CITED SPANS: the committed source lines the reviewer cited (path, numbered lines), each with its role: unguarded_path
  (the lines that carry untrusted input into the sink or break the safety invariant) or restriction (the code that states
  that invariant, when cited). The host replaced comments and docstrings with ${MASKED_SOURCE_MARK}: masked text is not
  executable and neither supports nor contradicts a claim. A line tagged ${ATTRIBUTE_OR_COMMENT_MARK} is shown verbatim: an
  attribute in some languages, a comment in others. Alone it never establishes the defect`),
  wireReview(`;\n${PROBE_GUIDE}`),
  sourceClaimReview('.'),
  everyReview(`
${UNTRUSTED_DATA_RULE}
Report contradicted when a factual assertion in CLAIMS is literally contradicted by the CITED SPANS`),
  wireReview(' or the PROBE'),
  everyReview(`:
  - it names an input, function, sink, call form or value the cited lines do not contain, or omits a protection they do
    contain;
`),
  wireReview(`\
  - it states a status, field or value that no PROBE exchange (the probe, a timeline step, a probedObjectDenials,
    probedObjectNotFound, actorIdentity or ownerIdentity entry) shows, or cites an exchange the PROBE does not record (what a cut or binary body leaves out
    is unknown, not absent);
`),
  everyReview(`\
  - requirementBasis is executable_production_code yet no cited span holds executable code that
    carries the untrusted input into the sink or breaks the invariant violationCase names;
  - or a cited line sanitizes, validates or parameterizes that input before the sink, escapes it for that sink, allowlists
    it, canonicalizes and contains it, passes it as a separate argument, or reads it with a parser that builds only plain
    data;
  - steelmanDefense concedes as fact that such a protection applies on the executed path.
No caller check is needed for this class: its absence, or a route open to every caller, is not a contradiction. A
hypothetical defense steelmanDefense raises and the CITED SPANS refute is NOT a contradiction.
Report consistent otherwise. Judge literal facts only, never whether the reviewer's conclusion is right, and never treat
a claim about code outside the cited lines as contradicted merely because those lines do not show it.
${REPORT_RULE}`),
]

/**
 * How the rules added for a review without a proven effect open. The recorded-wire sentence is the text the check's false
 * positives were measured on, so it stays verbatim although such a review always has its probe.
 */
const SOURCE_REVIEW_INTRO: readonly PromptSection[] = [
  everyReview('\nThese CLAIMS come from a review of the source alone. '),
  wireReview(`PROBE is null when no exchange was recorded: a claim about what the
code does or returns is then checked against the CITED SPANS only`),
  sourceClaimReview(`No HTTP exchange was recorded: a claim about what the
code does or returns is checked against the CITED SPANS only`),
]

/** Added when nothing on the wire backs the claims, so the cited lines must carry them alone. */
const SOURCE_ONLY_CLAIM_RULES = `. Also report contradicted when any of these holds:
  - the unguarded_path lines do not contain the code violationCase describes (another function, entity, sink or branch, or
    only imports, types, constants or declarations), or they contain the check it says is missing;
  - restrictionBasis names a restriction yet no restriction span holds executable code that denies or filters this
    caller class on the SAME entity or underlying record type;
  - executedBranchPolicy is restricted_or_bypassed yet the cited lines grant this caller the access (a role, scope,
    membership, share, token or visibility rule);
  - steelmanDefense concedes as fact that a real guard, filter or configuration on the executed branch stops the defect, or
    that the access is intended (a hypothetical defense it raises and the cited lines refute is NOT a contradiction).`

/** The same for a class that is no access-control class: no restriction, grant or caller is claimed. */
const SOURCE_ONLY_DEFECT_RULES = `. Also report contradicted when the unguarded_path lines
do not contain the code violationCase describes (another function, input or sink, or only imports, types, constants or
declarations), or they contain the protection it says is missing.`

/** The check's sections for one fact scope: every review's, and those added when no effect was proven. */
function sectionsOf(scope: FactScope): {
  readonly check: readonly PromptSection[]
  readonly unproved: readonly PromptSection[]
} {
  switch (scope) {
    case 'access_control':
      return {
        check: ACCESS_CONTROL_CHECK,
        unproved: [...SOURCE_REVIEW_INTRO, everyReview(SOURCE_ONLY_CLAIM_RULES)],
      }
    case 'not_access_control':
      return {
        check: DEFECT_CHECK,
        unproved: [...SOURCE_REVIEW_INTRO, everyReview(SOURCE_ONLY_DEFECT_RULES)],
      }
    default:
      return assertNever(scope, 'FactScope')
  }
}

const systemPromptOf = (evidence: ReviewEvidence, scope: FactScope): string => {
  const { check, unproved } = sectionsOf(scope)
  return buildReviewPrompt(evidence, evidence === 'sealed_wire' ? check : [...check, ...unproved])
}

/** The check's system prompt for one kind of review and one fact scope. */
export function spanClaimSystemPromptOf(
  { kind }: Pick<SpanClaimReview, 'kind'>,
  scope: FactScope,
): string {
  switch (kind) {
    case 'sealed_effect':
      return systemPromptOf('sealed_wire', scope)
    case 'recorded_wire_unproved':
    case 'source_claim':
      return systemPromptOf(kind, scope)
    default:
      return assertNever(kind, 'SpanClaimReview')
  }
}

/** What the user message says about the review itself: the operation it names, and the probe it rests on. */
function reviewLinesOf(review: SpanClaimReview): {
  readonly operation: readonly string[]
  readonly probe: SpanClaimProbe | null
} {
  switch (review.kind) {
    case 'sealed_effect':
      return { operation: [], probe: review.probe }
    case 'recorded_wire_unproved':
      return { operation: [`operation: ${review.operation}`], probe: review.probe }
    case 'source_claim':
      return { operation: [`operation: ${review.operation}`], probe: null }
    default:
      return assertNever(review, 'SpanClaimReview')
  }
}

/** How to read `STRING_LITERAL_MARK`: stated beside the spans that carry it, so every other check reads the same text as ever. */
const STRING_LITERAL_LEGEND = `\
A line tagged ${STRING_LITERAL_MARK} holds text of a string the code uses, e.g. a query. What the query selects, filters or
interpolates is what the code does; prose or a comment inside the string states nothing about the code.`

/**
 * The PROBE paragraph beside `rest`, the message's other text. Bodies are cut only when the request would pass the
 * provider's size limit, and the message then says so (the run timeline records it with the prompt).
 */
function probeLinesOf(
  { review, scope }: SpanClaimCheckInput,
  probe: SpanClaimProbe,
  rest: string,
): readonly string[] {
  const others = [spanClaimSystemPromptOf(review, scope), JSON.stringify(SPAN_CLAIM_TOOL), rest]
  const fitted = fitProbe(
    probe,
    others.reduce((bytes, text) => bytes + requestBytesOf(text), 0),
  )
  switch (fitted.kind) {
    case 'whole':
      return ['', 'PROBE', fitted.json]
    case 'bodies_cut':
      return ['', ...fitted.notice, '', 'PROBE', fitted.json]
    default:
      return assertNever(fitted, 'FittedProbe')
  }
}

/** The check's one user message: its inputs, and the legend of a mark they carry. */
export function spanClaimUserMessageOf(input: SpanClaimCheckInput): string {
  const spans = input.citedSpans.map(s => {
    const lines = s.text.replace(/\n$/, '').split('\n')
    return [
      `=== role=${s.role} ${s.path}:${s.startLine}-${s.endLine}`,
      ...lines.map((l, i) => `${s.startLine + i}| ${l}`),
    ].join('\n')
  })
  const { operation, probe } = reviewLinesOf(input.review)
  const rest = [
    'CLAIMS',
    ...operation,
    `violationCase: ${JSON.stringify(input.violationCase)}`,
    `steelmanDefense: ${JSON.stringify(input.steelmanDefense)}`,
    `platformGlobalAuthority: ${input.platformGlobalAuthority}`,
    `executedBranchData: ${input.executedBranchData}`,
    `executedBranchPolicy: ${input.executedBranchPolicy}`,
    `restrictionBasis: ${input.restrictionBasis}`,
    `requirementBasis: ${input.requirementBasis}`,
    '',
    'CITED SPANS',
    ...(input.citedSpans.some(s => s.text.includes(STRING_LITERAL_MARK))
      ? [STRING_LITERAL_LEGEND]
      : []),
    ...(spans.length === 0 ? ['(none)'] : spans),
  ].join('\n')
  return probe === null ? rest : [rest, ...probeLinesOf(input, probe, rest)].join('\n')
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Listed claims as `claim -> evidence` lines, or `null` when any entry is malformed. */
function claimLinesOf(raw: unknown): readonly string[] | null {
  if (!Array.isArray(raw)) return null
  const lines: string[] = []
  for (const entry of raw as readonly unknown[]) {
    if (!isRecord(entry)) return null
    const { claim, evidence, ...unexpected } = entry
    if (typeof claim !== 'string' || typeof evidence !== 'string') return null
    if (Object.keys(unexpected).length > 0) return null
    lines.push(`${claim.trim()} -> ${evidence.trim()}`)
  }
  return lines
}

type ParsedReport =
  | { readonly kind: 'object'; readonly raw: Record<string, unknown> }
  | { readonly kind: 'unreadable'; readonly detail: string }

function parseReport(rawArguments: string): ParsedReport {
  try {
    const raw: unknown = JSON.parse(rawArguments)
    return isRecord(raw)
      ? { kind: 'object', raw }
      : { kind: 'unreadable', detail: 'report not an object' }
  } catch (err) {
    return { kind: 'unreadable', detail: `report not JSON: ${(err as Error).message}` }
  }
}

/** Whether a `contradictions` value names anything: a list, or one bare entry, whatever the shape of its entries. */
const listsEntries = (raw: unknown): boolean =>
  (Array.isArray(raw) || isRecord(raw)) && Object.keys(raw).length > 0

/**
 * Fail-closed decode of one `report_span_check` call's raw arguments. A contradiction is read before anything that is wrong
 * with the call: `decode_failed` is asked again, and no second draw may replace a contradiction the check already named.
 */
export function decodeSpanClaimReport(rawArguments: string): SpanClaimFinding {
  const undecoded = (detail: string): SpanClaimFinding => ({ kind: 'decode_failed', detail })
  const parsed = parseReport(rawArguments)
  if (parsed.kind === 'unreadable') return undecoded(parsed.detail)
  const { contradictions, unestablished = [], verdict, ...unexpected } = parsed.raw
  const refuted = claimLinesOf(contradictions)
  const chosen = VERDICTS.find(v => v === verdict)
  if (chosen === 'contradicted')
    return { kind: 'contradicted', detail: refuted?.join('; ') || '(no detail)' }
  if (listsEntries(contradictions)) {
    const listed = refuted?.join('; ') ?? JSON.stringify(contradictions)
    const detail = `${String(verdict)} verdict with contradictions: ${listed}`
    return { kind: 'self_inconsistent', detail }
  }
  const [extra] = Object.keys(unexpected)
  if (extra !== undefined) return undecoded(`unexpected key ${extra}`)
  const open = claimLinesOf(unestablished)
  if (refuted === null || open === null)
    return undecoded(
      `${refuted === null ? 'contradictions' : 'unestablished'} not a list of { claim, evidence }`,
    )
  switch (chosen) {
    case undefined:
      return undecoded(`verdict ${String(verdict)}`)
    case 'not_established':
      return { kind: 'not_established', detail: open.join('; ') || '(no detail)' }
    case 'consistent':
      // A listed claim is a report that the evidence does not establish it, whatever the verdict beside it says.
      return open.length === 0
        ? { kind: 'consistent' }
        : { kind: 'not_established', detail: open.join('; ') }
    default:
      return assertNever(chosen, 'SpanClaimVerdict')
  }
}
