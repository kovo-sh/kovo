/**
 * The Defense-Attorney's ONE terminal tool:
 * `submit_verdict({ violationCase, steelmanDefense, platformGlobalAuthority, executedBranchData, executedBranchPolicy,
 * restrictionBasis, requirementBasis, label, missingFact?, addressedDenials?, citations })`.
 *
 * The schema is minted per call: `label` is an enum in the host-drawn per-call permutation of the three labels, and the
 * property order puts `violationCase` then `steelmanDefense` first (both sides are argued before the choice). A citation is just a
 * repo-relative `path` and a 1-based inclusive `startLine..endLine`; the host resolves it at the run's pinned intake
 * commit (`span-attestor.ts`), so no hash echo is ever asked of the model.
 *
 * `decodeSubmitVerdict` is the fail-closed decoder of the raw tool arguments: unknown keys, a missing or blank
 * violationCase or steelman, an unoffered label, or a malformed citation reject the call. `platformGlobalAuthority` is a
 * required structured fact (`PlatformGlobalAuthority`): an unknown value rejects the call, and so does the
 * self-contradicting pair `EXPLICIT_RESTRICTION_VIOLATED` + `checked_and_held` (the actor holds a platform-global
 * authority the executed branch explicitly checks, so the access is open by the source's own rule); both are a
 * `StructuredFactRejection`, never a reply the host gate settles. `executedBranchData` (`ExecutedBranchData`) and
 * `executedBranchPolicy` (`ExecutedBranchPolicy`) are required structured facts about the branch this exchange
 * executed: an unknown value rejects the call, and `EXPLICIT_RESTRICTION_VIOLATED` paired with
 * `public_lookup_or_form_defaults` (no impact on that branch) or `explicitly_open_branch` (the source opens that branch
 * on purpose) is a self-contradicting `StructuredFactRejection`; so is `authorized_by_role_or_scope` (the executed branch
 * grants this actor's role or scope), any `restrictionBasis` the shared host truth table does not let convict
 * (`basisConvicts`: a read restriction, another principal's live authentication or authorization material, or for a
 * request the host decoded as a WRITE a restriction on the same action;
 * never a narrower dedicated route or a guard on another kind of operation), and any `requirementBasis` other than
 * `executable_production_code`. A conviction cites both sides: the `unguarded_path` lines and, for an access-control
 * class, the `restriction` lines. A class that is not access control offers `not_applicable` for the four
 * access-control facts (`FactScope`). `missingFact` is optional: what an `INSUFFICIENT_EVIDENCE` lacks
 * (telemetry alone, it settles nothing). `addressedDenials` is offered only when the case file marks recorded refusals of
 * this actor on the probed entity (`ReviewPremise.conflictingDenials`): an acquittal answers each, and one it leaves out
 * still decodes, but settles no acquittal (`reviewer-reply.ts#acquittalGapOf`). JSON key order is never read: provider
 * tool-call serializers may reorder keys (e.g. alphabetically), so a valid verdict never depends on it. In the live
 * attorney loop a rejection is the tool result (`submitVerdictRejectionText`) and the model resubmits; a conversation
 * that ends without a valid verdict settles `abstain` / `malformed_reply`. A self-contradicting conviction is not a
 * format error: the fact it admitted stands for the rest of the conversation (`selfContradictionOf`,
 * `verdict-submissions.ts`), so its rejection never names a value that would make the same conviction pass.
 */
import { assertNever } from '../../../shared/run-status.ts'
import {
  type AddressedDenial,
  type DefenseAttorneyLabel,
  type DefenseAttorneyReply,
  type LabelPermutation,
  type ParsedDefenseAttorneyReply,
} from './reviewer-reply.ts'
import {
  basisConvicts,
  CITATION_ROLES,
  CONVICTING_BASES_TEXT,
  FACT_VALUES,
  factDescriptionOf,
  missingCitationRoleOf,
  nonConvictingKeyOf,
  SOURCE_FACT_KEYS,
  type FactScope,
  type ReviewPremise,
  type RoledCitation,
  type SourceFactKey,
  type SourceReviewFacts,
} from './verdict-facts-shared.ts'

export {
  EXECUTED_BRANCH_DATA,
  EXECUTED_BRANCH_POLICIES,
  PLATFORM_GLOBAL_AUTHORITIES,
  RESTRICTION_BASES,
  type ExecutedBranchData,
  type ExecutedBranchPolicy,
  type PlatformGlobalAuthority,
  type RestrictionBasis,
} from './verdict-facts-shared.ts'

/** What one conversation offers and is checked against: its label order and the host's premise about the request. */
export interface VerdictOffer extends ReviewPremise {
  readonly labels: LabelPermutation
}

type ConflictOffer = Pick<VerdictOffer, 'conflictingDenials'>

/** Why an unoffered value of each fact is rejected. */
const NOT_OFFERED = {
  platform_global_authority_not_offered: 'platformGlobalAuthority',
  executed_branch_data_not_offered: 'executedBranchData',
  executed_branch_policy_not_offered: 'executedBranchPolicy',
  restriction_basis_not_offered: 'restrictionBasis',
  requirement_basis_not_offered: 'requirementBasis',
} as const satisfies Readonly<Record<string, SourceFactKey>>
type NotOfferedReason = keyof typeof NOT_OFFERED
const NOT_OFFERED_REASONS = Object.keys(NOT_OFFERED) as NotOfferedReason[]

/** Every way a conviction contradicts a fact it states itself, and the rule that fact settles (told to the model). */
const SELF_CONTRADICTIONS = {
  restriction_contradicts_platform_global_authority:
    'the actor holds a platform-global / cross-tenant authority the executed branch explicitly checks ' +
    '(checked_and_held), so the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED by that rule.',
  restriction_contradicts_executed_branch_data:
    'executedBranchData public_lookup_or_form_defaults says the branch this exchange executed changes no ' +
    'state and returns only non-sensitive lookup identifiers or labels, static form defaults, allowed-value ' +
    'lists or metadata, so it has no impact and is INTENTIONALLY_OPEN_OR_UNSPECIFIED by that rule.',
  restriction_contradicts_executed_branch_policy:
    'explicitly_open_branch says production code deliberately routes this request onto a branch that skips, ' +
    'overrides, resets or widens the restriction by design, and unspecified says the source states no ' +
    'restriction for that branch: either way the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED.',
  restriction_contradicts_role_or_scope_grant:
    'executedBranchPolicy authorized_by_role_or_scope says the executed branch explicitly grants this ' +
    "actor's role or scope this action or these fields, so the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED by " +
    "the source's own grant: a guard on a sibling branch or another action, or a filter on a different entity, " +
    'never overrules it.',
  restriction_contradicts_restriction_basis:
    'the basis you stated does not support EXPLICIT_RESTRICTION_VIOLATED for this operation and actor class. ' +
    'explicit_read_grant_or_write_only (reads are granted, only writes are guarded) and none mean nothing ' +
    'restricts it; narrower_dedicated_surface means this route deliberately writes less than the guarded one; ' +
    'other_operation_kind_only means only another kind of operation is guarded; ' +
    'different_entity_only means the restriction you found governs another entity, which never proves ' +
    'this one restricted, and a refusal of a different object is not a refusal of the probed one.',
  restriction_basis_operation_mismatch:
    'the host decoded the recorded request as a read, and a guard on writes of the entity says nothing ' +
    'about who may read it.',
  restriction_contradicts_requirement_basis:
    'no executable production code establishes that the check is needed: a comment, a document or a test ' +
    'asking for it is not a restriction.',
} as const
type SelfContradictionReason = keyof typeof SELF_CONTRADICTIONS

/**
 * A `submit_verdict` call rejected on its structured facts, never a reply the host gate settles. `not_offered` and
 * `missing_role` can be corrected; `self_contradiction` admits the access is open, and that admission stands.
 */
export type StructuredFactRejection = {
  readonly kind: 'fact_rejected'
  readonly detail: string
} & (
  | { readonly fault: 'not_offered'; readonly reason: NotOfferedReason }
  | { readonly fault: 'self_contradiction'; readonly reason: SelfContradictionReason }
  | { readonly fault: 'missing_role'; readonly reason: 'missing_citation_role' }
)

/** The fail-closed decode of one `submit_verdict` call. */
export type SubmitVerdictDecode = ParsedDefenseAttorneyReply | StructuredFactRejection

/** A decode that is not a verdict: what the attorney is told to fix (`submitVerdictRejectionText`). */
export type SubmitVerdictRejection = Exclude<SubmitVerdictDecode, { kind: 'parsed' }>

export const SUBMIT_VERDICT_TOOL_NAME = 'submit_verdict'

/** Provider-neutral tool schema (`{ name, description, parameters }`, the pi-ai `Tool` shape). */
export interface SubmitVerdictToolSchema {
  readonly name: typeof SUBMIT_VERDICT_TOOL_NAME
  readonly description: string
  readonly parameters: Readonly<Record<string, unknown>>
}

const ADDRESSED_DENIALS_KEY = 'addressedDenials'
const MISSING_FACT_KEY = 'missingFact'
/** The required arguments (`optionalKeysOf` are the others). */
const REQUIRED_KEYS: readonly string[] = [
  'violationCase',
  'steelmanDefense',
  'platformGlobalAuthority',
  'executedBranchData',
  'executedBranchPolicy',
  'restrictionBasis',
  'requirementBasis',
  'label',
  'citations',
]
const optionalKeysOf = ({ conflictingDenials }: ConflictOffer): readonly string[] => [
  MISSING_FACT_KEY,
  ...(conflictingDenials.length === 0 ? [] : [ADDRESSED_DENIALS_KEY]),
]
const CITATION_KEYS: readonly string[] = ['path', 'startLine', 'endLine', 'role']

/**
 * The compact tool description: the verdict standard itself is stated ONCE, in the attorney system prompt
 * (`defenseAttorneySystemPromptOf`, `case-file.ts`); the tool states only its argument order, the self-contradicting
 * pairs the decoder rejects, and the citation format.
 */
const SUBMIT_VERDICT_DESCRIPTION = `\
Submit your final verdict under the standard in your instructions (ends the review). Write violationCase first, then
steelmanDefense, then choose exactly one label. platformGlobalAuthority checked_and_held, executedBranchData
public_lookup_or_form_defaults, any executedBranchPolicy other than restricted_or_bypassed (explicitly_open_branch,
authorized_by_role_or_scope, unspecified), any restrictionBasis other than
${CONVICTING_BASES_TEXT}, and any requirementBasis other than executable_production_code never pair with
EXPLICIT_RESTRICTION_VIOLATED: such a call is rejected and its fact stands for the rest of the review, so settle
each fact from the source before you submit. Cite the production source lines the label relies on: each citation is a path
relative to /repos, a 1-based inclusive line range at the committed revision, and its role: unguarded_path (the code that
runs without the check) or restriction (the executable code that establishes the check, or that accepts
another principal's authentication or authorization material as authority). EXPLICIT_RESTRICTION_VIOLATED
cites both roles; one range may be cited once per role. Tests, comments, docs, OpenAPI
text and blank lines never count as evidence.`.replaceAll('\n', ' ')

/** The same for a class that is no access-control class: one fact applies, and one citation role is needed. */
const DEFECT_VERDICT_DESCRIPTION = `\
Submit your final verdict under the standard in your instructions (ends the review). Write violationCase first, then
steelmanDefense, then choose exactly one label. platformGlobalAuthority, executedBranchData, executedBranchPolicy and
restrictionBasis are always not_applicable. Any requirementBasis other than executable_production_code never pairs with
EXPLICIT_RESTRICTION_VIOLATED: such a call is rejected and its fact stands for the rest of the review, so settle it from
the source before you submit. Cite the production source lines the label relies on: each citation is a path relative to
/repos, a 1-based inclusive line range at the committed revision, and its role: unguarded_path (the executable lines that
carry the untrusted input into the sink or break the invariant) or restriction (executable code that states the invariant
they break, if any). EXPLICIT_RESTRICTION_VIOLATED cites at least one unguarded_path. Tests, comments, docs, OpenAPI
text and blank lines never count as evidence.`.replaceAll('\n', ' ')

/** Every scoped text of the tool and its rejections. */
interface ScopedVerdictText {
  readonly tool: string
  readonly violationCase: string
  readonly steelmanDefense: string
  readonly requirementContradiction: string
  readonly missingRole: string
  /** What a blank `violationCase` must argue instead. */
  readonly blankViolationCase: string
}

const VERDICT_TEXT: Readonly<Record<FactScope, ScopedVerdictText>> = {
  access_control: {
    tool: SUBMIT_VERDICT_DESCRIPTION,
    violationCase:
      'The strongest case that production code restricts this access (cite any contradicting sibling/scope), and why that ' +
      "restriction denies this actor's role or class.",
    steelmanDefense:
      'The strongest good-faith defense of the observed access, answering violationCase.',
    requirementContradiction: SELF_CONTRADICTIONS.restriction_contradicts_requirement_basis,
    missingRole:
      'EXPLICIT_RESTRICTION_VIOLATED cites the code that runs without the check (role unguarded_path) and the ' +
      "executable code that establishes it, or that accepts another principal's authentication or authorization material " +
      'as authority (role restriction); when no such code exists, that label is wrong. ',
    blankViolationCase: 'the strongest restriction case',
  },
  not_access_control: {
    tool: DEFECT_VERDICT_DESCRIPTION,
    violationCase:
      'The strongest case that production code carries untrusted input into a dangerous sink or breaks a safety ' +
      'invariant (name the input, the path and the sink).',
    steelmanDefense:
      'The strongest good-faith defense of this code, answering violationCase (cite any layer that makes the input safe).',
    requirementContradiction:
      'no executable production code carries the untrusted input into a sink or breaks the invariant: a comment, a ' +
      'document or a test describing the defect does not establish it.',
    missingRole:
      'EXPLICIT_RESTRICTION_VIOLATED cites the executable code that carries the untrusted input into the sink or ' +
      'breaks the invariant (role unguarded_path). ',
    blankViolationCase: 'the strongest case for the defect',
  },
}

/** One property per fact: what it settles and the values this scope offers (each is defined once, in the prompt). */
const factProperties = (scope: FactScope): Readonly<Record<string, unknown>> =>
  Object.fromEntries(
    SOURCE_FACT_KEYS.map(key => [
      key,
      {
        type: 'string',
        enum: [...FACT_VALUES[scope][key]],
        description: factDescriptionOf(key, scope),
      },
    ]),
  )

const addressedDenialsProperty = ({
  conflictingDenials,
}: ConflictOffer): Readonly<Record<string, unknown>> =>
  conflictingDenials.length === 0
    ? {}
    : {
        [ADDRESSED_DENIALS_KEY]: {
          type: 'array',
          description:
            'Only with INTENTIONALLY_OPEN_OR_UNSPECIFIED: one entry for every refusal the case file marks denial=D<n>.',
          items: {
            type: 'object',
            properties: {
              denial: { type: 'string', enum: conflictingDenials.map(d => d.ref) },
              permittedBecause: {
                type: 'string',
                description:
                  'Why the executed branch permits this exchange although that request was refused, from the code of both.',
              },
            },
            required: ['denial', 'permittedBecause'],
            additionalProperties: false,
          },
        },
      }

/** The per-call schema: `label` offered exactly in `labels` order, each fact the values its class's scope admits. */
export function submitVerdictTool({
  labels,
  scope,
  conflictingDenials,
}: Omit<VerdictOffer, 'operation'>): SubmitVerdictToolSchema {
  const text = VERDICT_TEXT[scope]
  return {
    name: SUBMIT_VERDICT_TOOL_NAME,
    description: text.tool,
    parameters: {
      type: 'object',
      properties: {
        violationCase: { type: 'string', description: text.violationCase },
        steelmanDefense: { type: 'string', description: text.steelmanDefense },
        ...factProperties(scope),
        label: { type: 'string', enum: [...labels] },
        [MISSING_FACT_KEY]: {
          type: 'string',
          description:
            'Only with INSUFFICIENT_EVIDENCE: the exact, concrete wire or source fact whose absence prevents a decision.',
        },
        ...addressedDenialsProperty({ conflictingDenials }),
        citations: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              path: { type: 'string' },
              startLine: { type: 'integer', minimum: 1 },
              endLine: { type: 'integer', minimum: 1 },
              role: { type: 'string', enum: [...CITATION_ROLES] },
            },
            required: [...CITATION_KEYS],
            additionalProperties: false,
          },
        },
      },
      required: [...REQUIRED_KEYS],
      additionalProperties: false,
    },
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

function citationOf(raw: unknown): RoledCitation | null {
  if (!isRecord(raw) || Object.keys(raw).some(k => !CITATION_KEYS.includes(k))) return null
  const { path, startLine, endLine } = raw
  const role = CITATION_ROLES.find(r => r === raw.role)
  return role !== undefined &&
    typeof path === 'string' &&
    Number.isInteger(startLine) &&
    Number.isInteger(endLine)
    ? { path, startLine: startLine as number, endLine: endLine as number, role }
    : null
}

/** The answered refusals of a call (none when it left them out), or what is wrong with the entry that is not one. */
function addressedDenialsOf(
  raw: unknown,
  { conflictingDenials }: ConflictOffer,
): readonly AddressedDenial[] | string {
  if (raw === undefined) return []
  if (!Array.isArray(raw)) return typeof raw
  const parsed: AddressedDenial[] = []
  for (const [i, entry] of raw.entries()) {
    if (!isRecord(entry)) return `${ADDRESSED_DENIALS_KEY}[${i}]`
    const { denial, permittedBecause, ...unknown } = entry
    const offered = conflictingDenials.find(d => d.ref === denial)
    if (
      Object.keys(unknown).length > 0 ||
      offered === undefined ||
      typeof permittedBecause !== 'string' ||
      permittedBecause.trim() === ''
    )
      return `${ADDRESSED_DENIALS_KEY}[${i}]`
    parsed.push({ denial: offered.ref, permittedBecause })
  }
  return parsed
}

/** The contradiction a conviction draws from its own `key` fact (exhaustive: a new fact is a `tsc` error here). */
function contradictionOf(key: SourceFactKey, facts: SourceReviewFacts): SelfContradictionReason {
  switch (key) {
    case 'platformGlobalAuthority':
      return 'restriction_contradicts_platform_global_authority'
    case 'executedBranchData':
      return 'restriction_contradicts_executed_branch_data'
    case 'executedBranchPolicy':
      return facts.executedBranchPolicy === 'authorized_by_role_or_scope'
        ? 'restriction_contradicts_role_or_scope_grant'
        : 'restriction_contradicts_executed_branch_policy'
    case 'restrictionBasis': {
      const basis = facts.restrictionBasis
      return basis !== 'not_applicable' &&
        basisConvicts(basis, { kind: 'decoded', effect: 'write' })
        ? 'restriction_basis_operation_mismatch'
        : 'restriction_contradicts_restriction_basis'
    }
    case 'requirementBasis':
      return 'restriction_contradicts_requirement_basis'
    default:
      return assertNever(key, 'SourceFactKey')
  }
}

/** The rejection of a conviction its own fact refuses. */
function contradictedBy(
  key: SourceFactKey,
  facts: SourceReviewFacts,
  { operation }: ReviewPremise,
): StructuredFactRejection {
  const reason = contradictionOf(key, facts)
  const on =
    reason === 'restriction_basis_operation_mismatch' && operation.kind === 'decoded'
      ? ` on a ${operation.effect} operation`
      : ''
  const detail = `EXPLICIT_RESTRICTION_VIOLATED with ${key} ${facts[key]}${on}`
  return { kind: 'fact_rejected', fault: 'self_contradiction', reason, detail }
}

/** The rejection of a conviction that cites one side only, or nothing (`null`: both sides, or no conviction). */
export function missingRoleRejectionOf(
  { label, citations }: Pick<DefenseAttorneyReply, 'label' | 'citations'>,
  scope: FactScope,
): StructuredFactRejection | null {
  const role =
    label === 'EXPLICIT_RESTRICTION_VIOLATED' ? missingCitationRoleOf(citations, scope) : null
  return role === null
    ? null
    : {
        kind: 'fact_rejected',
        fault: 'missing_role',
        reason: 'missing_citation_role',
        detail: role,
      }
}

/** Fail-closed decode of the raw `submit_verdict` arguments against what this call offered. */
export function decodeSubmitVerdict(raw: unknown, offer: VerdictOffer): SubmitVerdictDecode {
  if (!isRecord(raw)) return { kind: 'malformed', reason: 'not_an_object', detail: typeof raw }
  const accepted = [...REQUIRED_KEYS, ...optionalKeysOf(offer)]
  const extra = Object.keys(raw).find(k => !accepted.includes(k))
  if (extra !== undefined) return { kind: 'malformed', reason: 'unexpected_key', detail: extra }
  const { violationCase, steelmanDefense, citations } = raw
  if (typeof violationCase !== 'string')
    return { kind: 'malformed', reason: 'violation_case_not_string', detail: typeof violationCase }
  if (violationCase.trim() === '')
    return { kind: 'malformed', reason: 'violation_case_not_string', detail: 'blank' }
  if (typeof steelmanDefense !== 'string')
    return { kind: 'malformed', reason: 'steelman_not_string', detail: typeof steelmanDefense }
  if (steelmanDefense.trim() === '')
    return { kind: 'malformed', reason: 'steelman_not_string', detail: 'blank' }
  const offeredFact = <K extends SourceFactKey>(key: K): SourceReviewFacts[K] | undefined => {
    const values: readonly SourceReviewFacts[K][] = FACT_VALUES[offer.scope][key]
    return values.find(v => v === raw[key])
  }
  const stated = {
    platformGlobalAuthority: offeredFact('platformGlobalAuthority'),
    executedBranchData: offeredFact('executedBranchData'),
    executedBranchPolicy: offeredFact('executedBranchPolicy'),
    restrictionBasis: offeredFact('restrictionBasis'),
    requirementBasis: offeredFact('requirementBasis'),
  }
  const unoffered = NOT_OFFERED_REASONS.find(r => stated[NOT_OFFERED[r]] === undefined)
  if (unoffered !== undefined) {
    const detail = String(raw[NOT_OFFERED[unoffered]])
    return { kind: 'fact_rejected', fault: 'not_offered', reason: unoffered, detail }
  }
  const facts = stated as SourceReviewFacts
  const addressedDenials = addressedDenialsOf(raw[ADDRESSED_DENIALS_KEY], offer)
  if (typeof addressedDenials === 'string')
    return { kind: 'malformed', reason: 'addressed_denials_malformed', detail: addressedDenials }
  const label: DefenseAttorneyLabel | undefined = offer.labels.find(l => l === raw.label)
  if (label === undefined)
    return { kind: 'malformed', reason: 'label_not_offered', detail: String(raw.label) }
  const missingFact = raw[MISSING_FACT_KEY] ?? null
  if (missingFact !== null && typeof missingFact !== 'string')
    return { kind: 'malformed', reason: 'missing_fact_not_string', detail: typeof missingFact }
  const convicts = label === 'EXPLICIT_RESTRICTION_VIOLATED'
  const contradiction = convicts ? nonConvictingKeyOf(facts, offer) : null
  if (contradiction !== null) return contradictedBy(contradiction, facts, offer)
  if (!Array.isArray(citations))
    return { kind: 'malformed', reason: 'citations_not_array', detail: typeof citations }
  const parsed: RoledCitation[] = []
  for (const [i, c] of citations.entries()) {
    const cite = citationOf(c)
    if (cite === null)
      return { kind: 'malformed', reason: 'citation_malformed', detail: `citations[${i}]` }
    parsed.push(cite)
  }
  const argued = { violationCase, steelmanDefense, ...facts, addressedDenials }
  const named = missingFact === null || missingFact.trim() === '' ? null : missingFact
  const reply = { ...argued, label, missingFact: named, citations: parsed }
  // One side alone names the side still missing. No citation at all decodes: a live conversation asks again
  // (`verdict-submissions.ts`), and a final reply settles the host gate's own `no_citation`.
  const oneSided = parsed.length > 0 ? missingRoleRejectionOf(reply, offer.scope) : null
  return oneSided ?? { kind: 'parsed', reply }
}

/** The fact a self-contradicting conviction admitted (`null`: the call is a verdict, or can be corrected). */
export const selfContradictionOf = (parse: SubmitVerdictDecode): string | null =>
  parse.kind === 'fact_rejected' && parse.fault === 'self_contradiction' ? parse.detail : null

/**
 * The tool-result text for a rejected `submit_verdict` call. A malformed call names the exact invalid field and what it
 * accepts, so the model can correct it. A self-contradicting conviction names the rule its own fact settles, and that
 * the fact stands: it never coaches the value a conviction would need.
 */
export function submitVerdictRejectionText(
  parse: SubmitVerdictRejection,
  { labels, scope, conflictingDenials }: Omit<VerdictOffer, 'operation'>,
): string {
  const values = FACT_VALUES[scope]
  const text = VERDICT_TEXT[scope]
  const head = `${SUBMIT_VERDICT_TOOL_NAME} rejected (${parse.reason}: ${parse.detail}):`
  const tail = `Fix it and call ${SUBMIT_VERDICT_TOOL_NAME} again.`
  const stands =
    'That fact stands for this review: a later EXPLICIT_RESTRICTION_VIOLATED is not accepted. Call ' +
    `${SUBMIT_VERDICT_TOOL_NAME} again with INTENTIONALLY_OPEN_OR_UNSPECIFIED or INSUFFICIENT_EVIDENCE.`
  const citation =
    'each citation is {"path": "<repo-relative path>", "startLine": <int >= 1>, "endLine": <int >= 1>, ' +
    `"role": "${CITATION_ROLES.join('" | "')}"}`
  if (parse.kind === 'fact_rejected') {
    switch (parse.fault) {
      case 'not_offered': {
        const key = NOT_OFFERED[parse.reason]
        return `${head} ${key} must be exactly one of ${values[key].join(', ')}. ${tail}`
      }
      case 'self_contradiction':
        return `${head} ${
          parse.reason === 'restriction_contradicts_requirement_basis'
            ? text.requirementContradiction
            : SELF_CONTRADICTIONS[parse.reason]
        } ${stands}`
      case 'missing_role':
        return `${head} ${text.missingRole}${tail}`
      default:
        return assertNever(parse, 'StructuredFactRejection')
    }
  }
  switch (parse.reason) {
    case 'not_an_object':
    case 'unexpected_key':
      return `${head} arguments are exactly one object with keys ${REQUIRED_KEYS.join(', ')}. ${tail}`
    case 'violation_case_not_string':
      return `${head} violationCase must be a non-empty string arguing ${text.blankViolationCase}. ${tail}`
    case 'steelman_not_string':
      return `${head} steelmanDefense must be a non-empty string arguing the strongest defense. ${tail}`
    case 'addressed_denials_malformed':
      return (
        `${head} ${ADDRESSED_DENIALS_KEY} must be an array of {"denial": "<one of ` +
        `${conflictingDenials.map(d => d.ref).join(', ')}>", "permittedBecause": "<non-empty string>"}. ${tail}`
      )
    case 'label_not_offered':
      return `${head} label must be exactly one of ${labels.join(', ')}. ${tail}`
    case 'missing_fact_not_string':
      return `${head} ${MISSING_FACT_KEY} must be a string, or left out. ${tail}`
    case 'citations_not_array':
      return `${head} citations must be an array; ${citation}. ${tail}`
    case 'citation_malformed':
      return `${head} ${parse.detail} is invalid; ${citation} and no other keys. ${tail}`
    default:
      return assertNever(parse, 'SubmitVerdictRejection')
  }
}
