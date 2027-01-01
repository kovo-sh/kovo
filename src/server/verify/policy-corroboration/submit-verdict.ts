/**
 * The Defense-Attorney's ONE terminal tool:
 * `submit_verdict({ violationCase, steelmanDefense, platformGlobalAuthority, executedBranchData, executedBranchPolicy,
 * restrictionBasis, requirementBasis, label, missingFact?, acquittalGrant?, primaryEntity?, effectDataClass?, citedDefectClass?,
 * addressedDenials?, citations, policyDisclaimerCitations? })`.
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
 * grants this actor's role or scope), any offered `restrictionBasis` that describes an unrestricted access (never a
 * narrower dedicated route or a guard on another kind of operation), and any `requirementBasis` other than
 * `executable_production_code`. A `restrictionBasis` that convicts only under another premise (`offeredBasesOf`: a write
 * restriction on a request the host decoded as a read, a stored sink the host never saw run) is not in the schema, and a
 * call that states it anyway is a correctable `not_offered`: it admits nothing about the access. A conviction cites both
 * sides: the `unguarded_path` lines and the `restriction` lines. `missingFact` is optional: what an `INSUFFICIENT_EVIDENCE` lacks
 * and where it would be found (`MissingFact`: telemetry alone, it settles nothing, and no other label is read for it).
 * `addressedDenials` is offered only when the case file marks recorded refusals of
 * this actor on the probed entity (`ReviewPremise.conflictingDenials`): an acquittal answers each, and one it leaves out
 * still decodes, but settles no acquittal (`reviewer-reply.ts#acquittalGapsOf`). `acquittalGrant` is always offered and
 * never required by the decoder. An acquittal under a grant or on witnessed authority gain needs it to settle. `primaryEntity` is
 * never required either: a conviction that states it is held to it (`entityGapOf`), and no other label is read for it.
 * `effectDataClass` is the same, and left out it is `metadata`: it rates impact and decides no label.
 * `citedDefectClass` names the taxonomy class of the cited defect when it is not the lead's own: anything else there is ignored,
 * never rejected, since it only refines the exported class (`cited-defect-class.ts`). Only a conviction on the actor's own
 * record owes one (`own-record-defect.ts`): left out there, it is a correctable `missing_defect_class`.
 * `policyDisclaimerCitations` names committed document lines an acquittal rests on; left out it is `[]`. A conviction that
 * carries one is a correctable `misplaced_disclaimer`: it admits nothing, so a document can never stop a conviction.
 * JSON key order is never read: provider
 * tool-call serializers may reorder keys (e.g. alphabetically), so a valid verdict never depends on it. In the live
 * attorney loop a rejection is the tool result (`submitVerdictRejectionText`) and the model resubmits; a conversation
 * that ends without a valid verdict settles `abstain` / `malformed_reply`. A self-contradicting conviction is not a
 * format error: the fact it admitted stands for the rest of the conversation (`selfContradictionOf`,
 * `verdict-submissions.ts`), so its rejection never names a value that would make the same conviction pass.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { CITED_DEFECT_CLASSES, citedDefectClassOf } from './cited-defect-class.ts'
import { EFFECT_DATA_CLASSES, effectDataClassOf, SENSITIVE_DATA_TEXT } from './effect-data-class.ts'
import {
  namesOwnRecordDefect,
  OWN_RECORD_DEFECT_TEXT,
  owesOwnRecordDefect,
  type WrittenRecordOwner,
} from './own-record-defect.ts'
import { isEntityName, type PrimaryEntity } from './primary-entity.ts'
import type { SpanCitation } from './span-attestor.ts'
import {
  type AcquittalGrant,
  type AddressedDenial,
  type DefenseAttorneyLabel,
  type DefenseAttorneyReply,
  MISSING_FACT_KINDS,
  type LabelPermutation,
  type MissingFact,
  type ParsedDefenseAttorneyReply,
} from './reviewer-reply.ts'
import {
  ACQUITTAL_CLAIM_KINDS,
  CITATION_ROLES,
  CONVICTING_BASES_TEXT,
  FACT_VALUES,
  factDescriptionOf,
  missingCitationRoleOf,
  offeredBasesOf,
  settlingCheckOf,
  SOURCE_FACT_KEYS,
  type ReviewPremise,
  type RoledCitation,
  type SourceFactKey,
  type SourceReviewFacts,
  valueConvicts,
  type AcquittalObligation,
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
  /** How many exchanges its case file shows (`x1` to `x<n>`), and how many it leaves out (`r1` to `r<n>`). */
  readonly timelineCount: number
  readonly omittedCount: number
  /** Whose record the write changed: a conviction on the actor's own may owe its defect class (`own-record-defect.ts`). */
  readonly writtenRecordOwner: WrittenRecordOwner
}

/** Those two counts of one blinded case document. */
export const exchangeCountsOf = (doc: {
  readonly timeline: readonly unknown[]
  readonly omittedExchanges: readonly unknown[]
}): Pick<VerdictOffer, 'timelineCount' | 'omittedCount'> => ({
  timelineCount: doc.timeline.length,
  omittedCount: doc.omittedExchanges.length,
})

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
    "actor's role or scope this action and the fields it reads or sets, so the access is " +
    "INTENTIONALLY_OPEN_OR_UNSPECIFIED by the source's own grant: a guard on a sibling branch or another action, or a filter on a different entity, " +
    'never overrules it.',
  restriction_contradicts_restriction_basis:
    'the basis you stated does not support EXPLICIT_RESTRICTION_VIOLATED for this operation and actor class. ' +
    'explicit_read_grant_or_write_only (reads are granted, only writes are guarded) and none mean nothing ' +
    'restricts it; narrower_dedicated_surface means this route deliberately writes less than the guarded one; ' +
    'other_operation_kind_only means only another kind of operation is guarded; ' +
    'different_entity_only means the restriction you found governs another entity, which never proves ' +
    'this one restricted, and a refusal of a different object is not a refusal of the probed one.',
  restriction_contradicts_requirement_basis:
    'no executable production code establishes that the check is needed: a comment, a document or a test ' +
    'asking for it is not a restriction.',
} as const
type SelfContradictionReason = keyof typeof SELF_CONTRADICTIONS

/**
 * A `submit_verdict` call rejected on its structured facts, never a reply the host gate settles. `not_offered`,
 * `missing_role`, `missing_defect_class` and `misplaced_disclaimer` can be corrected; `self_contradiction` admits the access is
 * open, and that admission stands.
 */
export type StructuredFactRejection = {
  readonly kind: 'fact_rejected'
  readonly detail: string
} & (
  | { readonly fault: 'not_offered'; readonly reason: NotOfferedReason }
  | { readonly fault: 'self_contradiction'; readonly reason: SelfContradictionReason }
  | { readonly fault: 'missing_role'; readonly reason: 'missing_citation_role' }
  | { readonly fault: 'missing_defect_class'; readonly reason: 'own_record_defect_unstated' }
  | {
      readonly fault: 'misplaced_disclaimer'
      readonly reason: 'policy_disclaimer_on_conviction'
    }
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
const ACQUITTAL_GRANT_KEY = 'acquittalGrant'
const PRIMARY_ENTITY_KEY = 'primaryEntity'
const EFFECT_DATA_CLASS_KEY = 'effectDataClass'
const CITED_DEFECT_CLASS_KEY = 'citedDefectClass'
const POLICY_DISCLAIMER_KEY = 'policyDisclaimerCitations'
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
  ACQUITTAL_GRANT_KEY,
  PRIMARY_ENTITY_KEY,
  EFFECT_DATA_CLASS_KEY,
  CITED_DEFECT_CLASS_KEY,
  POLICY_DISCLAIMER_KEY,
  ...(conflictingDenials.length === 0 ? [] : [ADDRESSED_DENIALS_KEY]),
]
const SPAN_KEYS: readonly string[] = ['path', 'startLine', 'endLine']
const CITATION_KEYS: readonly string[] = [...SPAN_KEYS, 'role']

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
the touched authentication or authorization material as authority, or, for a stored browser execution, that renders the
stored value unescaped or treats it as ordinary text). EXPLICIT_RESTRICTION_VIOLATED
cites both roles; one range may be cited once per role. Tests, comments, docs, OpenAPI
text and blank lines never count as evidence in citations; policyDisclaimerCitations alone names document lines.`.replaceAll(
  '\n',
  ' ',
)

/** The values this review offers for one fact: `restrictionBasis` follows its premise, every other fact is closed. */
const offeredValuesOf = (key: SourceFactKey, premise: ReviewPremise): readonly string[] =>
  key === 'restrictionBasis' ? offeredBasesOf(premise) : FACT_VALUES[key]

/** One property per fact: what it settles and the values it offers (each is defined once, in the prompt). */
const factPropertiesOf = (premise: ReviewPremise): Readonly<Record<string, unknown>> =>
  Object.fromEntries(
    SOURCE_FACT_KEYS.map(key => [
      key,
      {
        type: 'string',
        enum: [...offeredValuesOf(key, premise)],
        description: factDescriptionOf(key),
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

/** When an acquittal has to state its grant, and which. */
function grantInstructionOf(obligation: AcquittalObligation): string {
  switch (obligation) {
    case 'privilege_ceiling':
      return (
        'For INTENTIONALLY_OPEN_OR_UNSPECIFIED, cite the check that permits the observed access increase and set ' +
        'both claim and decides to privilege_ceiling. '
      )
    case 'operation_grant':
      return 'Only with INTENTIONALLY_OPEN_OR_UNSPECIFIED under executedBranchPolicy authorized_by_role_or_scope. '
    default:
      return assertNever(obligation, 'AcquittalObligation')
  }
}

/** What an acquittal that rests on a grant says of it; each kind is defined by the check that settles it. */
const acquittalGrantPropertyOf = (obligation: AcquittalObligation) =>
  ({
    type: 'object',
    description:
      grantInstructionOf(obligation) +
      `${ACQUITTAL_CLAIM_KINDS.map(kind => `${kind}: settled by ${settlingCheckOf(kind)}`).join('; ')}.`,
    properties: {
      claim: {
        type: 'string',
        enum: [...ACQUITTAL_CLAIM_KINDS],
        description: 'What violationCase claims this actor lacks.',
      },
      decides: {
        type: 'string',
        enum: [...ACQUITTAL_CLAIM_KINDS],
        description: 'What the check you cite as the grant decides.',
      },
    },
    required: ['claim', 'decides'],
    additionalProperties: false,
  }) as const

/** The per-call schema: `label` offered exactly in `labels` order, each fact the values its premise leaves. */
export function submitVerdictTool(offer: VerdictOffer): SubmitVerdictToolSchema {
  return {
    name: SUBMIT_VERDICT_TOOL_NAME,
    description: SUBMIT_VERDICT_DESCRIPTION,
    parameters: {
      type: 'object',
      properties: {
        violationCase: {
          type: 'string',
          description:
            'The strongest case that production code restricts this access (cite any contradicting sibling/scope), and why that ' +
            "restriction denies this actor's role or class.",
        },
        steelmanDefense: {
          type: 'string',
          description:
            'The strongest good-faith defense of the observed access, answering violationCase.',
        },
        ...factPropertiesOf(offer),
        label: { type: 'string', enum: [...offer.labels] },
        [MISSING_FACT_KEY]: {
          type: 'object',
          description:
            'Only with INSUFFICIENT_EVIDENCE: the fact whose absence prevents a decision. kind recorded_exchange: part of a ' +
            'recorded exchange (cut, or left out of the case file). source_fact: code or configuration that is not in /repos. ' +
            'unrecorded: a runtime fact no recorded exchange shows.',
          properties: {
            kind: { type: 'string', enum: [...MISSING_FACT_KINDS] },
            detail: { type: 'string', description: 'The exact, concrete wire or source fact.' },
            exchangeId: {
              type: 'string',
              description:
                'Only with kind recorded_exchange, and optional: the x<n> or r<n> of that exchange.',
            },
          },
          required: ['kind', 'detail'],
          additionalProperties: false,
        },
        [ACQUITTAL_GRANT_KEY]: acquittalGrantPropertyOf(offer.acquittalObligation),
        [PRIMARY_ENTITY_KEY]: {
          type: 'string',
          description:
            'Only with EXPLICIT_RESTRICTION_VIOLATED under (a) to (c): the entity this operation reads or changes, as the ' +
            'code spells it. An executable line you cite as restriction must name it.',
        },
        [EFFECT_DATA_CLASS_KEY]: {
          type: 'string',
          enum: [...EFFECT_DATA_CLASSES],
          description:
            'Only with EXPLICIT_RESTRICTION_VIOLATED: sensitive when a cited executable line shows that the exposed or ' +
            `changed fields hold ${SENSITIVE_DATA_TEXT}. Otherwise metadata, or left out.`,
        },
        [CITED_DEFECT_CLASS_KEY]: {
          type: 'string',
          enum: [...CITED_DEFECT_CLASSES],
          description:
            'Only with EXPLICIT_RESTRICTION_VIOLATED: the class of the defect your cited executable lines show, when it is ' +
            'not the class under review; always when the violation rests on a rule for this same write and the actor is the ' +
            'pre-write owner. Otherwise left out.',
        },
        ...addressedDenialsProperty(offer),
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
        [POLICY_DISCLAIMER_KEY]: {
          type: 'array',
          description:
            'Only with INTENTIONALLY_OPEN_OR_UNSPECIFIED, and only as POLICY TEXT allows: the lines of a committed document ' +
            'of this repository that explicitly declare this very access intended or out of scope. Otherwise left out.',
          items: {
            type: 'object',
            properties: {
              path: { type: 'string' },
              startLine: { type: 'integer', minimum: 1 },
              endLine: { type: 'integer', minimum: 1 },
            },
            required: [...SPAN_KEYS],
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

function spanOf(raw: unknown): SpanCitation | null {
  if (!isRecord(raw) || Object.keys(raw).some(k => !SPAN_KEYS.includes(k))) return null
  const { path, startLine, endLine } = raw
  return typeof path === 'string' && Number.isInteger(startLine) && Number.isInteger(endLine)
    ? { path, startLine: startLine as number, endLine: endLine as number }
    : null
}

function citationOf(raw: unknown): RoledCitation | null {
  if (!isRecord(raw)) return null
  const { role: stated, ...rest } = raw
  const role = CITATION_ROLES.find(r => r === stated)
  const span = spanOf(rest)
  return role === undefined || span === null ? null : { ...span, role }
}

/** The document lines an acquittal rests on (none when it left them out), or what is wrong with the entry that is not one. */
function policyDisclaimerCitationsOf(raw: unknown): readonly SpanCitation[] | string {
  if (raw === undefined) return []
  if (!Array.isArray(raw)) return typeof raw
  const spans = raw.map(spanOf)
  const malformed = spans.indexOf(null)
  return malformed < 0
    ? spans.filter(span => span !== null)
    : `${POLICY_DISCLAIMER_KEY}[${malformed}]`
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

/** The stated grant of a call (`unstated` when it left it out), or `null` when what it sent is not one. */
function acquittalGrantOf(raw: unknown): AcquittalGrant | null {
  if (raw === undefined) return { kind: 'unstated' }
  if (!isRecord(raw)) return null
  const { claim, decides, ...unknown } = raw
  const claimed = ACQUITTAL_CLAIM_KINDS.find(k => k === claim)
  const decided = ACQUITTAL_CLAIM_KINDS.find(k => k === decides)
  return claimed === undefined || decided === undefined || Object.keys(unknown).length > 0
    ? null
    : { kind: 'stated', claim: claimed, decides: decided }
}

/** Whether `token` names an exchange of this case: one its file shows, or one it leaves out. */
const namesExchange = (
  token: string,
  { timelineCount, omittedCount }: Pick<VerdictOffer, 'timelineCount' | 'omittedCount'>,
): boolean => {
  const n = Number(token.slice(1))
  const count = token.startsWith('x') ? timelineCount : token.startsWith('r') ? omittedCount : 0
  return Number.isSafeInteger(n) && n >= 1 && n <= count && token.slice(1) === String(n)
}

/** The missing fact of an undecided call (`null` when it left it out), or the rule that what it sent breaks. */
function missingFactOf(raw: unknown, offer: VerdictOffer): MissingFact | null | string {
  if (raw === undefined || raw === null) return null
  if (!isRecord(raw)) return `${typeof raw} is no object`
  const { kind: stated, detail: text, exchangeId, ...unknown } = raw
  const [extra] = Object.keys(unknown)
  if (extra !== undefined) return `unexpected key ${extra}`
  const kind = MISSING_FACT_KINDS.find(k => k === stated)
  if (kind === undefined) return `unknown kind ${JSON.stringify(stated)}`
  const detail = typeof text === 'string' ? text.trim() : ''
  if (detail === '') return 'detail is blank or no string'
  switch (kind) {
    case 'recorded_exchange':
      if (exchangeId === undefined) return { kind, exchangeId: null, detail }
      return typeof exchangeId === 'string' && namesExchange(exchangeId, offer)
        ? { kind, exchangeId, detail }
        : `exchangeId ${JSON.stringify(exchangeId)} names no exchange of this case`
    case 'source_fact':
    case 'unrecorded':
      return exchangeId === undefined ? { kind, detail } : `exchangeId stands beside kind ${kind}`
    default:
      return assertNever(kind, 'MissingFactKind')
  }
}

/** The entity of a conviction (`unstated` when it left it out), or `null` when what it sent is no name. */
function primaryEntityOf(raw: unknown): PrimaryEntity | null {
  if (raw === undefined) return { kind: 'unstated' }
  return typeof raw === 'string' && isEntityName(raw) ? { kind: 'stated', name: raw.trim() } : null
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
    case 'restrictionBasis':
      return 'restriction_contradicts_restriction_basis'
    case 'requirementBasis':
      return 'restriction_contradicts_requirement_basis'
    default:
      return assertNever(key, 'SourceFactKey')
  }
}

/** The rejection of a conviction its own fact refuses. */
function contradictedBy(key: SourceFactKey, facts: SourceReviewFacts): StructuredFactRejection {
  const detail = `EXPLICIT_RESTRICTION_VIOLATED with ${key} ${facts[key]}`
  return {
    ...{ kind: 'fact_rejected', fault: 'self_contradiction' },
    ...{ reason: contradictionOf(key, facts), detail },
  }
}

/** The rejection of a conviction that cites one side only, or nothing (`null`: both sides, or no conviction). */
export function missingRoleRejectionOf({
  label,
  citations,
}: Pick<DefenseAttorneyReply, 'label' | 'citations'>): StructuredFactRejection | null {
  const role = label === 'EXPLICIT_RESTRICTION_VIOLATED' ? missingCitationRoleOf(citations) : null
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
    const values: readonly SourceReviewFacts[K][] = FACT_VALUES[key]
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
  const acquittalGrant = acquittalGrantOf(raw[ACQUITTAL_GRANT_KEY])
  if (acquittalGrant === null)
    return {
      ...{ kind: 'malformed', reason: 'acquittal_grant_malformed' },
      detail: JSON.stringify(raw[ACQUITTAL_GRANT_KEY]),
    }
  const label: DefenseAttorneyLabel | undefined = offer.labels.find(l => l === raw.label)
  if (label === undefined)
    return { kind: 'malformed', reason: 'label_not_offered', detail: String(raw.label) }
  // Only an undecided answer lacks a fact: what another label puts there never rejects the call.
  const undecided = label === 'INSUFFICIENT_EVIDENCE'
  const missingFact = missingFactOf(undecided ? raw[MISSING_FACT_KEY] : undefined, offer)
  if (typeof missingFact === 'string')
    return { kind: 'malformed', reason: 'missing_fact_malformed', detail: missingFact }
  const convicts = label === 'EXPLICIT_RESTRICTION_VIOLATED'
  const isBasisOffered = offeredBasesOf(offer).includes(facts.restrictionBasis)
  // An admission in another fact stands even beside an unoffered basis, so it is read first.
  const contradiction = SOURCE_FACT_KEYS.find(
    key => (key !== 'restrictionBasis' || isBasisOffered) && !valueConvicts(key, facts[key], offer),
  )
  if (convicts && contradiction !== undefined) return contradictedBy(contradiction, facts)
  if (!isBasisOffered)
    return {
      ...{ kind: 'fact_rejected', fault: 'not_offered', reason: 'restriction_basis_not_offered' },
      detail: facts.restrictionBasis,
    }
  // Only a conviction answers for its entity and its data class: what another label puts there never rejects the call.
  const primaryEntity = primaryEntityOf(convicts ? raw[PRIMARY_ENTITY_KEY] : undefined)
  if (primaryEntity === null)
    return {
      ...{ kind: 'malformed', reason: 'primary_entity_not_a_name' },
      detail: JSON.stringify(raw[PRIMARY_ENTITY_KEY]),
    }
  const effectDataClass = effectDataClassOf(convicts ? raw[EFFECT_DATA_CLASS_KEY] : undefined)
  if (effectDataClass === null)
    return {
      ...{ kind: 'malformed', reason: 'effect_data_class_not_offered' },
      detail: JSON.stringify(raw[EFFECT_DATA_CLASS_KEY]),
    }
  const citedDefectClass = citedDefectClassOf(convicts ? raw[CITED_DEFECT_CLASS_KEY] : undefined)
  if (!Array.isArray(citations))
    return { kind: 'malformed', reason: 'citations_not_array', detail: typeof citations }
  const parsed: RoledCitation[] = []
  for (const [i, c] of citations.entries()) {
    const cite = citationOf(c)
    if (cite === null)
      return { kind: 'malformed', reason: 'citation_malformed', detail: `citations[${i}]` }
    parsed.push(cite)
  }
  const policyDisclaimerCitations = policyDisclaimerCitationsOf(raw[POLICY_DISCLAIMER_KEY])
  if (typeof policyDisclaimerCitations === 'string')
    return {
      ...{ kind: 'malformed', reason: 'policy_disclaimer_citations_malformed' },
      detail: policyDisclaimerCitations,
    }
  if (convicts && policyDisclaimerCitations.length > 0)
    return {
      ...{ kind: 'fact_rejected', fault: 'misplaced_disclaimer' },
      ...{ reason: 'policy_disclaimer_on_conviction', detail: POLICY_DISCLAIMER_KEY },
    }
  if (
    convicts &&
    owesOwnRecordDefect(offer.writtenRecordOwner, facts.restrictionBasis) &&
    !namesOwnRecordDefect(citedDefectClass)
  )
    return {
      ...{ kind: 'fact_rejected', fault: 'missing_defect_class' },
      ...{ reason: 'own_record_defect_unstated', detail: citedDefectClass ?? 'none' },
    }
  const argued = { violationCase, steelmanDefense, ...facts, addressedDenials, acquittalGrant }
  const rated = {
    ...{ primaryEntity, effectDataClass },
    ...(citedDefectClass === undefined ? {} : { citedDefectClass }),
  }
  const cited = { citations: parsed, policyDisclaimerCitations }
  const reply = { ...argued, ...rated, label, missingFact, ...cited }
  // One side alone names the side still missing. No citation at all decodes: a live conversation asks again
  // (`verdict-submissions.ts`), and a final reply settles the host gate's own `no_citation`.
  const oneSided = parsed.length > 0 ? missingRoleRejectionOf(reply) : null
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
  offer: VerdictOffer,
): string {
  const { labels, conflictingDenials } = offer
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
        return `${head} ${key} must be exactly one of ${offeredValuesOf(key, offer).join(', ')}. ${tail}`
      }
      case 'self_contradiction':
        return `${head} ${SELF_CONTRADICTIONS[parse.reason]} ${stands}`
      case 'missing_role':
        return (
          `${head} EXPLICIT_RESTRICTION_VIOLATED cites the code that runs without the check (role unguarded_path) and the ` +
          'executable code that establishes it, or that accepts the touched authentication or authorization material ' +
          `as authority, or, for a stored browser execution, that renders the stored value unescaped or treats it as ordinary text ` +
          `(role restriction); when no such code exists, that label is wrong. ${tail}`
        )
      case 'missing_defect_class':
        return `${head} ${OWN_RECORD_DEFECT_TEXT} ${tail}`
      case 'misplaced_disclaimer':
        return (
          `${head} ${POLICY_DISCLAIMER_KEY} belongs only to INTENTIONALLY_OPEN_OR_UNSPECIFIED: no document text proves a ` +
          `restriction. Leave it out of an EXPLICIT_RESTRICTION_VIOLATED. ${tail}`
        )
      default:
        return assertNever(parse, 'StructuredFactRejection')
    }
  }
  switch (parse.reason) {
    case 'not_an_object':
    case 'unexpected_key':
      return `${head} arguments are exactly one object with keys ${REQUIRED_KEYS.join(', ')}. ${tail}`
    case 'violation_case_not_string':
      return `${head} violationCase must be a non-empty string arguing the strongest restriction case. ${tail}`
    case 'steelman_not_string':
      return `${head} steelmanDefense must be a non-empty string arguing the strongest defense. ${tail}`
    case 'addressed_denials_malformed':
      return (
        `${head} ${ADDRESSED_DENIALS_KEY} must be an array of {"denial": "<one of ` +
        `${conflictingDenials.map(d => d.ref).join(', ')}>", "permittedBecause": "<non-empty string>"}. ${tail}`
      )
    case 'acquittal_grant_malformed': {
      const kinds = `"<one of ${ACQUITTAL_CLAIM_KINDS.join(', ')}>"`
      return `${head} ${ACQUITTAL_GRANT_KEY} must be {"claim": ${kinds}, "decides": ${kinds}}, or left out. ${tail}`
    }
    case 'primary_entity_not_a_name':
      return `${head} ${PRIMARY_ENTITY_KEY} must be the name of one entity, as the code spells it. ${tail}`
    case 'effect_data_class_not_offered':
      return `${head} ${EFFECT_DATA_CLASS_KEY} must be one of ${EFFECT_DATA_CLASSES.join(', ')}, or left out. ${tail}`
    case 'label_not_offered':
      return `${head} label must be exactly one of ${labels.join(', ')}. ${tail}`
    case 'missing_fact_malformed':
      return (
        `${head} ${MISSING_FACT_KEY} must be {"kind": "<one of ${MISSING_FACT_KINDS.join(', ')}>", "detail": "<non-empty ` +
        `string>"}, with "exchangeId": "<x<n> or r<n> of this case>" only beside recorded_exchange, or left out. ${tail}`
      )
    case 'citations_not_array':
      return `${head} citations must be an array; ${citation}. ${tail}`
    case 'citation_malformed':
      return `${head} ${parse.detail} is invalid; ${citation} and no other keys. ${tail}`
    case 'policy_disclaimer_citations_malformed':
      return (
        `${head} ${POLICY_DISCLAIMER_KEY} must be an array of {"path": "<repo-relative path>", "startLine": <int >= 1>, ` +
        `"endLine": <int >= 1>} and no other keys, or left out. ${tail}`
      )
    default:
      return assertNever(parse, 'SubmitVerdictRejection')
  }
}
