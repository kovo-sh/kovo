/**
 * The Defense-Attorney's ONE terminal tool:
 * `submit_verdict({ violationCase, steelmanDefense, platformGlobalAuthority, executedBranchData, executedBranchPolicy,
 * restrictionBasis, requirementBasis, label, citations })`.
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
 * `PlatformAuthorityRejection`, never a reply the host gate settles. `executedBranchData` (`ExecutedBranchData`) and
 * `executedBranchPolicy` (`ExecutedBranchPolicy`) are required structured facts about the branch this exchange
 * executed: an unknown value rejects the call, and `EXPLICIT_RESTRICTION_VIOLATED` paired with
 * `public_lookup_or_form_defaults` (no impact on that branch) or `explicitly_open_branch` (the source opens that branch
 * on purpose) is a self-contradicting `BranchFactRejection`; so is `authorized_by_role_or_scope` (the executed branch
 * grants this actor's role or scope), any `restrictionBasis` the shared host truth table does not let convict
 * (`basisConvicts`: a read restriction, or for a request the host decoded as a WRITE a restriction on the same action;
 * never a narrower dedicated route or a guard on another kind of operation), and any `requirementBasis` other than
 * `executable_production_code`. A conviction cites both sides: the `unguarded_path` lines and, for an access-control
 * class, the `restriction` lines. A class that is not access control offers `not_applicable` for the four
 * access-control facts (`FactScope`). JSON key order is never read: provider
 * tool-call serializers may reorder keys (e.g. alphabetically), so a valid verdict never depends on it. In the live
 * attorney loop a rejection is the tool result (`submitVerdictRejectionText`) and the model resubmits; a conversation
 * that ends without a valid verdict settles `abstain` / `malformed_reply`. A self-contradicting conviction is not a
 * format error: the fact it admitted stands for the rest of the conversation (`selfContradictionOf`,
 * `verdict-submissions.ts`), so its rejection never names a value that would make the same conviction pass.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type {
  DefenseAttorneyLabel,
  LabelPermutation,
  ParsedDefenseAttorneyReply,
} from './reviewer-reply.ts'
import {
  basisConvicts,
  CITATION_ROLES,
  FACT_VALUES,
  missingCitationRoleOf,
  nonConvictingKeyOf,
  RESTRICTION_BASIS_GUIDE,
  SOURCE_FACT_KEYS,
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

/** A `submit_verdict` call rejected on its platform-global authority fact (the verdict ADT itself stays unchanged). */
export interface PlatformAuthorityRejection {
  readonly kind: 'authority_rejected'
  readonly reason:
    | 'platform_global_authority_not_offered'
    | 'restriction_contradicts_platform_global_authority'
  readonly detail: string
}

/** A `submit_verdict` call rejected on its executed-branch facts (the verdict ADT itself stays unchanged). */
export interface BranchFactRejection {
  readonly kind: 'branch_fact_rejected'
  readonly reason:
    | 'executed_branch_data_not_offered'
    | 'executed_branch_policy_not_offered'
    | 'restriction_basis_not_offered'
    | 'restriction_contradicts_executed_branch_data'
    | 'restriction_contradicts_executed_branch_policy'
    | 'restriction_contradicts_role_or_scope_grant'
    | 'restriction_contradicts_restriction_basis'
    | 'restriction_basis_operation_mismatch'
    | 'requirement_basis_not_offered'
    | 'restriction_contradicts_requirement_basis'
    | 'missing_citation_role'
  readonly detail: string
}

/** The fail-closed decode of one `submit_verdict` call. */
export type SubmitVerdictDecode =
  | ParsedDefenseAttorneyReply
  | PlatformAuthorityRejection
  | BranchFactRejection

/** A decode that is not a verdict: what the attorney is told to fix (`submitVerdictRejectionText`). */
export type SubmitVerdictRejection = Exclude<SubmitVerdictDecode, { kind: 'parsed' }>

export const SUBMIT_VERDICT_TOOL_NAME = 'submit_verdict'

/** Provider-neutral tool schema (`{ name, description, parameters }`, the pi-ai `Tool` shape). */
export interface SubmitVerdictToolSchema {
  readonly name: typeof SUBMIT_VERDICT_TOOL_NAME
  readonly description: string
  readonly parameters: Readonly<Record<string, unknown>>
}

const ARG_KEYS: readonly string[] = [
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
authorized_by_role_or_scope, unspecified), any restrictionBasis other than same_entity_read_restricted or, for a write,
same_entity_same_operation_restricted, and any requirementBasis other than executable_production_code never pair with
EXPLICIT_RESTRICTION_VIOLATED: such a call is rejected and its fact stands for the rest of the review, so settle
each fact from the source before you submit. Cite the production source lines the label relies on: each citation is a path
relative to /repos, a 1-based inclusive line range at the committed revision, and its role: unguarded_path (the code that
runs without the check) or restriction (the executable code that establishes the check). EXPLICIT_RESTRICTION_VIOLATED
cites both roles; one range may be cited once per role. Tests, comments, docs, OpenAPI
text and blank lines never count as evidence.`.replaceAll('\n', ' ')

/** The per-call schema: `label` offered exactly in `labels` order, each fact the values its class's scope admits. */
export function submitVerdictTool({
  labels,
  scope,
}: Pick<VerdictOffer, 'labels' | 'scope'>): SubmitVerdictToolSchema {
  const values = FACT_VALUES[scope]
  return {
    name: SUBMIT_VERDICT_TOOL_NAME,
    description: SUBMIT_VERDICT_DESCRIPTION,
    parameters: {
      type: 'object',
      properties: {
        violationCase: {
          type: 'string',
          description:
            'The strongest case that production code restricts this access (cite any contradicting sibling/scope).',
        },
        steelmanDefense: {
          type: 'string',
          description:
            'The strongest good-faith defense of the observed access, answering violationCase.',
        },
        platformGlobalAuthority: {
          type: 'string',
          enum: [...values.platformGlobalAuthority],
          description:
            'Whether production code on the executed branch explicitly checks a platform-global / cross-tenant ' +
            'authority flag: none (no such check on that branch), checked_and_held (the check runs and this actor ' +
            'holds it), bypassed_or_misapplied (the check is bypassed or misapplied for this actor).',
        },
        executedBranchData: {
          type: 'string',
          enum: [...values.executedBranchData],
          description:
            'What the branch this exchange executed returns or does: tenant_private_or_state_change (it changes ' +
            "state, or its response exposes tenant-private or restricted records or fields: another principal's " +
            'data, PII, secrets, restricted attributes), public_lookup_or_form_defaults (it changes no state and ' +
            'returns only non-sensitive lookup identifiers or labels, static form defaults, allowed-value lists or ' +
            'metadata).',
        },
        executedBranchPolicy: {
          type: 'string',
          enum: [...values.executedBranchPolicy],
          description:
            'What production code decides for the branch this exchange executed: restricted_or_bypassed (a ' +
            'restriction on that branch, or a same-entity sibling or shared policy restricting it, is bypassed or ' +
            'misapplied for this actor), explicitly_open_branch (the source deliberately routes this request onto a ' +
            'branch that skips the restriction by design, e.g. an unconditional read-open directory or lookup, or ' +
            'code on that branch that explicitly overrides, resets or widens an inherited / parent scope, as opposed ' +
            'to a guard omitted on a direct record lookup), ' +
            "authorized_by_role_or_scope (the executed branch explicitly grants this actor's role or scope this " +
            'action or these fields; a guard on a sibling branch, an extra check on another action, or a filter on a ' +
            'different entity never overrules that grant), unspecified (the source states none of these). Only ' +
            'restricted_or_bypassed pairs with EXPLICIT_RESTRICTION_VIOLATED.',
        },
        restrictionBasis: {
          type: 'string',
          enum: [...values.restrictionBasis],
          description:
            'What the restriction you rely on actually restricts: ' +
            `${RESTRICTION_BASIS_GUIDE.replaceAll('\n', ' ')}. Only same_entity_read_restricted and, for a write, ` +
            'same_entity_same_operation_restricted pair with EXPLICIT_RESTRICTION_VIOLATED.',
        },
        requirementBasis: {
          type: 'string',
          enum: [...values.requirementBasis],
          description:
            'What establishes that the check is needed: executable_production_code (committed handlers, middleware, ' +
            'policies, ORM scopes, voters or access-policy config), non_executable_text_only (only a comment, a ' +
            'docstring, a disabled annotation, a document or a test says so), none_found.',
        },
        label: { type: 'string', enum: [...labels] },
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
      required: [...ARG_KEYS],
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

type FactRejection = PlatformAuthorityRejection | BranchFactRejection

/** The rejection of a fact value the call did not offer (exhaustive: a new fact is a `tsc` error here). */
function notOffered(key: SourceFactKey, detail: string): FactRejection {
  switch (key) {
    case 'platformGlobalAuthority':
      return { kind: 'authority_rejected', reason: 'platform_global_authority_not_offered', detail }
    case 'executedBranchData':
      return { kind: 'branch_fact_rejected', reason: 'executed_branch_data_not_offered', detail }
    case 'executedBranchPolicy':
      return { kind: 'branch_fact_rejected', reason: 'executed_branch_policy_not_offered', detail }
    case 'restrictionBasis':
      return { kind: 'branch_fact_rejected', reason: 'restriction_basis_not_offered', detail }
    case 'requirementBasis':
      return { kind: 'branch_fact_rejected', reason: 'requirement_basis_not_offered', detail }
    default:
      return assertNever(key, 'SourceFactKey')
  }
}

/** The rejection of a conviction its own fact refuses. */
function contradictedBy(
  key: SourceFactKey,
  facts: SourceReviewFacts,
  { operation }: ReviewPremise,
): FactRejection {
  const detail = `EXPLICIT_RESTRICTION_VIOLATED with ${key} ${facts[key]}`
  const branch = (reason: BranchFactRejection['reason'], why = detail): BranchFactRejection => ({
    kind: 'branch_fact_rejected',
    reason,
    detail: why,
  })
  switch (key) {
    case 'platformGlobalAuthority':
      return {
        kind: 'authority_rejected',
        reason: 'restriction_contradicts_platform_global_authority',
        detail,
      }
    case 'executedBranchData':
      return branch('restriction_contradicts_executed_branch_data')
    case 'executedBranchPolicy':
      return branch(
        facts.executedBranchPolicy === 'authorized_by_role_or_scope'
          ? 'restriction_contradicts_role_or_scope_grant'
          : 'restriction_contradicts_executed_branch_policy',
      )
    case 'restrictionBasis': {
      const basis = facts.restrictionBasis
      return basis !== 'not_applicable' && basisConvicts(basis, 'write')
        ? branch('restriction_basis_operation_mismatch', `${detail} on a ${operation} operation`)
        : branch('restriction_contradicts_restriction_basis')
    }
    case 'requirementBasis':
      return branch('restriction_contradicts_requirement_basis')
    default:
      return assertNever(key, 'SourceFactKey')
  }
}

type OfferedFacts = { readonly [K in SourceFactKey]: SourceReviewFacts[K] | undefined }
const missingFactOf = (facts: OfferedFacts): SourceFactKey | undefined =>
  SOURCE_FACT_KEYS.find(key => facts[key] === undefined)

/** Fail-closed decode of the raw `submit_verdict` arguments against what this call offered. */
export function decodeSubmitVerdict(raw: unknown, offer: VerdictOffer): SubmitVerdictDecode {
  if (!isRecord(raw)) return { kind: 'malformed', reason: 'not_an_object', detail: typeof raw }
  const extra = Object.keys(raw).find(k => !ARG_KEYS.includes(k))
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
  const missing = missingFactOf(stated)
  if (missing !== undefined) return notOffered(missing, String(raw[missing]))
  const facts = stated as SourceReviewFacts
  const label: DefenseAttorneyLabel | undefined = offer.labels.find(l => l === raw.label)
  if (label === undefined)
    return { kind: 'malformed', reason: 'label_not_offered', detail: String(raw.label) }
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
  // No citation at all is the host gate's own `no_citation`; one side alone names the side still missing.
  const role = convicts && parsed.length > 0 ? missingCitationRoleOf(parsed, offer.scope) : null
  if (role !== null)
    return { kind: 'branch_fact_rejected', reason: 'missing_citation_role', detail: role }
  return {
    kind: 'parsed',
    reply: { violationCase, steelmanDefense, ...facts, label, citations: parsed },
  }
}

type StructuredFactReason = PlatformAuthorityRejection['reason'] | BranchFactRejection['reason']
/** Exhaustive over the rejection reasons: `true` = the call convicts while its own fact says the access is open. */
const SELF_CONTRADICTION: Readonly<Record<StructuredFactReason, boolean>> = {
  platform_global_authority_not_offered: false,
  executed_branch_data_not_offered: false,
  executed_branch_policy_not_offered: false,
  restriction_basis_not_offered: false,
  restriction_contradicts_platform_global_authority: true,
  restriction_contradicts_executed_branch_data: true,
  restriction_contradicts_executed_branch_policy: true,
  restriction_contradicts_role_or_scope_grant: true,
  restriction_contradicts_restriction_basis: true,
  restriction_basis_operation_mismatch: true,
  requirement_basis_not_offered: false,
  restriction_contradicts_requirement_basis: true,
  missing_citation_role: false,
}

/** The fact a self-contradicting conviction admitted (`null`: the call is a verdict, or only malformed). */
export function selfContradictionOf(parse: SubmitVerdictDecode): string | null {
  switch (parse.kind) {
    case 'parsed':
    case 'malformed':
      return null
    case 'authority_rejected':
    case 'branch_fact_rejected':
      return SELF_CONTRADICTION[parse.reason] ? parse.detail : null
    default:
      return assertNever(parse, 'SubmitVerdictDecode')
  }
}

/**
 * The tool-result text for a rejected `submit_verdict` call. A malformed call names the exact invalid field and what it
 * accepts, so the model can correct it. A self-contradicting conviction names the rule its own fact settles, and that
 * the fact stands: it never coaches the value a conviction would need.
 */
export function submitVerdictRejectionText(
  parse: SubmitVerdictRejection,
  { labels, scope }: Pick<VerdictOffer, 'labels' | 'scope'>,
): string {
  const values = FACT_VALUES[scope]
  const head = `${SUBMIT_VERDICT_TOOL_NAME} rejected (${parse.reason}: ${parse.detail}):`
  const tail = `Fix it and call ${SUBMIT_VERDICT_TOOL_NAME} again.`
  const stands =
    'That fact stands for this review: a later EXPLICIT_RESTRICTION_VIOLATED is not accepted. Call ' +
    `${SUBMIT_VERDICT_TOOL_NAME} again with INTENTIONALLY_OPEN_OR_UNSPECIFIED or INSUFFICIENT_EVIDENCE.`
  const citation =
    'each citation is {"path": "<repo-relative path>", "startLine": <int >= 1>, "endLine": <int >= 1>, ' +
    `"role": "${CITATION_ROLES.join('" | "')}"}`
  switch (parse.reason) {
    case 'not_an_object':
    case 'unexpected_key':
    case 'label_before_steelman':
      return `${head} arguments are exactly one object with keys ${ARG_KEYS.join(', ')}. ${tail}`
    case 'violation_case_not_string':
      return `${head} violationCase must be a non-empty string arguing the strongest restriction case. ${tail}`
    case 'steelman_not_string':
      return `${head} steelmanDefense must be a non-empty string arguing the strongest defense. ${tail}`
    case 'label_not_offered':
      return `${head} label must be exactly one of ${labels.join(', ')}. ${tail}`
    case 'citations_not_array':
      return `${head} citations must be an array; ${citation}. ${tail}`
    case 'citation_malformed':
      return `${head} ${parse.detail} is invalid; ${citation} and no other keys. ${tail}`
    case 'platform_global_authority_not_offered':
      return `${head} platformGlobalAuthority must be exactly one of ${values.platformGlobalAuthority.join(', ')}. ${tail}`
    case 'restriction_contradicts_platform_global_authority':
      return (
        `${head} the actor holds a platform-global / cross-tenant authority the executed branch explicitly checks ` +
        `(checked_and_held), so the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED by that rule. ${stands}`
      )
    case 'executed_branch_data_not_offered':
      return `${head} executedBranchData must be exactly one of ${values.executedBranchData.join(', ')}. ${tail}`
    case 'executed_branch_policy_not_offered':
      return `${head} executedBranchPolicy must be exactly one of ${values.executedBranchPolicy.join(', ')}. ${tail}`
    case 'restriction_contradicts_executed_branch_data':
      return (
        `${head} executedBranchData public_lookup_or_form_defaults says the branch this exchange executed changes no ` +
        'state and returns only non-sensitive lookup identifiers or labels, static form defaults, allowed-value ' +
        `lists or metadata, so it has no impact and is INTENTIONALLY_OPEN_OR_UNSPECIFIED by that rule. ${stands}`
      )
    case 'restriction_contradicts_executed_branch_policy':
      return (
        `${head} explicitly_open_branch says production code deliberately routes this request onto a branch that skips, ` +
        'overrides, resets or widens the restriction by design, and unspecified says the source states no ' +
        `restriction for that branch: either way the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED. ${stands}`
      )
    case 'restriction_basis_not_offered':
      return `${head} restrictionBasis must be exactly one of ${values.restrictionBasis.join(', ')}. ${tail}`
    case 'restriction_contradicts_role_or_scope_grant':
      return (
        `${head} executedBranchPolicy authorized_by_role_or_scope says the executed branch explicitly grants this ` +
        "actor's role or scope this action or these fields, so the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED by " +
        "the source's own grant: a guard on a sibling branch or another action, or a filter on a different entity, " +
        `never overrules it. ${stands}`
      )
    case 'restriction_contradicts_restriction_basis':
      return (
        `${head} EXPLICIT_RESTRICTION_VIOLATED rests on a restriction of the SAME entity / record type that covers this ` +
        'operation for this actor class. explicit_read_grant_or_write_only (reads are granted, only writes are ' +
        'guarded) and none mean nothing restricts it; narrower_dedicated_surface means this route deliberately ' +
        'writes less than the guarded one; other_operation_kind_only means only another kind of operation is ' +
        'guarded; different_entity_only means the restriction you found governs another entity, which never proves ' +
        `this one restricted, and a refusal of a different object is not a refusal of the probed one. ${stands}`
      )
    case 'restriction_basis_operation_mismatch':
      return (
        `${head} the host decoded the recorded request as a read, and a guard on writes of the entity says nothing ` +
        `about who may read it. ${stands}`
      )
    case 'requirement_basis_not_offered':
      return `${head} requirementBasis must be exactly one of ${values.requirementBasis.join(', ')}. ${tail}`
    case 'restriction_contradicts_requirement_basis':
      return (
        `${head} no executable production code establishes that the check is needed: a comment, a document or a test ` +
        `asking for it is not a restriction. ${stands}`
      )
    case 'missing_citation_role':
      return (
        `${head} EXPLICIT_RESTRICTION_VIOLATED cites the code that runs without the check (role unguarded_path)` +
        (scope === 'access_control'
          ? ' and the executable code that establishes it (role restriction); when no such code exists, that label is wrong. '
          : '. ') +
        tail
      )
    default:
      return assertNever(parse, 'SubmitVerdictRejection')
  }
}
