/**
 * The Defense-Attorney's ONE terminal tool:
 * `submit_verdict({ violationCase, steelmanDefense, platformGlobalAuthority, executedBranchData, executedBranchPolicy,
 * restrictionBasis, label, citations })`.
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
 * grants this actor's role or scope) and any `restrictionBasis` (`RestrictionBasis`, required) other than
 * `same_entity_read_restricted` (no same-entity read restricts this actor). JSON key order is never read: provider
 * tool-call serializers may reorder keys (e.g. alphabetically), so a valid verdict never depends on it. In the live
 * attorney loop a rejection is the tool result (`submitVerdictRejectionText`) and the model resubmits; a conversation
 * that ends without a valid verdict settles `abstain` / `malformed_reply`. A self-contradicting conviction is not a
 * format error: the fact it admitted stands for the rest of the conversation (`selfContradictionOf`,
 * `verdict-submissions.ts`), so its rejection never names a value that would make the same conviction pass.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { SpanCitation } from './span-attestor.ts'
import type {
  DefenseAttorneyLabel,
  LabelPermutation,
  ParsedDefenseAttorneyReply,
} from './verdict.ts'

/**
 * Whether production code on the executed branch explicitly checks a platform-global / cross-tenant authority flag:
 * `none` (no such check on that branch), `checked_and_held` (the check runs and this actor holds the authority),
 * `bypassed_or_misapplied` (the check exists but is bypassed or misapplied for this actor).
 */
export type PlatformGlobalAuthority = 'none' | 'checked_and_held' | 'bypassed_or_misapplied'
/** Exhaustive over the union: a member added to {@link PlatformGlobalAuthority} without a row is a `tsc` error. */
const PLATFORM_GLOBAL_AUTHORITY_TABLE: Readonly<Record<PlatformGlobalAuthority, true>> = {
  none: true,
  checked_and_held: true,
  bypassed_or_misapplied: true,
}
export const PLATFORM_GLOBAL_AUTHORITIES: readonly PlatformGlobalAuthority[] = Object.freeze(
  Object.keys(PLATFORM_GLOBAL_AUTHORITY_TABLE) as PlatformGlobalAuthority[],
)

/**
 * What the branch this exchange executed returns or does: `tenant_private_or_state_change` (it changes state, or its
 * response exposes tenant-private or restricted records or fields), `public_lookup_or_form_defaults` (it changes no state
 * and returns only non-sensitive lookup identifiers / labels, static form defaults, allowed-value lists or metadata).
 */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the submit_verdict tool call — closed ADT discriminants, never a semantic classifier
export const EXECUTED_BRANCH_DATA = Object.freeze([
  'tenant_private_or_state_change',
  'public_lookup_or_form_defaults',
] as const)
export type ExecutedBranchData = (typeof EXECUTED_BRANCH_DATA)[number]

/**
 * What production code decides for the branch this exchange executed: `restricted_or_bypassed` (a restriction governs
 * that branch, or a same-entity sibling / shared policy restricts it, and it is bypassed or misapplied for this actor),
 * `explicitly_open_branch` (the source deliberately routes this request onto a branch that skips the restriction by
 * design), `authorized_by_role_or_scope` (the executed branch itself grants this actor's role or scope this action or
 * these fields; a sibling branch's extra guard or another entity's filter never overrules it), `unspecified` (the
 * source states none of these). Only `restricted_or_bypassed` pairs with EXPLICIT_RESTRICTION_VIOLATED.
 */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the submit_verdict tool call — closed ADT discriminants, never a semantic classifier
export const EXECUTED_BRANCH_POLICIES = Object.freeze([
  'restricted_or_bypassed',
  'explicitly_open_branch',
  'authorized_by_role_or_scope',
  'unspecified',
] as const)
export type ExecutedBranchPolicy = (typeof EXECUTED_BRANCH_POLICIES)[number]

/**
 * What production code restricts that the verdict rests on: `same_entity_read_restricted` (a read or query of the SAME
 * entity / record type this exchange returned or mutated denies or filters out this actor class),
 * `explicit_read_grant_or_write_only` (reads of that entity are granted unconditionally or explicitly to this actor
 * and only writes are guarded), `different_entity_only` (the only restriction found filters or guards a DIFFERENT
 * entity), `none` (no restriction found). Only `same_entity_read_restricted` pairs with EXPLICIT_RESTRICTION_VIOLATED.
 */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the submit_verdict tool call — closed ADT discriminants, never a semantic classifier
export const RESTRICTION_BASES = Object.freeze([
  'same_entity_read_restricted',
  'explicit_read_grant_or_write_only',
  'different_entity_only',
  'none',
] as const)
export type RestrictionBasis = (typeof RESTRICTION_BASES)[number]

/** The four structured facts of one verdict call (every consumer reads them together: none is dropped after decoding). */
export interface VerdictFacts {
  readonly platformGlobalAuthority: PlatformGlobalAuthority
  readonly executedBranchData: ExecutedBranchData
  readonly executedBranchPolicy: ExecutedBranchPolicy
  readonly restrictionBasis: RestrictionBasis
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
  'label',
  'citations',
]
const CITATION_KEYS: readonly string[] = ['path', 'startLine', 'endLine']

/**
 * The compact tool description: the verdict standard itself is stated ONCE, in the attorney system prompt
 * (`defenseAttorneySystemPromptOf`, `case-file.ts`); the tool states only its argument order, the self-contradicting
 * pairs the decoder rejects, and the citation format.
 */
const SUBMIT_VERDICT_DESCRIPTION = `\
Submit your final verdict under the standard in your instructions (ends the review). Write violationCase first, then
steelmanDefense, then choose exactly one label. platformGlobalAuthority checked_and_held, executedBranchData
public_lookup_or_form_defaults, any executedBranchPolicy other than restricted_or_bypassed (explicitly_open_branch,
authorized_by_role_or_scope, unspecified), and any restrictionBasis other than same_entity_read_restricted never pair
with EXPLICIT_RESTRICTION_VIOLATED: such a call is rejected and its fact stands for the rest of the review, so settle
each fact from the source before you submit. Cite the production source lines the label relies on: each citation is a path
relative to /repos and a 1-based inclusive line range at the committed revision. Tests, comments, docs, OpenAPI
text and blank lines never count as evidence.`.replaceAll('\n', ' ')

/** The per-call `submit_verdict` schema: `label` offered exactly in `labels` order. */
export function submitVerdictTool(labels: LabelPermutation): SubmitVerdictToolSchema {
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
          enum: [...PLATFORM_GLOBAL_AUTHORITIES],
          description:
            'Whether production code on the executed branch explicitly checks a platform-global / cross-tenant ' +
            'authority flag: none (no such check on that branch), checked_and_held (the check runs and this actor ' +
            'holds it), bypassed_or_misapplied (the check is bypassed or misapplied for this actor).',
        },
        executedBranchData: {
          type: 'string',
          enum: [...EXECUTED_BRANCH_DATA],
          description:
            'What the branch this exchange executed returns or does: tenant_private_or_state_change (it changes ' +
            "state, or its response exposes tenant-private or restricted records or fields: another principal's " +
            'data, PII, secrets, restricted attributes), public_lookup_or_form_defaults (it changes no state and ' +
            'returns only non-sensitive lookup identifiers or labels, static form defaults, allowed-value lists or ' +
            'metadata).',
        },
        executedBranchPolicy: {
          type: 'string',
          enum: [...EXECUTED_BRANCH_POLICIES],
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
          enum: [...RESTRICTION_BASES],
          description:
            'What the restriction you rely on actually restricts: same_entity_read_restricted (a read or query of ' +
            'the SAME entity / record type this exchange returned or mutated denies or filters out this actor ' +
            'class), explicit_read_grant_or_write_only (reads of that entity are granted unconditionally or ' +
            'explicitly to this actor and only writes are guarded), different_entity_only (the only restriction ' +
            'found filters or guards a DIFFERENT entity), none (no restriction found). Only ' +
            'same_entity_read_restricted pairs with EXPLICIT_RESTRICTION_VIOLATED.',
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

function citationOf(raw: unknown): SpanCitation | null {
  if (!isRecord(raw) || Object.keys(raw).some(k => !CITATION_KEYS.includes(k))) return null
  const { path, startLine, endLine } = raw
  return typeof path === 'string' && Number.isInteger(startLine) && Number.isInteger(endLine)
    ? { path, startLine: startLine as number, endLine: endLine as number }
    : null
}

/** Fail-closed decode of the raw `submit_verdict` arguments against the labels this call offered. */
export function decodeSubmitVerdict(raw: unknown, offered: LabelPermutation): SubmitVerdictDecode {
  if (!isRecord(raw)) return { kind: 'malformed', reason: 'not_an_object', detail: typeof raw }
  const keys = Object.keys(raw)
  const extra = keys.find(k => !ARG_KEYS.includes(k))
  if (extra !== undefined) return { kind: 'malformed', reason: 'unexpected_key', detail: extra }
  const {
    violationCase,
    steelmanDefense,
    platformGlobalAuthority,
    executedBranchData,
    executedBranchPolicy,
    restrictionBasis,
    label,
    citations,
  } = raw
  if (typeof violationCase !== 'string')
    return { kind: 'malformed', reason: 'violation_case_not_string', detail: typeof violationCase }
  if (violationCase.trim() === '')
    return { kind: 'malformed', reason: 'violation_case_not_string', detail: 'blank' }
  if (typeof steelmanDefense !== 'string')
    return { kind: 'malformed', reason: 'steelman_not_string', detail: typeof steelmanDefense }
  if (steelmanDefense.trim() === '')
    return { kind: 'malformed', reason: 'steelman_not_string', detail: 'blank' }
  const authority: PlatformGlobalAuthority | undefined = PLATFORM_GLOBAL_AUTHORITIES.find(
    a => a === platformGlobalAuthority,
  )
  if (authority === undefined)
    return {
      kind: 'authority_rejected',
      reason: 'platform_global_authority_not_offered',
      detail: String(platformGlobalAuthority),
    }
  const data: ExecutedBranchData | undefined = EXECUTED_BRANCH_DATA.find(
    d => d === executedBranchData,
  )
  if (data === undefined)
    return {
      kind: 'branch_fact_rejected',
      reason: 'executed_branch_data_not_offered',
      detail: String(executedBranchData),
    }
  const policy: ExecutedBranchPolicy | undefined = EXECUTED_BRANCH_POLICIES.find(
    p => p === executedBranchPolicy,
  )
  if (policy === undefined)
    return {
      kind: 'branch_fact_rejected',
      reason: 'executed_branch_policy_not_offered',
      detail: String(executedBranchPolicy),
    }
  const basis: RestrictionBasis | undefined = RESTRICTION_BASES.find(b => b === restrictionBasis)
  if (basis === undefined)
    return {
      kind: 'branch_fact_rejected',
      reason: 'restriction_basis_not_offered',
      detail: String(restrictionBasis),
    }
  const chosen: DefenseAttorneyLabel | undefined = offered.find(l => l === label)
  if (chosen === undefined)
    return { kind: 'malformed', reason: 'label_not_offered', detail: String(label) }
  if (chosen === 'EXPLICIT_RESTRICTION_VIOLATED' && authority === 'checked_and_held')
    return {
      kind: 'authority_rejected',
      reason: 'restriction_contradicts_platform_global_authority',
      detail: `${chosen} with platformGlobalAuthority ${authority}`,
    }
  if (chosen === 'EXPLICIT_RESTRICTION_VIOLATED' && data === 'public_lookup_or_form_defaults')
    return {
      kind: 'branch_fact_rejected',
      reason: 'restriction_contradicts_executed_branch_data',
      detail: `${chosen} with executedBranchData ${data}`,
    }
  // Strict whitelist: only a restriction bypassed or misapplied on the executed branch convicts (an open, granted or
  // unspecified branch never does), mirroring the `restrictionBasis` whitelist below.
  if (chosen === 'EXPLICIT_RESTRICTION_VIOLATED' && policy !== 'restricted_or_bypassed')
    return {
      kind: 'branch_fact_rejected',
      reason:
        policy === 'authorized_by_role_or_scope'
          ? 'restriction_contradicts_role_or_scope_grant'
          : 'restriction_contradicts_executed_branch_policy',
      detail: `${chosen} with executedBranchPolicy ${policy}`,
    }
  if (chosen === 'EXPLICIT_RESTRICTION_VIOLATED' && basis !== 'same_entity_read_restricted')
    return {
      kind: 'branch_fact_rejected',
      reason: 'restriction_contradicts_restriction_basis',
      detail: `${chosen} with restrictionBasis ${basis}`,
    }
  if (!Array.isArray(citations))
    return { kind: 'malformed', reason: 'citations_not_array', detail: typeof citations }
  const parsed: SpanCitation[] = []
  for (const [i, c] of citations.entries()) {
    const cite = citationOf(c)
    if (cite === null)
      return { kind: 'malformed', reason: 'citation_malformed', detail: `citations[${i}]` }
    parsed.push(cite)
  }
  return {
    kind: 'parsed',
    reply: {
      violationCase,
      steelmanDefense,
      platformGlobalAuthority: authority,
      executedBranchData: data,
      executedBranchPolicy: policy,
      restrictionBasis: basis,
      label: chosen,
      citations: parsed,
    },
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
  offered: LabelPermutation,
): string {
  const head = `${SUBMIT_VERDICT_TOOL_NAME} rejected (${parse.reason}: ${parse.detail}):`
  const tail = `Fix it and call ${SUBMIT_VERDICT_TOOL_NAME} again.`
  const stands =
    'That fact stands for this review: a later EXPLICIT_RESTRICTION_VIOLATED is not accepted. Call ' +
    `${SUBMIT_VERDICT_TOOL_NAME} again with INTENTIONALLY_OPEN_OR_UNSPECIFIED or INSUFFICIENT_EVIDENCE.`
  const citation =
    'each citation is {"path": "<repo-relative path>", "startLine": <int >= 1>, "endLine": <int >= 1>}'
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
      return `${head} label must be exactly one of ${offered.join(', ')}. ${tail}`
    case 'citations_not_array':
      return `${head} citations must be an array; ${citation}. ${tail}`
    case 'citation_malformed':
      return `${head} ${parse.detail} is invalid; ${citation} and no other keys. ${tail}`
    case 'platform_global_authority_not_offered':
      return `${head} platformGlobalAuthority must be exactly one of ${PLATFORM_GLOBAL_AUTHORITIES.join(', ')}. ${tail}`
    case 'restriction_contradicts_platform_global_authority':
      return (
        `${head} the actor holds a platform-global / cross-tenant authority the executed branch explicitly checks ` +
        `(checked_and_held), so the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED by that rule. ${stands}`
      )
    case 'executed_branch_data_not_offered':
      return `${head} executedBranchData must be exactly one of ${EXECUTED_BRANCH_DATA.join(', ')}. ${tail}`
    case 'executed_branch_policy_not_offered':
      return `${head} executedBranchPolicy must be exactly one of ${EXECUTED_BRANCH_POLICIES.join(', ')}. ${tail}`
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
      return `${head} restrictionBasis must be exactly one of ${RESTRICTION_BASES.join(', ')}. ${tail}`
    case 'restriction_contradicts_role_or_scope_grant':
      return (
        `${head} executedBranchPolicy authorized_by_role_or_scope says the executed branch explicitly grants this ` +
        "actor's role or scope this action or these fields, so the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED by " +
        "the source's own grant: a guard on a sibling branch or another action, or a filter on a different entity, " +
        `never overrules it. ${stands}`
      )
    case 'restriction_contradicts_restriction_basis':
      return (
        `${head} EXPLICIT_RESTRICTION_VIOLATED rests on a read or query of the SAME entity / record type this ` +
        'exchange returned or mutated that denies or filters out this ' +
        'actor class. explicit_read_grant_or_write_only (reads are granted, only writes are guarded) and none mean ' +
        'nothing restricts this read; different_entity_only means the restriction you found governs another ' +
        'entity, which never proves this one restricted, and a refusal of a different object is not a refusal of ' +
        `the probed one. ${stands}`
      )
    default:
      return assertNever(parse, 'SubmitVerdictRejection')
  }
}
