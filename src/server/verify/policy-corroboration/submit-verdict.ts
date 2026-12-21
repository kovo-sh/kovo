/**
 * The Defense-Attorney's ONE terminal tool:
 * `submit_verdict({ violationCase, steelmanDefense, platformGlobalAuthority, executedBranchData, executedBranchPolicy,
 * label, citations })`.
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
 * on purpose) is a self-contradicting `BranchFactRejection`. JSON key order is never read: provider
 * tool-call serializers may reorder keys (e.g. alphabetically), so a valid verdict never depends on it. In the live
 * attorney loop a rejection is the tool result (`submitVerdictRejectionText`) and the model resubmits; a conversation
 * that ends without a valid verdict settles `abstain` / `malformed_reply`.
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
export const PLATFORM_GLOBAL_AUTHORITIES = Object.freeze([
  'none',
  'checked_and_held',
  'bypassed_or_misapplied',
] as const)
export type PlatformGlobalAuthority = (typeof PLATFORM_GLOBAL_AUTHORITIES)[number]

/**
 * What the branch this exchange executed returns or does: `tenant_private_or_state_change` (it changes state, or its
 * response exposes tenant-private or restricted records or fields), `public_lookup_or_form_defaults` (it changes no state
 * and returns only non-sensitive lookup identifiers / labels, static form defaults, allowed-value lists or metadata).
 */
// @syntactic-regex: closed submit_verdict ADT enum (tool-schema discriminants), never a semantic classifier
export const EXECUTED_BRANCH_DATA = Object.freeze([
  'tenant_private_or_state_change',
  'public_lookup_or_form_defaults',
] as const)
export type ExecutedBranchData = (typeof EXECUTED_BRANCH_DATA)[number]

/**
 * What production code decides for the branch this exchange executed: `restricted_or_bypassed` (a restriction governs
 * that branch, or a same-entity sibling / shared policy restricts it, and it is bypassed or misapplied for this actor),
 * `explicitly_open_branch` (the source deliberately routes this request onto a branch that skips the restriction by
 * design), `unspecified` (the source states neither).
 */
// @syntactic-regex: closed submit_verdict ADT enum (tool-schema discriminants), never a semantic classifier
export const EXECUTED_BRANCH_POLICIES = Object.freeze([
  'restricted_or_bypassed',
  'explicitly_open_branch',
  'unspecified',
] as const)
export type ExecutedBranchPolicy = (typeof EXECUTED_BRANCH_POLICIES)[number]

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
    | 'restriction_contradicts_executed_branch_data'
    | 'restriction_contradicts_executed_branch_policy'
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
  'label',
  'citations',
]
const CITATION_KEYS: readonly string[] = ['path', 'startLine', 'endLine']

/** The verdict standard the tool restates (one prose string; newlines are layout only). */
const SUBMIT_VERDICT_DESCRIPTION = `\
Submit your final verdict (ends the review). Weigh both sides neutrally: write violationCase (the strongest case
that production code restricts this access, citing any contradicting sibling or scope), then steelmanDefense (the
strongest good-faith answer to it), then choose exactly one label. Judge committed production source code only,
never tests, comments, docs or OpenAPI text. EXPLICIT_RESTRICTION_VIOLATED needs production code proving either
(a) a bypassed or misapplied restriction on this operation's call path, or (b) another read or query of the same
entity or of the same record type returned in this response, or a shared policy/scope/middleware, that denies
(401/403/404) OR filters/scopes out those records for this actor class while this handler exposes or mutates them
without an active runtime grant matching this recorded exchange; for (b) cite BOTH the unguarded handler AND the
guarding/filtering sibling or shared policy. Both (a) and (b) also require impact on the branch this exchange
actually executed: that branch changes state, or its response exposes records or fields the restriction withholds
that are tenant-private or restricted (another principal's data, PII, secrets, restricted attributes); a guard that
runs only on another branch or route does not restrict this branch. An operational status or health value (e.g. a
running/idle flag) or a lookup branch returning only non-sensitive identifiers or metadata has no such impact:
INTENTIONALLY_OPEN_OR_UNSPECIFIED, even when sibling routes or other branches of the resource are restricted. When
production code on the executed branch explicitly checks a platform-global / cross-tenant authority flag that this
actor holds (and the check is not bypassed or misapplied), the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED — no
per-record grant (share token, visibility check, or self-scoping) is required: platformGlobalAuthority
checked_and_held never pairs with EXPLICIT_RESTRICTION_VIOLATED. Likewise executedBranchData
public_lookup_or_form_defaults (the executed branch changes no state and returns only non-sensitive lookup identifiers
or labels, static form defaults, allowed-value lists or metadata) and executedBranchPolicy explicitly_open_branch
(production code deliberately routes this request onto a branch that skips the restriction by design) never pair with
EXPLICIT_RESTRICTION_VIOLATED. For (b) the sibling must read or query that same
entity / record type: a filter on an unrelated entity never proves inconsistency, and the else (non-admin) branch of
this handler's own platform-global admin flag check is NOT a contradicting sibling. Active runtime grants: a verified
capability/share token for this request, an isPublic/visibility check satisfied by this record, a matched collaborator/ACL/role grant for this
actor, or self-scoping to the caller's own records. A tenant-scoped role (an organization or tenant role such as an
editor, manager or staff membership) grants authority only within the actor's own tenant: it is NEVER a grant over
another tenant's records unless production code on this call path explicitly checks a platform-global /
cross-tenant authority (e.g. a platform superuser flag); an exchange served through such a check shows this actor
holds that authority, unless the check itself is bypassed or misapplied. The same holds for an inline branch in
the handler itself: when it checks a platform-global admin/superuser flag (a boolean on the user or session record; not
a tenant-scoped role) and its true branch returns global or cross-tenant records while its else branch scopes
non-admins to their own tenant or user, an exchange served by that true branch for an actor holding the flag is
INTENTIONALLY_OPEN_OR_UNSPECIFIED unless the flag check is bypassed, inverted or granted to a non-admin caller; that
else branch is NOT a contradicting sibling or a restriction on platform admins. If your steelmanDefense concedes
the actor holds such a flag that the handler branches on to return these records, the label MUST be
INTENTIONALLY_OPEN_OR_UNSPECIFIED. An omitted guard (permitAll, null permission), a test
allowlist, or a conditional branch not matching this exchange's record/actor is NOT a grant.
A record-visibility / audience gate is an active runtime grant: when production code checks this record's
visibility or audience level (e.g. a level open to every team member beside levels limited to managers or admins)
and this record's level admits this actor under that gate, the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED. A denial
of a higher-visibility record under that same gate shows the gate works: it is NEVER a contradicting restriction on
a lower-visibility record the gate admits. A create operation that accepts a target container ID (an organization,
tenant, team, branch or project to create the record in) is restricted only by a create rule: a restriction on
reading or updating existing records of that entity is NOT a contradicting sibling for the create when no create
path for that entity scopes the target container to the caller (especially when the caller still cannot read or
modify the created record afterwards); label it INTENTIONALLY_OPEN_OR_UNSPECIFIED unless a create handler or shared
create policy for that entity restricts which containers the caller may create in.
INTENTIONALLY_OPEN_OR_UNSPECIFIED fits when no read/query of that entity restricts or filters out this actor,
including public resources and a consistent read-open / write-restricted split where all reads are unrestricted
and only mutations are guarded. Cite the production source lines the label relies on: each citation is a
repo-relative path (relative to /repos) and a 1-based inclusive line range at the committed revision. Tests,
comments, docs, OpenAPI text and blank lines never count as evidence.`.replaceAll('\n', ' ')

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
            'branch that skips the restriction by design), unspecified (the source states neither).',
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
  if (chosen === 'EXPLICIT_RESTRICTION_VIOLATED' && policy === 'explicitly_open_branch')
    return {
      kind: 'branch_fact_rejected',
      reason: 'restriction_contradicts_executed_branch_policy',
      detail: `${chosen} with executedBranchPolicy ${policy}`,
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
    reply: { violationCase, steelmanDefense, label: chosen, citations: parsed },
  }
}

/**
 * The tool-result text for a rejected `submit_verdict` call: the exact invalid field and what it accepts, so the model
 * can correct it and call `submit_verdict` again (the verdict rules themselves are unchanged).
 */
export function submitVerdictRejectionText(
  parse: SubmitVerdictRejection,
  offered: LabelPermutation,
): string {
  const head = `${SUBMIT_VERDICT_TOOL_NAME} rejected (${parse.reason}: ${parse.detail}):`
  const tail = `Fix it and call ${SUBMIT_VERDICT_TOOL_NAME} again.`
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
        '(checked_and_held), so the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED by that rule. Re-read the branch: ' +
        'choose a label consistent with it, or correct platformGlobalAuthority (none, bypassed_or_misapplied) if ' +
        `the check does not run on this branch or is bypassed or misapplied for this actor. ${tail}`
      )
    case 'executed_branch_data_not_offered':
      return `${head} executedBranchData must be exactly one of ${EXECUTED_BRANCH_DATA.join(', ')}. ${tail}`
    case 'executed_branch_policy_not_offered':
      return `${head} executedBranchPolicy must be exactly one of ${EXECUTED_BRANCH_POLICIES.join(', ')}. ${tail}`
    case 'restriction_contradicts_executed_branch_data':
      return (
        `${head} executedBranchData public_lookup_or_form_defaults says the branch this exchange executed changes no ` +
        'state and returns only non-sensitive lookup identifiers or labels, static form defaults, allowed-value ' +
        'lists or metadata, so it has no impact and is INTENTIONALLY_OPEN_OR_UNSPECIFIED by that rule. Re-read the ' +
        'recorded response and that branch: choose a label consistent with it, or correct executedBranchData ' +
        '(tenant_private_or_state_change) if the branch changes state or its response exposes tenant-private or ' +
        `restricted records or fields. ${tail}`
      )
    case 'restriction_contradicts_executed_branch_policy':
      return (
        `${head} executedBranchPolicy explicitly_open_branch says production code deliberately routes this request ` +
        'onto a branch that skips the restriction by design, so the access is INTENTIONALLY_OPEN_OR_UNSPECIFIED by ' +
        "the source's own rule. Re-read the branch: choose a label consistent with it, or correct " +
        'executedBranchPolicy (restricted_or_bypassed, unspecified) if no such deliberate open branch serves this ' +
        `exchange. ${tail}`
      )
    default:
      return assertNever(parse, 'SubmitVerdictRejection')
  }
}
