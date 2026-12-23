/**
 * The source reviewer's ONE terminal tool, `submit_source_evidence_verdict`, and its handling inside one conversation.
 *
 * The schema is minted per call: `label` is an enum in a host-drawn permutation, and both sides are argued
 * (`vulnerabilityCase`, `steelmanDefense`, `guardCheckTrace`) and the five closed facts (`review-facts.ts`) are stated
 * before it. `decodeSourceEvidenceVerdict` is the fail-closed decoder: an unknown or missing key, a blank argument, an
 * unoffered fact value or label, or an empty / malformed citation list is `malformed`; a defect paired with a fact
 * outside the convicting tuple, or without both citation roles, is `fact_rejected`. JSON key order is never read
 * (provider serializers reorder keys).
 *
 * `createSourceEvidenceSubmissions` answers a rejected call with the exact invalid field so the model can resubmit, a
 * verdict written beside other tool calls with a request to send it alone (it predates their results), and a defect
 * whose citations do not resolve at the pinned intake commit with exactly ONE span resubmission. A defect that
 * contradicts its own fact is rejected once and that fact stands (`selfContradictionOf`): a later defect ends the
 * conversation without a verdict, so the fact can never be flipped until the same defect passes. None of that settles
 * anything: `settleSourceEvidencedVerdict` (`verdict.ts`) re-checks the accepted call and is the only gate.
 */
import {
  rejectedSpanText,
  verifyCitedSpans,
  type PinnedRepo,
  type SourceLiveness,
} from '../policy-corroboration/span-attestor.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  CITATION_ROLES,
  FACT_VALUES,
  nonConvictingFactOf,
  SOURCE_FACT_KEYS,
  type FactScope,
  type SourceFactKey,
  type SourceReviewFacts,
} from './review-facts.ts'
import type { SourceCitation, SourceEvidenceLabel, SourceEvidenceReply } from './verdict.ts'

export const SUBMIT_SOURCE_EVIDENCE_TOOL_NAME = 'submit_source_evidence_verdict'

// @syntactic-regex: wire-grammar JSON Schema `enum` of the submit_source_evidence_verdict tool call — closed ADT discriminants, never a semantic classifier
export const SOURCE_EVIDENCE_LABELS = Object.freeze([
  'SOURCE_EVIDENCED_DEFECT',
  'MITIGATED_OR_GUARDED',
  'INSUFFICIENT_EVIDENCE',
] as const satisfies readonly SourceEvidenceLabel[])

/** The free-text arguments, in the order the schema asks for them (each one is required and non-blank). */
const TEXT_ARGS = {
  vulnerabilityCase:
    'The strongest case that production code has this defect: the entry point, the missing or broken check, the effect.',
  steelmanDefense:
    'The strongest good-faith defense that the code is safe or intended, answering vulnerabilityCase.',
  guardCheckTrace:
    'One line per layer you read (router mount, middleware, handler, policy, ORM scope): `file:line -> effect on ' +
    'this path`.',
  missingRuntimeProofReason:
    'Why no runtime proof exists for this defect (e.g. the route is not mounted, a secret is missing, the operation ' +
    'is destructive).',
} as const
type TextArg = keyof typeof TEXT_ARGS
const TEXT_KEYS = Object.keys(TEXT_ARGS) as TextArg[]
const ARG_KEYS: readonly string[] = [...TEXT_KEYS, ...SOURCE_FACT_KEYS, 'label', 'citations']

/** The bearer-capability grant, stated once for the reviewer's system prompt and the tool schema. */
export const BEARER_CAPABILITY_GRANT_RULE =
  'A verified capability, share, or link token lookup (serving a record or summary when an active token matches) is ' +
  'itself an active `authorized_by_role_or_scope` grant — a bearer capability authorizes whoever presents the active ' +
  'token and does not require a separate caller-identity or tenant-membership check.'

const FACT_DESCRIPTIONS: Readonly<Record<SourceFactKey, string>> = {
  platformGlobalAuthority:
    'Whether executable code on this path checks a platform-global / cross-tenant authority flag: none (no such ' +
    'check), checked_and_held (it runs and this caller holds the authority), bypassed_or_misapplied.',
  executedBranchData:
    'What the branch this request executes returns or does: tenant_private_or_state_change (it changes state or ' +
    'exposes tenant-private or restricted records or fields), public_lookup_or_form_defaults (it changes no state and ' +
    'returns only non-sensitive lookup identifiers or labels, form defaults or metadata). An operational status or ' +
    'health value (e.g. a running/idle flag) or a lookup branch returning only non-sensitive identifiers or metadata ' +
    'is public_lookup_or_form_defaults (label MITIGATED_OR_GUARDED), even when sibling routes return 404 or other ' +
    'branches of the resource are restricted.',
  executedBranchPolicy:
    'What executable code decides for that branch: restricted_or_bypassed (a restriction on it, or a same-entity ' +
    'sibling or shared policy, is bypassed, misapplied or omitted for this caller), explicitly_open_branch (the ' +
    'source deliberately routes this request onto a branch that skips the restriction by design, e.g. a lookup or ' +
    'options branch serving identifiers or dropdown values without the guard its other branches run, an unconditional ' +
    'read-open directory whose reads skip the guard its writes run, or a search or directory branch overriding an ' +
    'inherited scope by design, as opposed to a guard omitted on a direct record lookup), ' +
    'authorized_by_role_or_scope (the code grants this caller the access through a role, scope, membership, share, ' +
    'token or visibility rule), unspecified (the code states none of these). ' +
    BEARER_CAPABILITY_GRANT_RULE,
  restrictionBasis:
    'What the restriction you rely on restricts: same_entity_read_restricted (a guard on this path that is ' +
    'bypassed or misapplied for this caller, or another read, query or mutation of the same entity or ' +
    'underlying record type, including sibling collections or variants of that same resource, or a shared policy, ' +
    'scope, middleware or policy config governing that resource, that denies or filters out this caller class), ' +
    'explicit_read_grant_or_write_only (reads are granted and only writes are guarded), different_entity_only (it ' +
    'guards an unrelated entity), none (no restriction found).',
  requirementBasis:
    'What establishes that the check is needed: executable_production_code (committed production code or ' +
    'committed production policy config: handlers, middleware, policies, ORM scopes, voters, YAML/JSON authorization ' +
    'or access-policy config files), non_executable_text_only (only a comment, a docstring, a commented-out or ' +
    'disabled annotation or middleware, a README, an OpenAPI/Swagger API description, a test or the claim says so), ' +
    'none_found.',
}

export interface SourceEvidenceToolSchema {
  readonly name: typeof SUBMIT_SOURCE_EVIDENCE_TOOL_NAME
  readonly description: string
  readonly parameters: Readonly<Record<string, unknown>>
}

/** The per-call schema: `label` offered exactly in `labels` order, each fact the values its class's scope admits. */
export function submitSourceEvidenceTool(
  labels: readonly SourceEvidenceLabel[],
  scope: FactScope,
): SourceEvidenceToolSchema {
  return {
    name: SUBMIT_SOURCE_EVIDENCE_TOOL_NAME,
    description:
      'Submit your final verdict under the standard in your instructions (ends the review). Argue vulnerabilityCase, ' +
      'steelmanDefense and guardCheckTrace first, settle each fact from the source, then choose exactly one label. ' +
      'SOURCE_EVIDENCED_DEFECT pairs only with facts that describe a restriction executable code establishes and this ' +
      'path escapes; any other pairing is rejected and its fact stands for the rest of the review. Cite the ' +
      'production source lines the label relies on: each citation is a path relative to /repos, a 1-based inclusive ' +
      'line range at the committed revision, and its role: unguarded_path (the code that runs without the check) or ' +
      'restriction (the executable code or committed policy config that establishes the check). Tests, ' +
      'comments, docs and blank lines never count as evidence.',
    parameters: {
      type: 'object',
      properties: {
        ...Object.fromEntries(
          TEXT_KEYS.map(key => [key, { type: 'string', description: TEXT_ARGS[key] }]),
        ),
        ...Object.fromEntries(
          SOURCE_FACT_KEYS.map(key => [
            key,
            { type: 'string', enum: FACT_VALUES[scope][key], description: FACT_DESCRIPTIONS[key] },
          ]),
        ),
        label: { type: 'string', enum: [...labels] },
        citations: {
          type: 'array',
          minItems: 1,
          items: {
            type: 'object',
            properties: {
              path: { type: 'string' },
              startLine: { type: 'integer', minimum: 1 },
              endLine: { type: 'integer', minimum: 1 },
              role: { type: 'string', enum: CITATION_ROLES },
            },
            required: ['path', 'startLine', 'endLine', 'role'],
            additionalProperties: false,
          },
        },
      },
      required: [...ARG_KEYS],
      additionalProperties: false,
    },
  }
}

export type SourceEvidenceDecode =
  | { readonly kind: 'parsed'; readonly reply: SourceEvidenceReply }
  | { readonly kind: 'malformed'; readonly detail: string }
  | {
      readonly kind: 'fact_rejected'
      /** `contradicting_fact`: the call admits the code is not defective; `missing_citation_role`: it can be completed. */
      readonly reason: 'contradicting_fact' | 'missing_citation_role'
      readonly detail: string
    }

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

function citationOf(raw: unknown): SourceCitation | null {
  if (!isRecord(raw)) return null
  const { path, startLine, endLine, role: rawRole, ...extra } = raw
  const role = CITATION_ROLES.find(r => r === rawRole)
  return role !== undefined &&
    Object.keys(extra).length === 0 &&
    typeof path === 'string' &&
    typeof startLine === 'number' &&
    typeof endLine === 'number'
    ? { path, startLine, endLine, role }
    : null
}

type OfferedFacts = { readonly [K in SourceFactKey]: SourceReviewFacts[K] | undefined }
const isComplete = (facts: OfferedFacts): facts is SourceReviewFacts =>
  SOURCE_FACT_KEYS.every(key => facts[key] !== undefined)

/** Fail-closed decode of the raw arguments against the labels and the fact values this call offered. */
export function decodeSourceEvidenceVerdict(
  raw: unknown,
  offered: readonly SourceEvidenceLabel[],
  scope: FactScope,
): SourceEvidenceDecode {
  const malformed = (detail: string): SourceEvidenceDecode => ({ kind: 'malformed', detail })
  if (!isRecord(raw))
    return malformed(`arguments must be one object with keys ${ARG_KEYS.join(', ')}`)
  const extra = Object.keys(raw).find(k => !ARG_KEYS.includes(k))
  if (extra !== undefined)
    return malformed(`unexpected key ${extra}; the keys are ${ARG_KEYS.join(', ')}`)
  const texts = new Map<TextArg, string>()
  for (const key of TEXT_KEYS) {
    const value = raw[key]
    if (typeof value !== 'string' || value.trim() === '')
      return malformed(`${key} must be a non-empty string`)
    texts.set(key, value)
  }
  const offeredFact = <K extends SourceFactKey>(key: K): SourceReviewFacts[K] | undefined => {
    const values: readonly SourceReviewFacts[K][] = FACT_VALUES[scope][key]
    return values.find(v => v === raw[key])
  }
  const facts = {
    platformGlobalAuthority: offeredFact('platformGlobalAuthority'),
    executedBranchData: offeredFact('executedBranchData'),
    executedBranchPolicy: offeredFact('executedBranchPolicy'),
    restrictionBasis: offeredFact('restrictionBasis'),
    requirementBasis: offeredFact('requirementBasis'),
  }
  if (!isComplete(facts)) {
    const key = SOURCE_FACT_KEYS.find(k => facts[k] === undefined)!
    return malformed(`${key} must be exactly one of ${FACT_VALUES[scope][key].join(', ')}`)
  }
  const label = offered.find(l => l === raw['label'])
  if (label === undefined) return malformed(`label must be exactly one of ${offered.join(', ')}`)
  const defect = label === 'SOURCE_EVIDENCED_DEFECT'
  const contradiction = defect ? nonConvictingFactOf(facts, scope) : null
  if (contradiction !== null)
    return {
      kind: 'fact_rejected',
      reason: 'contradicting_fact',
      detail: `${label} with ${contradiction}`,
    }
  const { citations } = raw
  if (!Array.isArray(citations) || citations.length === 0)
    return malformed('citations must be a non-empty array')
  const parsed: SourceCitation[] = []
  for (const [i, c] of citations.entries()) {
    const cite = citationOf(c)
    if (cite === null)
      return malformed(
        `citations[${i}] must be {"path": "<repo-relative path>", "startLine": <int >= 1>, "endLine": <int >= 1>, ` +
          `"role": "${CITATION_ROLES.join('" | "')}"}`,
      )
    parsed.push(cite)
  }
  const missingRole = CITATION_ROLES.find(
    role =>
      (role === 'unguarded_path' || scope === 'access_control') &&
      !parsed.some(c => c.role === role),
  )
  if (defect && missingRole !== undefined)
    return {
      kind: 'fact_rejected',
      reason: 'missing_citation_role',
      detail: `${label} without a ${missingRole} citation`,
    }
  return {
    kind: 'parsed',
    reply: {
      vulnerabilityCase: texts.get('vulnerabilityCase')!,
      steelmanDefense: texts.get('steelmanDefense')!,
      guardCheckTrace: texts.get('guardCheckTrace')!,
      missingRuntimeProofReason: texts.get('missingRuntimeProofReason')!,
      ...facts,
      label,
      citations: parsed,
    },
  }
}

/** The fact a self-contradicting defect admitted (`null`: the call is a verdict, or can still be completed). */
export function selfContradictionOf(decoded: SourceEvidenceDecode): string | null {
  switch (decoded.kind) {
    case 'parsed':
    case 'malformed':
      return null
    case 'fact_rejected':
      return decoded.reason === 'contradicting_fact' ? decoded.detail : null
    default:
      return assertNever(decoded, 'SourceEvidenceDecode')
  }
}

/** One conversation's end: the raw arguments of its last verdict call, or why it has none. */
export type SourceEvidenceInvocation =
  | { readonly kind: 'submitted'; readonly args: unknown }
  | { readonly kind: 'failed'; readonly detail: string }

type SubmissionCheck =
  | { readonly kind: 'accepted'; readonly end: SourceEvidenceInvocation }
  | { readonly kind: 'rejected'; readonly toolResult: string }

export interface SourceEvidenceSubmissions {
  readonly submit: (turnToolCalls: number, rawArguments: string) => SubmissionCheck
  readonly unfinished: () => SourceEvidenceInvocation
}

const NAME = SUBMIT_SOURCE_EVIDENCE_TOOL_NAME

/** The verdict handling of ONE conversation (see the module comment). */
export function createSourceEvidenceSubmissions(
  labels: readonly SourceEvidenceLabel[],
  scope: FactScope,
  source: { readonly repo: PinnedRepo; readonly liveness: SourceLiveness },
): SourceEvidenceSubmissions {
  let last: SourceEvidenceInvocation = { kind: 'failed', detail: `ended_without_${NAME}` }
  let spanRetry: 'available' | 'spent' = 'available'
  /** The first self-contradiction of the conversation (`null` until one is submitted; never cleared). */
  let admitted: string | null = null
  const rejected = (why: string): SubmissionCheck => ({
    kind: 'rejected',
    toolResult: `${NAME} rejected: ${why}`,
  })
  return {
    submit: (turnToolCalls, rawArguments) => {
      let args: unknown
      let notJson: string | null = null
      try {
        args = JSON.parse(rawArguments)
      } catch (err) {
        notJson = `arguments not JSON: ${(err as Error).message}`
      }
      const decoded = decodeSourceEvidenceVerdict(args, labels, scope)
      const contradiction = selfContradictionOf(decoded)
      if (turnToolCalls !== 1) {
        // Never a verdict (it predates its turn's results), but the fact it admitted still stands.
        admitted ??= contradiction
        return rejected(
          `this turn made ${turnToolCalls} tool calls, so the verdict was written before their results. Read them, ` +
            `then call ${NAME} as the only tool call of a turn.`,
        )
      }
      if (notJson !== null) {
        last = { kind: 'failed', detail: notJson }
        return rejected(`${notJson}. Send one JSON object and call ${NAME} again.`)
      }
      const convicts =
        decoded.kind === 'fact_rejected' ||
        (decoded.kind === 'parsed' && decoded.reply.label === 'SOURCE_EVIDENCED_DEFECT')
      if (admitted !== null && convicts) {
        last = { kind: 'failed', detail: `sticky_contradiction: ${admitted}` }
        return { kind: 'accepted', end: last }
      }
      last = { kind: 'submitted', args }
      switch (decoded.kind) {
        case 'parsed':
          break
        case 'malformed':
          return rejected(`${decoded.detail}. Fix it and call ${NAME} again.`)
        case 'fact_rejected':
          if (contradiction === null)
            return rejected(
              `${decoded.detail}. A defect cites the code that runs without the check (unguarded_path)` +
                (scope === 'access_control'
                  ? ' and the executable code that establishes it (restriction); when no such code exists, the ' +
                    'label is not a defect. '
                  : '. ') +
                `Call ${NAME} again.`,
            )
          admitted = contradiction
          return rejected(
            `${contradiction}: by that fact the source does not establish this defect. The fact stands for this ` +
              `review: a later SOURCE_EVIDENCED_DEFECT is not accepted. Call ${NAME} again with ` +
              'MITIGATED_OR_GUARDED or INSUFFICIENT_EVIDENCE.',
          )
        default:
          return assertNever(decoded, 'SourceEvidenceDecode')
      }
      const { label, citations } = decoded.reply
      if (label === 'SOURCE_EVIDENCED_DEFECT' && spanRetry === 'available') {
        const bad = verifyCitedSpans(source.liveness, source.repo, citations).flatMap(c =>
          c.kind === 'rejected' ? [rejectedSpanText(c)] : [],
        )
        if (bad.length > 0) {
          spanRetry = 'spent'
          return rejected(
            [
              `${bad.length} of ${citations.length} cited spans did not resolve at the intake commit:`,
              ...bad.map(line => `  ${line}`),
              `Re-read the cited files, then call ${NAME} again with every citation corrected or removed. This is the ` +
                'only span resubmission: if any citation still fails to resolve, the verdict is discarded.',
            ].join('\n'),
          )
        }
      }
      return { kind: 'accepted', end: last }
    },
    unfinished: () => last,
  }
}
