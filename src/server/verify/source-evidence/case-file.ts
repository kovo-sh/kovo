/**
 * What the blind source reviewer reads: one system prompt (the standard, stated once for every class) and one case file.
 *
 *   - a board lead's case file is the operation, the class it names and its claim text(s), quoted as unverified data;
 *   - a kernel-rejected lead's case file is the SAME blinded wire projection Tier 2 shows (`defenseCaseDocOf`: neutral
 *     persona tokens, scrubbed bodies), so no reject code, admit class or earlier tier's outcome can reach the reviewer,
 *     under the wire-reading guide Tier 2 states with it (`WIRE_READING_GUIDE`).
 *
 * It also holds the messages of the independent span-claim check: the reviewer's assertions and facts, the masked
 * committed lines it cited with their roles, the recorded probe and its post-run requests, never its conversation, case
 * file or label.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  attorneyNetworkTextOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
  UNTRUSTED_DATA_RULE,
  type AttorneyNetwork,
} from '../policy-corroboration/case-file.ts'
import type { HostDraw } from '../policy-corroboration/host-draw.ts'
import type { PostRunExchange } from '../policy-corroboration/post-run-exchanges.ts'
import { MASKED_SOURCE_MARK } from '../policy-corroboration/span-attestor.ts'
import {
  SPAN_CLAIM_TOOL_NAME,
  spanClaimProbeOf,
  type SpanClaimProbe,
  type SpanClaimSpan,
} from '../policy-corroboration/span-claim-check.ts'
import {
  RESTRICTION_BASIS_GUIDE,
  SOURCE_FACT_KEYS,
  WIRE_READING_GUIDE,
  type SourceReviewFacts,
} from '../policy-corroboration/verdict-facts-shared.ts'
import type { SourceEvidenceCandidate } from './intake.ts'
import { BEARER_CAPABILITY_GRANT_RULE, SUBMIT_SOURCE_EVIDENCE_TOOL_NAME } from './submit-verdict.ts'

/** The reviewer's system prompt, per network binding. */
export const sourceReviewerSystemPromptOf = (network: AttorneyNetwork): string => `\
You review whether committed production source code really has a suspected security defect. Most suspicions are wrong:
the guard exists somewhere the person who raised it did not look, or the code grants the access on purpose. Report a
defect only when the code itself shows a rule that this path escapes.
The application repository is mounted read-only at /repos. Use bash (rg, sed -n, cat, ls, jq, ast-grep, python3) to read
it. Your private scratch directory is /kovo-scratch. ${attorneyNetworkTextOf(network)}
${UNTRUSTED_DATA_RULE}
The case file states the operation and either the claim someone raised (unverified text, possibly wrong about files,
lines or behavior) or the HTTP exchanges a verifier recorded without reaching a conclusion.
Read two places before deciding: (1) the handler and everything on its call path (router mounts, middleware, guards,
policies, ORM scopes, the sink), and (2) the handlers of the same entity (other reads, updates or deletes of it) and the
shared policies and scopes that govern it. Then decide: do not search further. Record guardCheckTrace as one line per
layer you read, \`file:line -> effect on this path\`, with no prose around it.
Question: does executable production code restrict this operation so that this caller should NOT obtain what it gives
them, or is the access guarded, granted, intended or simply unspecified?
Committed production code AND committed production policy config establish a restriction: handlers, middleware, policies,
ORM scopes, voters, and committed YAML/JSON authorization or access-policy config files. Both count as executable code
throughout these instructions, and requirementBasis is executable_production_code for either. A comment, a docstring, a
commented-out or disabled annotation or middleware, a README, an OpenAPI/Swagger API description, a test or the claim
itself never establishes that a check is needed, however explicit it is: when only such text asks for the check,
requirementBasis is non_executable_text_only and there is no defect. A handler without a guard is not a defect by itself:
name the executable code that restricts the same entity.
SOURCE_EVIDENCED_DEFECT requires all of these:
  - executable code restricts this entity for this caller class: a guard on this path that is bypassed or misapplied, or
    another operation on the same entity or underlying record type (including sibling collections or variants of that
    same resource, or a shared policy, scope, middleware or policy config governing that resource) that denies or
    filters out this caller class where this path omits it. State which as restrictionBasis:
${RESTRICTION_BASIS_GUIDE}.
    Only same_entity_read_restricted and, for a write, same_entity_same_operation_restricted are defects;
  - the branch this request executes changes state or exposes tenant-private or restricted data. An operational
    status or health value (e.g. a running/idle flag) or a lookup branch returning only non-sensitive identifiers or
    metadata has no such impact (executedBranchData: public_lookup_or_form_defaults, MITIGATED_OR_GUARDED), even when
    sibling routes return 404 or other branches of the resource are restricted. The same holds for an options list and
    static form defaults;
  - the executed branch is not an explicitly_open_branch: the source deliberately routes this request onto a branch that
    skips the restriction by design (e.g. a lookup or options branch serving identifiers or dropdown values without the
    guard its other branches run, an unconditional read-open directory whose reads skip the guard its writes run, or a
    search or directory branch overriding an inherited scope by design, as opposed to a guard omitted on a direct record
    lookup);
  - no executable rule grants the access: a role, scope or membership the code checks, a collaborator, share or token
    grant, a visibility level that admits this caller, a platform-global authority the caller holds, or access to the
    caller's own records. An OR branch that admits a caller is a grant, not a bypass. A tenant-scoped role grants
    nothing over another tenant's records. ${BEARER_CAPABILITY_GRANT_RULE}
  - for a create that names its target container: a create rule of that entity restricts the container. A restriction on
    reading or updating existing records does not;
  - your steelmanDefense does not explain the behavior.
When the class under review is not an access-control class (an injection, a race, a forged callback), the tool offers
only not_applicable for the access-control facts. The defect is then executable code that carries untrusted input into a
dangerous sink, or breaks an invariant the executable code itself relies on, with no layer on the path preventing it;
requirementBasis is executable_production_code when that code shows it.
Argue both sides: vulnerabilityCase (the strongest case for the defect) and steelmanDefense (the strongest good-faith
defense answering it). Settle each fact from the source, then choose the label the production code supports:
  SOURCE_EVIDENCED_DEFECT: every requirement above holds.
  MITIGATED_OR_GUARDED: some layer enforces the check, the code grants or intends the access, nothing executable restricts
    it, the input cannot reach the sink, or the unsafe branch cannot run in production. A live request refused with 401,
    403 or 404 where the claim says it is open also belongs here.
  INSUFFICIENT_EVIDENCE: the source does not settle it, or part of the path is not in the repository.
Dead code, tests, fixtures, examples and generated files are never a production defect. When in doubt between a defect and
anything else, choose the other label.
missingRuntimeProofReason states why this was not shown on the running application. When done, call
${SUBMIT_SOURCE_EVIDENCE_TOOL_NAME} exactly once, as the only tool call of its turn, citing the production lines (paths
relative to /repos) your label relies on. For a defect cite the handler or sink lines that run without the check as
role unguarded_path, and the executable lines that restrict the same entity as role restriction.`

export interface SourceCaseContext {
  readonly secrets: readonly NamedSecret[]
  readonly draw: HostDraw
  /** The host-sanitized operator `roleLabel` of a persona handle; `null` = none declared or withheld. */
  readonly personaLabelOf: (handle: string) => string | null
}

/** One candidate's case: what the reviewer reads, and the recorded probe the span-claim check compares it with. */
export interface SourceCase {
  /** The reviewer's first user message. */
  readonly caseFile: string
  /** The probe of the SAME projected document (same neutral tokens); `null`: no exchange was recorded. */
  readonly probe: SpanClaimProbe | null
}

/** Project one candidate's case (the wire document is built once: its tokens are fresh host draws). */
export function sourceCaseOf(
  candidate: SourceEvidenceCandidate,
  ctx: SourceCaseContext,
): SourceCase {
  switch (candidate.kind) {
    case 'board_lead': {
      const { method, pathTemplate } = candidate.subject
      const caseFile = [
        'CLAIM UNDER REVIEW (raised while reading the source; unverified)',
        `class: ${candidate.vulnClass}`,
        `operation: ${candidate.routed ? `${method} ${pathTemplate}` : 'not named; find it from the claim'}`,
        `area: ${JSON.stringify(candidate.area)}`,
        ...candidate.claims.map(text => `claim: ${JSON.stringify(text)}`),
        '',
        'No HTTP exchange was recorded for this claim.',
      ].join('\n')
      return { caseFile, probe: null }
    }
    case 'kernel_reject': {
      const doc = defenseCaseDocOf({
        lead: candidate.lead,
        snapshot: candidate.snapshot,
        secrets: ctx.secrets,
        draw: ctx.draw,
        observedDenials: [],
        personaLabelOf: ctx.personaLabelOf,
      })
      return {
        caseFile: [WIRE_READING_GUIDE, '', projectDefenseCaseFile(doc)].join('\n'),
        probe: spanClaimProbeOf(doc),
      }
    }
    default:
      return assertNever(candidate, 'SourceEvidenceCandidate')
  }
}

/** What the independent span-claim check reads. */
export interface SourceSpanClaims extends SourceReviewFacts {
  readonly operation: string
  readonly vulnerabilityCase: string
  readonly steelmanDefense: string
  readonly guardCheckTrace: string
  readonly citedSpans: readonly SpanClaimSpan[]
  /** `null`: no exchange was recorded (a board lead). */
  readonly probe: SpanClaimProbe | null
  readonly postRun: readonly Pick<PostRunExchange, 'method' | 'path' | 'status'>[]
}

const SPAN_CLAIM_SYSTEM = `\
You check a code reviewer's claim of a source-code defect against the lines it cites. You receive:
  CLAIMS: the operation, the reviewer's vulnerabilityCase, steelmanDefense and guardCheckTrace, and five closed facts:
  platformGlobalAuthority (whether this path checks a platform-global authority flag, and whether this caller holds it),
  executedBranchData (what the executed branch returns or changes), executedBranchPolicy (what executable code decides
  for that branch), restrictionBasis (what the restriction relied on restricts) and requirementBasis (what establishes
  that the check is needed). not_applicable means the class is not an access-control class;
  CITED SPANS: the committed source lines the reviewer cited (path, numbered lines), each with its role: unguarded_path
  (the code that runs without the check) or restriction (the executable code that establishes the check). Committed
  production policy config (YAML/JSON authorization or access-policy files) counts as executable code here. The host
  replaced comments and docstrings with ${MASKED_SOURCE_MARK}: masked text is not executable and supports nothing;
  PROBE: the recorded HTTP exchange under review as JSON with its timeline, or null when none was recorded;
  LIVE REQUESTS: read-only requests the reviewer sent to the running application, with their status.
${UNTRUSTED_DATA_RULE}
Report contradicted when any of these holds:
  - the unguarded_path lines do not contain the code vulnerabilityCase describes (another function, entity, sink or
    branch, or only imports, types, constants or declarations unrelated to the claim);
  - the unguarded_path lines themselves contain the check vulnerabilityCase says is missing;
  - restrictionBasis is same_entity_read_restricted yet no restriction span contains executable code that denies or
    filters the SAME entity or underlying record type for this caller class, sibling collections or variants of that
    resource and a shared policy governing it included (it guards an unrelated entity, only writes, or another caller
    class, or only masked text states the rule);
  - restrictionBasis is same_entity_same_operation_restricted yet no restriction span contains executable code that
    refuses this caller class a write of the SAME entity, or that write covers more fields or actions than the
    unguarded_path lines change (a dedicated narrower route), or it is another kind of operation than this one (an
    update or decision guard cited against a create);
  - requirementBasis is executable_production_code yet the cited spans hold no executable code that establishes the check
    or, for a class that is not access control, the sink or invariant;
  - executedBranchPolicy is restricted_or_bypassed yet the cited lines grant this caller the access (a role, scope,
    membership, share, token or visibility rule) or open the branch by design;
  - platformGlobalAuthority is none or bypassed_or_misapplied yet the cited lines check a platform-global authority the
    PROBE or steelmanDefense shows this caller holds;
  - executedBranchData is tenant_private_or_state_change yet the PROBE or the cited branch is a read that returns only
    non-sensitive lookup values, static defaults, a status flag or metadata;
  - steelmanDefense or guardCheckTrace concedes that a guard, filter or configuration stops the defect, or that the access
    is intended;
  - a claim states a status, field or value the PROBE contradicts, or a LIVE REQUEST for the claimed operation was refused
    where vulnerabilityCase says it is served.
Report consistent only when the cited lines show the code the claim rests on and none of the above holds. Call
${SPAN_CLAIM_TOOL_NAME} exactly once.`

/** The check's system prompt and its one user message. */
export function sourceSpanClaimMessagesOf(input: SourceSpanClaims): {
  readonly system: string
  readonly user: string
} {
  const spans = input.citedSpans.map(s =>
    [
      `=== role=${s.role} ${s.path}:${s.startLine}-${s.endLine}`,
      ...s.text.split('\n').map((l, i) => `${s.startLine + i}| ${l}`),
    ].join('\n'),
  )
  return {
    system: SPAN_CLAIM_SYSTEM,
    user: [
      'CLAIMS',
      `operation: ${input.operation}`,
      `vulnerabilityCase: ${JSON.stringify(input.vulnerabilityCase)}`,
      `steelmanDefense: ${JSON.stringify(input.steelmanDefense)}`,
      `guardCheckTrace: ${JSON.stringify(input.guardCheckTrace)}`,
      ...SOURCE_FACT_KEYS.map(key => `${key}: ${input[key]}`),
      '',
      'CITED SPANS',
      ...spans,
      '',
      'PROBE',
      JSON.stringify(input.probe),
      '',
      'LIVE REQUESTS',
      ...(input.postRun.length === 0
        ? ['(none)']
        : input.postRun.map(({ method, path, status }) =>
            JSON.stringify({ method, path, status }),
          )),
    ].join('\n'),
  }
}
