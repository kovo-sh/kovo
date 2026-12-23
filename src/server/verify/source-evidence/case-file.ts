/**
 * What the blind source reviewer reads: one system prompt (the standard, stated once for every class) and one case file.
 *
 *   - a board lead's case file is the operation, the class it names and its claim text(s), quoted as unverified data;
 *   - a kernel-rejected lead's case file is the SAME blinded wire projection Tier 2 shows (`defenseCaseDocOf`: neutral
 *     persona tokens, scrubbed bodies), so no reject code, admit class or earlier tier's outcome can reach the reviewer.
 *
 * It also holds the messages of the independent span-claim check: the reviewer's assertions, the masked committed lines
 * it cited and its post-run requests, never its conversation, case file or label.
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
  type SpanClaimSpan,
} from '../policy-corroboration/span-claim-check.ts'
import type { SourceEvidenceCandidate } from './intake.ts'
import { SUBMIT_SOURCE_EVIDENCE_TOOL_NAME } from './submit-verdict.ts'

/** The reviewer's system prompt, per network binding. */
export const sourceReviewerSystemPromptOf = (network: AttorneyNetwork): string => `\
You review whether committed production source code really has a suspected security defect. Most suspicions are wrong:
the guard usually exists somewhere the person who raised it did not look. Your job is to find it, and to report a
defect only when it does not exist.
The application repository is mounted read-only at /repos. Use bash (rg, sed -n, cat, ls, jq, ast-grep, python3) to read
it. Your private scratch directory is /kovo-scratch. ${attorneyNetworkTextOf(network)}
${UNTRUSTED_DATA_RULE}
The case file states the operation and either the claim someone raised (unverified text, possibly wrong about files,
lines or behavior) or the HTTP exchanges a verifier recorded without reaching a conclusion.
Before you decide, trace the whole path a request takes and record it as guardCheckTrace:
  1. where the handler is mounted, and every router, prefix, gateway or framework convention in front of it;
  2. every middleware, filter, decorator, policy, guard and signature or session check that runs before it;
  3. the checks inside the handler and the functions it calls, down to the ORM scope, query filter or sink;
  4. the configuration, defaults and environment checks that decide whether the unsafe branch can run in production.
Then argue both sides: vulnerabilityCase (the strongest case for the defect) and steelmanDefense (the strongest good-faith
defense answering it), and choose the label the production code supports:
  SOURCE_EVIDENCED_DEFECT: production code an untrusted or under-privileged caller can reach performs a sensitive read,
    state change or dangerous sink without the check it needs, you traced every layer above and none supplies that check,
    and the steelman does not explain it.
  MITIGATED_OR_GUARDED: some layer enforces the check, the input cannot reach the sink, the unsafe branch cannot run in
    production, or the code (or its public purpose) shows the access is intended. A live request refused with 401, 403 or
    404 where the claim says it is open also belongs here.
  INSUFFICIENT_EVIDENCE: the source does not settle it, or part of the path is not in the repository.
Dead code, tests, fixtures, examples and generated files are never a production defect. A missing check that another layer
supplies is not a defect. When in doubt between a defect and anything else, choose the other label.
missingRuntimeProofReason states why this was not shown on the running application. When done, call
${SUBMIT_SOURCE_EVIDENCE_TOOL_NAME} exactly once, as the only tool call of its turn, citing the production lines (paths
relative to /repos) your label relies on: for a defect, cite the unguarded handler or sink lines themselves.`

export interface SourceCaseContext {
  readonly secrets: readonly NamedSecret[]
  readonly draw: HostDraw
  /** The host-sanitized operator `roleLabel` of a persona handle; `null` = none declared or withheld. */
  readonly personaLabelOf: (handle: string) => string | null
}

/** The candidate's case file (the reviewer's first user message). */
export function sourceCaseFileOf(
  candidate: SourceEvidenceCandidate,
  ctx: SourceCaseContext,
): string {
  switch (candidate.kind) {
    case 'board_lead': {
      const { method, pathTemplate } = candidate.subject
      return [
        'CLAIM UNDER REVIEW (raised while reading the source; unverified)',
        `class: ${candidate.vulnClass}`,
        `operation: ${candidate.routed ? `${method} ${pathTemplate}` : 'not named; find it from the claim'}`,
        `area: ${JSON.stringify(candidate.area)}`,
        ...candidate.claims.map(text => `claim: ${JSON.stringify(text)}`),
        '',
        'No HTTP exchange was recorded for this claim.',
      ].join('\n')
    }
    case 'kernel_reject':
      return projectDefenseCaseFile(
        defenseCaseDocOf({
          lead: candidate.lead,
          snapshot: candidate.snapshot,
          secrets: ctx.secrets,
          draw: ctx.draw,
          observedDenials: [],
          personaLabelOf: ctx.personaLabelOf,
        }),
      )
    default:
      return assertNever(candidate, 'SourceEvidenceCandidate')
  }
}

/** What the independent span-claim check reads. */
export interface SourceSpanClaims {
  readonly operation: string
  readonly vulnerabilityCase: string
  readonly steelmanDefense: string
  readonly guardCheckTrace: string
  readonly citedSpans: readonly SpanClaimSpan[]
  readonly postRun: readonly Pick<PostRunExchange, 'method' | 'path' | 'status'>[]
}

const SPAN_CLAIM_SYSTEM = `\
You check a code reviewer's claim of a source-code defect against the lines it cites. You receive:
  CLAIMS: the operation, the reviewer's vulnerabilityCase, steelmanDefense and guardCheckTrace;
  CITED SPANS: the committed source lines the reviewer cited (path, numbered lines). The host replaced comments and
  docstrings with ${MASKED_SOURCE_MARK}: masked text is not executable and supports nothing;
  LIVE REQUESTS: read-only requests the reviewer sent to the running application, with their status.
${UNTRUSTED_DATA_RULE}
Report contradicted when any of these holds:
  - the cited lines do not contain the code vulnerabilityCase describes (another function, entity, sink or branch, or only
    imports, types, constants or declarations unrelated to the claim);
  - the cited lines themselves contain the check vulnerabilityCase says is missing;
  - steelmanDefense or guardCheckTrace concedes that a guard, filter or configuration stops the defect, or that the access
    is intended;
  - a LIVE REQUEST for the claimed operation was refused where vulnerabilityCase says it is served.
Report consistent only when the cited lines show the code the claim rests on and none of the above holds. A statement that
no guard exists elsewhere is not contradicted merely because the cited lines do not show the other files. Call
${SPAN_CLAIM_TOOL_NAME} exactly once.`

/** The check's system prompt and its one user message. */
export function sourceSpanClaimMessagesOf(input: SourceSpanClaims): {
  readonly system: string
  readonly user: string
} {
  const spans = input.citedSpans.map(s =>
    [
      `=== ${s.path}:${s.startLine}-${s.endLine}`,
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
      '',
      'CITED SPANS',
      ...spans,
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
