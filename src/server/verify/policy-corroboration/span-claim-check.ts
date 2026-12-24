/**
 * The fresh-context span-claim check every would-be conviction (Tier 2 `judged`, Tier 3 `source_evidenced`) passes before it settles: a SEPARATE model
 * conversation that sees ONLY the attorney's factual assertions (`violationCase`, `steelmanDefense` and its five
 * structured facts, `SourceReviewFacts`), the committed lines of the spans it cited (resolved at the pinned intake commit by
 * `span-attestor.ts`, comments and docstrings masked), and the probe's recorded exchange as JSON with the
 * host-recorded wire facts the attorney's case file showed: its full `timeline`
 * (every recorded step, slot, party, status and body) and its observed denials, split by object relation
 * (`probed_object` vs `unrelated_object`). Requests the attorney itself sent after the scan are listed apart
 * (`postRunExchanges`) and never support a probe-time restriction. It never sees the case file prose, the label, the
 * system prompt or the attorney's conversation.
 *
 * The check answers one literal question through its one tool (`report_span_check`): does any factual assertion
 * contradict the cited bytes or the probe, or treat a refusal of a different object as a denial on the probed object?
 * Anything but a decoded `consistent` report (a contradiction, an undecodable report, a model fault) makes the runner
 * abstain `INSUFFICIENT_EVIDENCE` (fail closed: the check can only withhold a verdict, never mint one).
 *
 * `SpanClaimCheck` is the injected seam: `model` in the live attorney binder (the run's configured scan model), and
 * `unwired` for offline replays and scripted attorneys (no model client exists there, so the settled verdict stays a
 * deterministic function of the recorded reply).
 */
import { assertNever } from '../../../shared/run-status.ts'
import {
  UNTRUSTED_DATA_RULE,
  type CaseBodyPreview,
  type CaseObservedDenial,
  type CaseParty,
  type CaseSlot,
  type DefenseCaseDoc,
} from './case-file.ts'
import type { PostRunExchange } from './post-run-exchanges.ts'
import { MASKED_SOURCE_MARK } from './span-attestor.ts'
import type { CitationRole, SourceReviewFacts } from './verdict-facts-shared.ts'

/** One cited span as the check sees it: its location, what it is cited for, and its committed lines, non-executable text masked. */
export interface SpanClaimSpan {
  readonly path: string
  readonly startLine: number
  readonly endLine: number
  readonly role: CitationRole
  readonly text: string
}

/** One host-recorded step of the case file's timeline joined with its exchange row (case-file tokens). */
export interface SpanClaimTimelineStep {
  readonly step: number
  readonly slot: CaseSlot
  readonly method: string
  readonly path: string
  readonly status: number
  readonly party: CaseParty
  readonly body: CaseBodyPreview
}

/**
 * The probe's recorded exchange (case-file tokens), every host-recorded step the case file's timeline showed (step
 * order, the probe included), and the case file's observed denials split by object relation: refusals naming the
 * probed object (`probedObjectDenials`) apart from refusals of OTHER objects (`unrelatedObjectDenials`) and
 * from `404`s for the probed object (`probedObjectNotFound`).
 */
export interface SpanClaimProbe {
  readonly operation: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly party: CaseParty | 'none'
  readonly body: CaseBodyPreview
  readonly timeline: readonly SpanClaimTimelineStep[]
  readonly probedObjectDenials: readonly CaseObservedDenial[]
  readonly unrelatedObjectDenials: readonly CaseObservedDenial[]
  readonly probedObjectNotFound: readonly CaseObservedDenial[]
}

/** Which review the claims come from: one on a sealed live effect, or one that starts from the source alone. */
export type SpanClaimReview =
  | { readonly kind: 'sealed_effect' }
  | { readonly kind: 'source_only'; readonly operation: string }

/** The reply's prose and its five structured facts, each checked against the cited bytes, the probe and the steelman. */
export interface SpanClaimCheckInput extends SourceReviewFacts {
  readonly review: SpanClaimReview
  readonly violationCase: string
  readonly steelmanDefense: string
  readonly citedSpans: readonly SpanClaimSpan[]
  /** `null`: no exchange was recorded (the check then reports on the spans alone). */
  readonly probe: SpanClaimProbe | null
  /** The attorney's own live requests, sent after the scan (`[]`: none, or an offline attorney). */
  readonly postRunExchanges: readonly Pick<PostRunExchange, 'method' | 'path' | 'status'>[]
}

/** The check's settled report: only `consistent` lets a verdict settle `judged`. */
export type SpanClaimFinding =
  | { readonly kind: 'consistent' }
  | { readonly kind: 'contradicted'; readonly detail: string }
  | { readonly kind: 'unverifiable'; readonly detail: string }

/** The injected check: a live model client, or none (offline replay / scripted attorney). */
export type SpanClaimCheck =
  | {
      readonly kind: 'model'
      readonly verify: (
        input: SpanClaimCheckInput,
        signal: AbortSignal,
      ) => Promise<SpanClaimFinding>
    }
  | { readonly kind: 'unwired'; readonly reason: 'offline_replay' }

/**
 * The probe exchange of a projected case document (`null` when the snapshot carried none), with exactly the wire facts
 * the same document handed the attorney: every timeline step that has its exchange row (a step without one is never
 * invented), and the observed denials by their host-tagged object relation.
 */
export function spanClaimProbeOf(doc: DefenseCaseDoc): SpanClaimProbe | null {
  const row = doc.exchanges.find(r => r.slot === 'probe')
  const step = row === undefined ? undefined : doc.timeline.find(t => t.step === row.step)
  if (row === undefined || step === undefined) return null
  const rowOfStep = new Map(doc.exchanges.map(r => [r.step, r]))
  const timeline = doc.timeline.flatMap(t => {
    const r = rowOfStep.get(t.step)
    if (r === undefined) return []
    const { method, path, status } = t
    return [{ step: t.step, slot: r.slot, method, path, status, party: r.party, body: r.body }]
  })
  return {
    operation: doc.operation,
    method: step.method,
    path: step.path,
    status: row.status,
    party: row.party,
    body: row.body,
    timeline,
    probedObjectDenials: doc.observedDenials.filter(
      d => d.outcome === 'refused' && d.objectRelation === 'probed_object',
    ),
    unrelatedObjectDenials: doc.observedDenials.filter(
      d => d.objectRelation === 'unrelated_object',
    ),
    probedObjectNotFound: doc.observedDenials.filter(d => d.outcome === 'not_found'),
  }
}

export const SPAN_CLAIM_TOOL_NAME = 'report_span_check'
const VERDICTS = ['consistent', 'contradicted'] as const
const REPORT_KEYS: readonly string[] = ['contradictions', 'verdict']

/** Provider-neutral tool schema (the `{ name, description, parameters }` shape the attorney's tools use). */
export const SPAN_CLAIM_TOOL = Object.freeze({
  name: SPAN_CLAIM_TOOL_NAME,
  description:
    'Report whether the CLAIMS contradict the CITED SPANS or the PROBE. Write contradictions first (each one quotes ' +
    'the claim and the exact bytes or probe field it contradicts; the empty string when none), then the verdict. A ' +
    'consistent verdict with a non-empty contradictions text is discarded.',
  parameters: {
    type: 'object',
    properties: {
      contradictions: { type: 'string' },
      verdict: { type: 'string', enum: [...VERDICTS] },
    },
    required: [...REPORT_KEYS],
    additionalProperties: false,
  },
})

/** The check's system prompt (fresh context: no case file, no label, no attorney conversation). */
export const SPAN_CLAIM_SYSTEM_PROMPT = `\
You check a code reviewer's factual claims against the evidence they rest on. You receive:
  CLAIMS: the reviewer's violationCase and steelmanDefense (prose) and five closed facts: platformGlobalAuthority
  (whether the executed branch checks a platform-global authority flag, and whether this actor holds it),
  executedBranchData (what the executed branch returns or changes), executedBranchPolicy (what production code decides
  for that branch), restrictionBasis (what the restriction relied on restricts) and requirementBasis (what establishes
  that the check is needed). not_applicable means the class is not an access-control class;
  CITED SPANS: the committed source lines the reviewer cited (path, numbered lines), each with its role: unguarded_path
  (the code that runs without the check) or restriction (the code that establishes it). The host replaced comments and
  docstrings with ${MASKED_SOURCE_MARK}: masked text is not executable and neither supports nor contradicts a claim;
  PROBE: the recorded HTTP exchange under review as JSON, with every host-recorded exchange of the case (timeline:
  each step's slot, party, method, path, status and body, the probe included), refusals naming the probed object
  (probedObjectDenials: each refused request names the probed object), refusals of OTHER objects
  (unrelatedObjectDenials: each refused request names a different object) and 404 responses for the probed object
  (probedObjectNotFound: deleted, absent or hidden, no authorization denial). refusedRank is the refused persona's rank
  relative to the probe's party (self, lower, equal, higher, unknown);
  POST-RUN: requests the reviewer sent after the scan ended, when the application's state may have changed.
${UNTRUSTED_DATA_RULE}
Report contradicted when a factual assertion in CLAIMS is literally contradicted by the CITED SPANS or the PROBE:
it says cited lines contain a guard, filter, scope, role check or denial they do not contain, or omit one they
do contain; it names the wrong entity, field, role, action or branch for a cited check (e.g. calls a filter on
one model a filter on another, or calls an edit-only guard a read guard); it states a status, field or value that
no PROBE exchange (the probe, a timeline step, a probedObjectDenials or probedObjectNotFound entry) shows, or
cites an exchange the PROBE does not record; or it
treats a refusal in unrelatedObjectDenials as a denial on the probed object, or a probedObjectNotFound 404 as an
authorization denial. A claim quoting a timeline step, a probedObjectDenials or a probedObjectNotFound entry as
recorded is not contradicted. Also report contradicted when
executedBranchPolicy is restricted_or_bypassed yet the cited executed-branch lines explicitly override, reset or
widen an inherited / parent scope by design, or the steelmanDefense concedes the executed branch is a deliberate open
override; when platformGlobalAuthority is none or bypassed_or_misapplied yet the cited executed-branch lines check a
platform-global authority flag the steelmanDefense or the PROBE shows this actor holds; when executedBranchData is
tenant_private_or_state_change yet the PROBE is a read whose recorded body holds only non-sensitive lookup labels,
static defaults or metadata; when restrictionBasis is same_entity_read_restricted yet every cited restriction guards a
different entity or only writes; when restrictionBasis is same_entity_same_operation_restricted yet the PROBE is a read, or
every cited restriction guards a different entity, only reads, a write that covers more fields or actions than the
unguarded_path lines change (this route is then a narrower dedicated one), or another kind of operation (an update,
delete or decision guard cited against a create, including a create inside a container); when requirementBasis is
executable_production_code yet no cited span holds executable code that establishes the check; when it calls a lower or unknown refusedRank an equal-or-higher-ranked refusal; or
when it rests a restriction or denial at probe time on a POST-RUN request, or presents one as recorded by the scan (a
claim that only mentions a POST-RUN request as a later observation is not contradicted).
Report consistent otherwise. Judge literal facts only, never whether the reviewer's conclusion is right, and never treat
a claim about code outside the cited lines as contradicted merely because those lines do not show it. Call
${SPAN_CLAIM_TOOL_NAME} exactly once.`

/** Added for a source-only review: nothing on the wire backs the claims, so the cited lines must carry them alone. */
const SOURCE_ONLY_CLAIM_RULES = `\
These CLAIMS come from a review of the source alone. PROBE is null when no exchange was recorded: a claim about what the
code does or returns is then checked against the CITED SPANS only. Also report contradicted when any of these holds:
  - the unguarded_path lines do not contain the code violationCase describes (another function, entity, sink or branch, or
    only imports, types, constants or declarations), or they contain the check it says is missing;
  - restrictionBasis names a restriction yet no restriction span holds executable code that denies or filters this
    caller class on the SAME entity or underlying record type;
  - executedBranchPolicy is restricted_or_bypassed yet the cited lines grant this caller the access (a role, scope,
    membership, share, token or visibility rule);
  - steelmanDefense concedes that a guard, filter or configuration stops the defect, or that the access is intended;
  - a POST-RUN request for the claimed operation was refused where violationCase says it is served.`

/** The check's system prompt for one kind of review. */
export function spanClaimSystemPromptOf(review: SpanClaimReview): string {
  switch (review.kind) {
    case 'sealed_effect':
      return SPAN_CLAIM_SYSTEM_PROMPT
    case 'source_only':
      return `${SPAN_CLAIM_SYSTEM_PROMPT}\n${SOURCE_ONLY_CLAIM_RULES}`
    default:
      return assertNever(review, 'SpanClaimReview')
  }
}

/** The check's one user message: its inputs, nothing else. */
export function spanClaimUserMessageOf(input: SpanClaimCheckInput): string {
  const spans = input.citedSpans.map(s => {
    const lines = s.text.replace(/\n$/, '').split('\n')
    return [
      `=== role=${s.role} ${s.path}:${s.startLine}-${s.endLine}`,
      ...lines.map((l, i) => `${s.startLine + i}| ${l}`),
    ].join('\n')
  })
  return [
    'CLAIMS',
    ...(input.review.kind === 'source_only' ? [`operation: ${input.review.operation}`] : []),
    `violationCase: ${JSON.stringify(input.violationCase)}`,
    `steelmanDefense: ${JSON.stringify(input.steelmanDefense)}`,
    `platformGlobalAuthority: ${input.platformGlobalAuthority}`,
    `executedBranchData: ${input.executedBranchData}`,
    `executedBranchPolicy: ${input.executedBranchPolicy}`,
    `restrictionBasis: ${input.restrictionBasis}`,
    `requirementBasis: ${input.requirementBasis}`,
    '',
    'CITED SPANS',
    ...(spans.length === 0 ? ['(none)'] : spans),
    '',
    'PROBE',
    JSON.stringify(input.probe, null, 2),
    '',
    'POST-RUN',
    ...(input.postRunExchanges.length === 0
      ? ['(none)']
      : input.postRunExchanges.map(x => JSON.stringify(x))),
  ].join('\n')
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Fail-closed decode of one `report_span_check` call's raw arguments. */
export function decodeSpanClaimReport(rawArguments: string): SpanClaimFinding {
  let raw: unknown
  try {
    raw = JSON.parse(rawArguments)
  } catch (err) {
    return { kind: 'unverifiable', detail: `report not JSON: ${(err as Error).message}` }
  }
  if (!isRecord(raw)) return { kind: 'unverifiable', detail: 'report not an object' }
  const extra = Object.keys(raw).find(k => !REPORT_KEYS.includes(k))
  if (extra !== undefined) return { kind: 'unverifiable', detail: `unexpected key ${extra}` }
  const { contradictions, verdict } = raw
  if (typeof contradictions !== 'string')
    return { kind: 'unverifiable', detail: 'contradictions not a string' }
  const chosen = VERDICTS.find(v => v === verdict)
  if (chosen === undefined) return { kind: 'unverifiable', detail: `verdict ${String(verdict)}` }
  switch (chosen) {
    case 'consistent':
      // A report that names a contradiction and still says `consistent` contradicts itself: it verifies nothing.
      return contradictions.trim() === ''
        ? { kind: 'consistent' }
        : {
            kind: 'unverifiable',
            detail: `consistent verdict with contradictions: ${contradictions.trim()}`,
          }
    case 'contradicted':
      return { kind: 'contradicted', detail: contradictions.trim() || '(no detail)' }
    default:
      return assertNever(chosen, 'SpanClaimVerdict')
  }
}
