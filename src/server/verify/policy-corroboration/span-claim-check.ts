/**
 * The fresh-context span-claim check a would-be Tier 2 `judged` verdict passes before it settles: a SEPARATE model
 * conversation that sees ONLY the attorney's factual assertions (`violationCase`, `steelmanDefense`,
 * `executedBranchPolicy`), the exact committed bytes of the spans it cited (resolved at the pinned intake commit by `span-attestor.ts`), and the probe's
 * recorded exchange as JSON with the host-recorded wire facts the attorney's case file showed: its full `timeline`
 * (every recorded step, slot, party, status and body) and its observed denials, split by object relation
 * (`probed_object` vs `unrelated_object`). It never sees the case file prose, the label, the system prompt or the
 * attorney's conversation.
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
import type {
  CaseBodyPreview,
  CaseObservedDenial,
  CaseParty,
  CaseSlot,
  DefenseCaseDoc,
} from './case-file.ts'
import type { ExecutedBranchPolicy } from './submit-verdict.ts'

/** One cited span as the check sees it: its location and the exact committed bytes. */
export interface SpanClaimSpan {
  readonly path: string
  readonly startLine: number
  readonly endLine: number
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
 * probed object (`probedObjectDenials`) apart from refusals of OTHER objects (`unrelatedObjectDenials`).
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
}

export interface SpanClaimCheckInput {
  readonly violationCase: string
  readonly steelmanDefense: string
  /** The reply's submitted executed-branch policy fact, checked against the cited bytes and the steelman. */
  readonly executedBranchPolicy: ExecutedBranchPolicy
  readonly citedSpans: readonly SpanClaimSpan[]
  /** `null`: the sealed snapshot named no probe exchange (the check then reports on the spans alone). */
  readonly probe: SpanClaimProbe | null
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
    probedObjectDenials: doc.observedDenials.filter(d => d.objectRelation === 'probed_object'),
    unrelatedObjectDenials: doc.observedDenials.filter(
      d => d.objectRelation === 'unrelated_object',
    ),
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
    'the claim and the exact bytes or probe field it contradicts; empty when none), then the verdict.',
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
  CLAIMS: the reviewer's violationCase and steelmanDefense (prose) and executedBranchPolicy (a closed fact);
  CITED SPANS: the exact committed source lines the reviewer cited (path, numbered lines);
  PROBE: the recorded HTTP exchange under review as JSON, with every host-recorded exchange of the case (timeline:
  each step's slot, party, method, path, status and body, the probe included), refusals naming the probed object
  (probedObjectDenials: each refused request shares an object id with the probe) and refusals of OTHER objects
  (unrelatedObjectDenials: each refused request shares no object id with the probe).
Report contradicted when a factual assertion in CLAIMS is literally contradicted by the CITED SPANS or the PROBE:
it says cited lines contain a guard, filter, scope, role check or denial they do not contain, or omit one they
do contain; it names the wrong entity, field, role, action or branch for a cited check (e.g. calls a filter on
one model a filter on another, or calls an edit-only guard a read guard); it states a status, field or value that
no PROBE exchange (the probe, a timeline step or a probedObjectDenials entry) shows, or cites an exchange the PROBE
does not record; or it treats a refusal in unrelatedObjectDenials as a denial on the probed object. A claim quoting
a timeline step or a probedObjectDenials entry as recorded is not contradicted. Also report contradicted when
executedBranchPolicy is restricted_or_bypassed yet the cited executed-branch lines explicitly override, reset or
widen an inherited / parent scope by design, or the steelmanDefense concedes the executed branch is a deliberate open
override. Report consistent otherwise. Judge literal facts only, never whether the reviewer's conclusion is right, and never treat
a claim about code outside the cited lines as contradicted merely because those lines do not show it. Call
${SPAN_CLAIM_TOOL_NAME} exactly once.`

/** The check's one user message: the three inputs, nothing else. */
export function spanClaimUserMessageOf(input: SpanClaimCheckInput): string {
  const spans = input.citedSpans.map(s => {
    const lines = s.text.replace(/\n$/, '').split('\n')
    return [
      `=== ${s.path}:${s.startLine}-${s.endLine}`,
      ...lines.map((l, i) => `${s.startLine + i}| ${l}`),
    ].join('\n')
  })
  return [
    'CLAIMS',
    `violationCase: ${JSON.stringify(input.violationCase)}`,
    `steelmanDefense: ${JSON.stringify(input.steelmanDefense)}`,
    `executedBranchPolicy: ${input.executedBranchPolicy}`,
    '',
    'CITED SPANS',
    ...(spans.length === 0 ? ['(none)'] : spans),
    '',
    'PROBE',
    JSON.stringify(input.probe, null, 2),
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
      return { kind: 'consistent' }
    case 'contradicted':
      return { kind: 'contradicted', detail: contradictions.trim() || '(no detail)' }
    default:
      return assertNever(chosen, 'SpanClaimVerdict')
  }
}
