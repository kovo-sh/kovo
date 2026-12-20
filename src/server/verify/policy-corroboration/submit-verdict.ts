/**
 * The Defense-Attorney's ONE terminal tool: `submit_verdict({ steelmanDefense, label, citations })`.
 *
 * The schema is minted per call: `label` is an enum in the host-drawn per-call permutation of the three labels, and the
 * property order puts `steelmanDefense` first (the defense is argued before the choice). A citation is just a
 * repo-relative `path` and a 1-based inclusive `startLine..endLine`; the host resolves it at the run's pinned intake
 * commit (`span-attestor.ts`), so no hash echo is ever asked of the model.
 *
 * `decodeSubmitVerdict` is the fail-closed decoder of the raw tool arguments: unknown keys, a missing or blank
 * steelman, an unoffered label, or a malformed citation reject the call. JSON key order is never read: provider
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

export const SUBMIT_VERDICT_TOOL_NAME = 'submit_verdict'

/** Provider-neutral tool schema (`{ name, description, parameters }`, the pi-ai `Tool` shape). */
export interface SubmitVerdictToolSchema {
  readonly name: typeof SUBMIT_VERDICT_TOOL_NAME
  readonly description: string
  readonly parameters: Readonly<Record<string, unknown>>
}

const ARG_KEYS: readonly string[] = ['steelmanDefense', 'label', 'citations']
const CITATION_KEYS: readonly string[] = ['path', 'startLine', 'endLine']

/** The verdict standard the tool restates (one prose string; newlines are layout only). */
const SUBMIT_VERDICT_DESCRIPTION = `\
Submit your final verdict (ends the review). Write steelmanDefense first: the strongest good-faith argument
that the observed access is intended or that no restriction is specified, answering any same-resource sibling
handler or shared policy that denies this actor class. Then choose exactly one label.
EXPLICIT_RESTRICTION_VIOLATED needs executable code proving either (a) a bypassed or misapplied restriction on
this operation's call path, or (b) a same-resource sibling of equal or lower privilege, or a shared resource
policy or middleware, denying this actor class while this handler exposes or mutates that resource with no
executable exception; for (b) cite BOTH the unguarded handler AND the guarding sibling or shared policy.
INTENTIONALLY_OPEN_OR_UNSPECIFIED fits a resource with no sibling guard (e.g. a public catalog GET
/products/:id), a read-open / write-restricted split, capability or share tokens (e.g. /s/:token), an isPublic
or visibility flag, or self-scoping to the current user; a missing guard on this handler alone is not enough
until the siblings and shared policies are checked. Cite the executable source lines the label relies on: each
citation is a repo-relative path (relative to /repos) and a 1-based inclusive line range at the committed
revision. Comments, docs, OpenAPI text and blank lines never count as evidence.`.replaceAll(
  '\n',
  ' ',
)

/** The per-call `submit_verdict` schema: `label` offered exactly in `labels` order. */
export function submitVerdictTool(labels: LabelPermutation): SubmitVerdictToolSchema {
  return {
    name: SUBMIT_VERDICT_TOOL_NAME,
    description: SUBMIT_VERDICT_DESCRIPTION,
    parameters: {
      type: 'object',
      properties: {
        steelmanDefense: { type: 'string' },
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
export function decodeSubmitVerdict(
  raw: unknown,
  offered: LabelPermutation,
): ParsedDefenseAttorneyReply {
  if (!isRecord(raw)) return { kind: 'malformed', reason: 'not_an_object', detail: typeof raw }
  const keys = Object.keys(raw)
  const extra = keys.find(k => !ARG_KEYS.includes(k))
  if (extra !== undefined) return { kind: 'malformed', reason: 'unexpected_key', detail: extra }
  const { steelmanDefense, label, citations } = raw
  if (typeof steelmanDefense !== 'string')
    return { kind: 'malformed', reason: 'steelman_not_string', detail: typeof steelmanDefense }
  if (steelmanDefense.trim() === '')
    return { kind: 'malformed', reason: 'steelman_not_string', detail: 'blank' }
  const chosen: DefenseAttorneyLabel | undefined = offered.find(l => l === label)
  if (chosen === undefined)
    return { kind: 'malformed', reason: 'label_not_offered', detail: String(label) }
  if (!Array.isArray(citations))
    return { kind: 'malformed', reason: 'citations_not_array', detail: typeof citations }
  const parsed: SpanCitation[] = []
  for (const [i, c] of citations.entries()) {
    const cite = citationOf(c)
    if (cite === null)
      return { kind: 'malformed', reason: 'citation_malformed', detail: `citations[${i}]` }
    parsed.push(cite)
  }
  return { kind: 'parsed', reply: { steelmanDefense, label: chosen, citations: parsed } }
}

/**
 * The tool-result text for a rejected `submit_verdict` call: the exact invalid field and what it accepts, so the model
 * can correct it and call `submit_verdict` again (the verdict rules themselves are unchanged).
 */
export function submitVerdictRejectionText(
  parse: Extract<ParsedDefenseAttorneyReply, { kind: 'malformed' }>,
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
    case 'steelman_not_string':
      return `${head} steelmanDefense must be a non-empty string arguing the strongest defense. ${tail}`
    case 'label_not_offered':
      return `${head} label must be exactly one of ${offered.join(', ')}. ${tail}`
    case 'citations_not_array':
      return `${head} citations must be an array; ${citation}. ${tail}`
    case 'citation_malformed':
      return `${head} ${parse.detail} is invalid; ${citation} and no other keys. ${tail}`
    default:
      return assertNever(parse.reason, 'MalformedReplyReason')
  }
}
