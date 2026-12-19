/**
 * The Defense-Attorney's ONE terminal tool: `submit_verdict({ steelmanDefense, label, citations })`.
 *
 * The schema is minted per call: `label` is an enum in the host-drawn per-call permutation of the three labels, and the
 * property order puts `steelmanDefense` first (the defense is argued before the choice). A citation is just a
 * repo-relative `path` and a 1-based inclusive `startLine..endLine`; the host resolves it at the run's pinned intake
 * commit (`span-attestor.ts`), so no hash echo is ever asked of the model.
 *
 * `decodeSubmitVerdict` is the fail-closed decoder of the raw tool arguments: unknown keys, a label before the
 * steelman, an unoffered label, or a malformed citation reject the call (settled `abstain` / `malformed_reply`).
 */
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

/** The per-call `submit_verdict` schema: `label` offered exactly in `labels` order. */
export function submitVerdictTool(labels: LabelPermutation): SubmitVerdictToolSchema {
  return {
    name: SUBMIT_VERDICT_TOOL_NAME,
    description: [
      'Submit your final verdict (ends the review). Write steelmanDefense first: the strongest good-faith argument',
      'that the observed access is intended or that no restriction is specified. Then choose exactly one label.',
      'Cite the executable source lines the label relies on: each citation is a repo-relative path (relative to',
      '/repos) and a 1-based inclusive line range at the committed revision.',
      'Comments, docs and blank lines never count as evidence.',
    ].join(' '),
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
  const steelAt = keys.indexOf('steelmanDefense'),
    labelAt = keys.indexOf('label')
  if (steelAt < 0 || labelAt < 0 || labelAt < steelAt)
    return { kind: 'malformed', reason: 'label_before_steelman', detail: keys.join(',') }
  const { steelmanDefense, label, citations } = raw
  if (typeof steelmanDefense !== 'string')
    return { kind: 'malformed', reason: 'steelman_not_string', detail: typeof steelmanDefense }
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
