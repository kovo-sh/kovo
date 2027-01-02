/**
 * The reviewer's ONE terminal tool:
 * `submit_verdict({ reasoning, verdict, violationConfidence?, effectDataClass?, citedDefectClass?, presentedValue?, citations })`.
 *
 * The schema is minted per call: `verdict` and `violationConfidence` are enums in the host-drawn per-call order. A violation
 * owes a `violationConfidence`, and any other verdict refuses one, so "high confidence in innocence" cannot be stated. The
 * pair decodes onto the one stored level (`reviewer-reply.ts#statedVerdictOf`). A citation is just a repo-relative `path` and a
 * 1-based inclusive `startLine..endLine`; the host resolves it at the run's pinned intake commit (`span-attestor.ts`), so no
 * hash echo is ever asked of the model.
 *
 * `decodeSubmitVerdict` is the fail-closed decoder of the raw tool arguments: unknown keys, blank reasoning, an unoffered
 * verdict, a wrong `violationConfidence` or a malformed citation reject the call. Optional fields refine a finding, and no dropped level is read for them:
 *   - `effectDataClass` rates impact; left out it is `metadata`;
 *   - `citedDefectClass` names the taxonomy class of the cited defect when it is not the lead's own. A name the taxonomy does
 *     not know is ignored. Only a finding on the actor's own record owes one (`own-record-defect.ts`);
 *   - `presentedValue` is offered only where one value let an anonymous probe in, and says what that value is to the source
 *     (`PRESENTED_VALUE_KINDS`); left out it is held to the rule of a secret.
 * JSON key order is never read. In the live loop a rejection is the tool result (`submitVerdictRejectionText`) and the model
 * resubmits; a conversation that ends without a valid verdict settles `abstain` / `malformed_reply`.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { CITED_DEFECT_CLASSES, citedDefectClassOf } from './cited-defect-class.ts'
import { EFFECT_DATA_CLASSES, effectDataClassOf } from './effect-data-class.ts'
import {
  isOwnRecord,
  namesOwnRecordDefect,
  ownRecordDefectTextOf,
  type WrittenRecordOwner,
} from './own-record-defect.ts'
import type { SpanCitation } from './span-attestor.ts'
import {
  PRESENTED_VALUE_KINDS,
  statedVerdictOf,
  surfacedConfidenceOf,
  type ConfidenceOrder,
  type ParsedReviewerReply,
  type ReviewPolarity,
  type VerdictConfidence,
  type ViolationConfidence,
} from './reviewer-reply.ts'
import type { ReviewPremise } from './verdict-facts-shared.ts'

/** What one conversation offers and is checked against: its level order and the host's premise about the request. */
export interface VerdictOffer extends ReviewPremise {
  readonly confidenceOrder: ConfidenceOrder
  /** Whose record the write is on: a finding on the actor's own owes its defect class (`own-record-defect.ts`). */
  readonly writtenRecordOwner: WrittenRecordOwner
}

/** A decode that is not a verdict: what the reviewer is told to fix (`submitVerdictRejectionText`). */
export type SubmitVerdictRejection = Exclude<ParsedReviewerReply, { kind: 'parsed' }>

export const SUBMIT_VERDICT_TOOL_NAME = 'submit_verdict'

/** Provider-neutral tool schema (`{ name, description, parameters }`, the pi-ai `Tool` shape). */
export interface SubmitVerdictToolSchema {
  readonly name: typeof SUBMIT_VERDICT_TOOL_NAME
  readonly description: string
  readonly parameters: Readonly<Record<string, unknown>>
}

const REQUIRED_KEYS: readonly string[] = ['reasoning', 'verdict', 'citations']
const ACCEPTED_KEYS: readonly string[] = [
  ...REQUIRED_KEYS,
  ...['violationConfidence', 'effectDataClass', 'citedDefectClass'],
]
const SPAN_KEYS: readonly string[] = ['path', 'startLine', 'endLine']

/** The keys this call accepts: what the presented value is, only where the host recorded that one value let the probe in. */
const acceptedKeysOf = ({
  gatedCredential,
}: Pick<VerdictOffer, 'gatedCredential'>): readonly string[] =>
  gatedCredential === 'none' ? ACCEPTED_KEYS : [...ACCEPTED_KEYS, 'presentedValue']

/**
 * Both enums in the order of the host's draw. `medium` shares its verdict with `high`, so `high` alone places `violation`:
 * each of the six verdict orders is then equally likely.
 */
const offeredVerdictsOf = (order: ConfidenceOrder): readonly ReviewPolarity[] =>
  order.filter(level => level !== 'medium').map(level => statedVerdictOf(level).verdict)
const offeredViolationConfidencesOf = (order: ConfidenceOrder): readonly ViolationConfidence[] =>
  order.filter(level => level === 'high' || level === 'medium')

const PRESENTED_VALUE_PROPERTY = {
  type: 'string',
  enum: [...PRESENTED_VALUE_KINDS],
  description:
    'Only with verdict violation: what the value that let the request in is to the code that reads it. secret: the code compares ' +
    'it with a key, token or code it holds. claimed_identity: the code takes it as who the caller is (a user name or id in a ' +
    'header) and checks no proof that the caller is that user.',
}

/** The per-call schema: both enums offered in the order of `confidenceOrder`. */
export const submitVerdictTool = ({
  confidenceOrder,
  gatedCredential,
}: Pick<VerdictOffer, 'confidenceOrder' | 'gatedCredential'>): SubmitVerdictToolSchema => ({
  name: SUBMIT_VERDICT_TOOL_NAME,
  description:
    'Submit your final verdict (ends the review). Write the reasoning first, then choose the verdict it supports. Each ' +
    'citation is a path relative to /repos and a 1-based inclusive line range of executable production source at the ' +
    'committed revision, the handler first.',
  parameters: {
    type: 'object',
    properties: {
      reasoning: {
        type: 'string',
        description:
          'Whose data or authority the exchange touched, what the source does and does not check, and the best innocent ' +
          'explanation and why it holds or fails.',
      },
      verdict: {
        type: 'string',
        enum: [...offeredVerdictsOf(confidenceOrder)],
        description: 'What you conclude, as your instructions define each verdict.',
      },
      violationConfidence: {
        type: 'string',
        enum: [...offeredViolationConfidencesOf(confidenceOrder)],
        description:
          'Required with verdict violation: how sure you are of it. Left out with any other verdict.',
      },
      effectDataClass: {
        type: 'string',
        enum: [...EFFECT_DATA_CLASSES],
        description: 'Only with verdict violation; otherwise left out.',
      },
      citedDefectClass: {
        type: 'string',
        enum: [...CITED_DEFECT_CLASSES],
        description:
          'Only with verdict violation: the defect your cited lines show, when it is not the class under review; always when the ' +
          'actor is the pre-write owner. Otherwise left out.',
      },
      ...(gatedCredential === 'none' ? {} : { presentedValue: PRESENTED_VALUE_PROPERTY }),
      citations: {
        type: 'array',
        items: {
          type: 'object',
          properties: {
            path: { type: 'string' },
            startLine: { type: 'integer', minimum: 1 },
            endLine: { type: 'integer', minimum: 1 },
          },
          required: [...SPAN_KEYS],
          additionalProperties: false,
        },
      },
    },
    required: [...REQUIRED_KEYS],
    additionalProperties: false,
  },
})

const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

function citationOf(raw: unknown): SpanCitation | null {
  if (!isRecord(raw) || Object.keys(raw).some(k => !SPAN_KEYS.includes(k))) return null
  const { path, startLine, endLine } = raw
  return typeof path === 'string' && Number.isInteger(startLine) && Number.isInteger(endLine)
    ? { path, startLine: startLine as number, endLine: endLine as number }
    : null
}

/** The stored level of the stated verdict, or what is wrong with the pair. Nothing is ever read leniently. */
function levelOf(
  raw: Readonly<Record<string, unknown>>,
  order: ConfidenceOrder,
): VerdictConfidence | Pick<SubmitVerdictRejection, 'reason' | 'detail'> {
  const verdict = offeredVerdictsOf(order).find(v => v === raw['verdict'])
  const stated = raw['violationConfidence']
  switch (verdict) {
    case undefined:
      return { reason: 'verdict_not_offered', detail: String(raw['verdict']) }
    case 'violation':
      return (
        offeredViolationConfidencesOf(order).find(level => level === stated) ?? {
          ...{ reason: 'violation_confidence_not_offered', detail: String(stated) },
        }
      )
    case 'intentionally_open':
    case 'inconclusive':
      if (stated !== undefined)
        return { reason: 'violation_confidence_without_violation', detail: verdict }
      return verdict === 'inconclusive' ? 'low' : 'open'
    default:
      return assertNever(verdict, 'ReviewPolarity')
  }
}

/** Fail-closed decode of the raw `submit_verdict` arguments against what this call offered. */
export function decodeSubmitVerdict(
  raw: unknown,
  {
    confidenceOrder,
    writtenRecordOwner,
    gatedCredential,
  }: Pick<VerdictOffer, 'confidenceOrder' | 'writtenRecordOwner' | 'gatedCredential'>,
): ParsedReviewerReply {
  const malformed = (
    reason: SubmitVerdictRejection['reason'],
    detail: string,
  ): SubmitVerdictRejection => ({ kind: 'malformed', reason, detail })
  if (!isRecord(raw)) return malformed('not_an_object', typeof raw)
  const accepted = acceptedKeysOf({ gatedCredential })
  const extra = Object.keys(raw).find(k => !accepted.includes(k))
  if (extra !== undefined) return malformed('unexpected_key', extra)
  const { reasoning, citations } = raw
  if (typeof reasoning !== 'string') return malformed('reasoning_not_string', typeof reasoning)
  if (reasoning.trim() === '') return malformed('reasoning_not_string', 'blank')
  const confidence = levelOf(raw, confidenceOrder)
  if (typeof confidence === 'object') return malformed(confidence.reason, confidence.detail)
  if (!Array.isArray(citations)) return malformed('citations_not_array', typeof citations)
  const spans = citations.map(citationOf)
  const broken = spans.indexOf(null)
  if (broken >= 0) return malformed('citation_malformed', `citations[${broken}]`)
  // Only a finding is rated or named: what a dropped level puts there never rejects the call.
  const surfaces = surfacedConfidenceOf(confidence) !== null
  const effectDataClass = effectDataClassOf(surfaces ? raw['effectDataClass'] : undefined)
  if (effectDataClass === null)
    return malformed('effect_data_class_not_offered', JSON.stringify(raw['effectDataClass']))
  const statedValue = surfaces ? raw['presentedValue'] : undefined
  const presentedValue = PRESENTED_VALUE_KINDS.find(kind => kind === statedValue)
  if (statedValue !== undefined && presentedValue === undefined)
    return malformed('presented_value_not_offered', JSON.stringify(statedValue))
  const citedDefectClass = citedDefectClassOf(surfaces ? raw['citedDefectClass'] : undefined)
  if (surfaces && isOwnRecord(writtenRecordOwner) && !namesOwnRecordDefect(citedDefectClass))
    return malformed('own_record_defect_unstated', citedDefectClass ?? 'none')
  return {
    kind: 'parsed',
    reply: {
      ...{ reasoning, confidence, effectDataClass },
      ...(citedDefectClass === undefined ? {} : { citedDefectClass }),
      ...(presentedValue === undefined ? {} : { presentedValue }),
      citations: spans.filter(span => span !== null),
    },
  }
}

/** The tool-result text for a rejected `submit_verdict` call: the exact invalid field and what it accepts. */
export function submitVerdictRejectionText(
  { reason, detail }: SubmitVerdictRejection,
  {
    confidenceOrder,
    writtenRecordOwner,
    gatedCredential,
  }: Pick<VerdictOffer, 'confidenceOrder' | 'writtenRecordOwner' | 'gatedCredential'>,
): string {
  const fixed = (rule: string): string =>
    `${SUBMIT_VERDICT_TOOL_NAME} rejected (${reason}: ${detail}): ${rule} ` +
    `Fix it and call ${SUBMIT_VERDICT_TOOL_NAME} again.`
  const citation =
    'each citation is {"path": "<repo-relative path>", "startLine": <int >= 1>, "endLine": <int >= 1>}'
  switch (reason) {
    case 'not_an_object':
    case 'unexpected_key':
      return fixed(
        `arguments are exactly one object with keys ${REQUIRED_KEYS.join(', ')}, and optionally ` +
          `${acceptedKeysOf({ gatedCredential }).slice(REQUIRED_KEYS.length).join(' and ')}.`,
      )
    case 'reasoning_not_string':
      return fixed('reasoning must be a non-empty string.')
    case 'verdict_not_offered':
      return fixed(
        `verdict must be exactly one of ${offeredVerdictsOf(confidenceOrder).join(', ')}.`,
      )
    case 'violation_confidence_not_offered':
      return fixed(
        `verdict violation needs violationConfidence, exactly one of ` +
          `${offeredViolationConfidencesOf(confidenceOrder).join(', ')}.`,
      )
    case 'violation_confidence_without_violation':
      return fixed('violationConfidence goes only with verdict violation; leave it out.')
    case 'effect_data_class_not_offered':
      return fixed(`effectDataClass must be one of ${EFFECT_DATA_CLASSES.join(', ')}, or left out.`)
    case 'presented_value_not_offered':
      return fixed(
        `presentedValue must be one of ${PRESENTED_VALUE_KINDS.join(', ')}, or left out.`,
      )
    case 'citations_not_array':
      return fixed(`citations must be an array; ${citation}.`)
    case 'citation_malformed':
      return fixed(`${detail} is invalid; ${citation} and no other keys.`)
    case 'own_record_defect_unstated':
      return fixed(ownRecordDefectTextOf(writtenRecordOwner))
    default:
      return assertNever(reason, 'MalformedReplyReason')
  }
}
