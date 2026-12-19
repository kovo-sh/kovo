/**
 * Positional JSON-array WebSocket frame codec (C91-W1-IR; R3-05 confirmation kernel).
 *
 * A tuple frame (`[a, b, c, ...]`) names its fields by position, not by key. Every element decodes at its positional
 * slot `$[i]`. No position is assumed to be a topic, an event, a reference, or a body, and no protocol vocabulary is
 * read. Request side: each element becomes the arg `$[i]`. Reply side: record members classify through the transport's
 * record-frame classifier, every container is checked as a structured error envelope, an identifier-shaped string
 * member that spells a failure token (the transport's type-slot reading) fails the frame `error`, and the worst outcome
 * wins. Data comes only from container members (record / array): positional scalars are routing chatter (refs, topics,
 * names), never payload. A free-text scalar (a broadcast line with whitespace) is never read as a token. Any position
 * may hold a type token, so a scalar failure token fails closed (`error`), but none is an attested type slot, so a
 * scalar never mints a refusal kind (`denied` / `not_found`): only a container member's structured envelope does.
 * Fail closed: an empty tuple is `error`, and one error member never lets a sibling data member read `ok`.
 * Pure, synchronous, zero I/O.
 */
import type { ArgSlot, CodecResponseDecode, SemanticOutcome } from '../operation-types.ts'
import { isRecord, isSubstantive, setArg, valueTypeOf, worstOutcome } from './rest.ts'
import { wsFrameEnvelopeFailure } from './ws-frame-outcome.ts'

/** Transport-owned member classifiers: the record-frame classifier and the type-token failure reading. */
export interface WsTupleMemberClassifiers {
  readonly record: (member: Record<string, unknown>) => CodecResponseDecode
  /**
   * Failure a string member spells (`null` when none): the same reading as a record frame's type slot. The tuple
   * codec reads only identifier-shaped members and weighs any failure as `error` (no position is an attested slot).
   */
  readonly token: (member: string) => SemanticOutcome | null
}

/** Canonical positional slot of tuple member `i`. */
export const wsArraySlot = (i: number): string => `$[${i}]`

/** Request tuple frame -> positional args `$[i]` (one typed body slot per member, in order). */
export function wsArrayFrameArgs(
  frame: readonly unknown[],
  args: Record<string, unknown>,
): ArgSlot[] {
  return frame.map((v, i) => {
    const name = wsArraySlot(i)
    setArg(args, name, v)
    return { name, location: 'body' as const, valueType: valueTypeOf(v) }
  })
}

interface MemberDecode {
  readonly outcome: SemanticOutcome
  readonly reason: string | undefined
  readonly substantive: boolean
}
const CHATTER: MemberDecode = Object.freeze({
  outcome: 'ok',
  reason: undefined,
  substantive: false,
})

/** The record type slot's token grammar (an identifier, never prose): the only scalar shape read as a type token. */
// @syntactic-regex: identifier token grammar (character classes + length bound), no vocabulary
const TYPE_TOKEN_SHAPE_RE = /^[A-Za-z_][\w.:/-]{0,127}$/

/**
 * A positional scalar is routing chatter unless it is identifier-shaped AND spells a failure token; then it fails the
 * tuple `error` (fail closed) only. No position is an attested type slot, so a scalar never mints `denied` / `not_found`
 * evidence, and free-text prose (a chat line spelling a denial code) never fails the tuple or drops a public veto.
 */
function scalarMember(v: unknown, members: WsTupleMemberClassifiers): MemberDecode {
  const token = typeof v === 'string' ? v.trim() : ''
  // @syntactic-regex: identifier-shape gate (TYPE_TOKEN_SHAPE_RE), no vocabulary
  if (!TYPE_TOKEN_SHAPE_RE.test(token) || members.token(token) === null) return CHATTER
  return { outcome: 'error', reason: undefined, substantive: false }
}

function containerMember(v: object, members: WsTupleMemberClassifiers): MemberDecode {
  const env = wsFrameEnvelopeFailure(v)
  if (env) return { outcome: env.outcome, reason: env.denialReason, substantive: false }
  if (!isRecord(v)) return { outcome: 'ok', reason: undefined, substantive: isSubstantive(v) }
  const d = members.record(v)
  // A non-`ok` member fails the whole tuple (worst wins), so its substance is never read.
  return { outcome: d.outcome, reason: d.denialReason, substantive: d.hasSubstantiveData }
}

/**
 * Classify one tuple reply frame member by member at `$[i]`: the worst member outcome wins (an empty tuple is `error`);
 * substantive only when the frame is `ok` and a container member carries data.
 */
export function decodeWsArrayReplyFrame(
  frame: readonly unknown[],
  members: WsTupleMemberClassifiers,
): CodecResponseDecode {
  const decoded = frame.map(v =>
    v !== null && typeof v === 'object' ? containerMember(v, members) : scalarMember(v, members),
  )
  const outcome = worstOutcome(decoded.map(m => m.outcome))
  if (outcome !== 'ok') {
    const reason = decoded.find(m => m.outcome === outcome)?.reason
    return {
      outcome,
      ...(outcome === 'denied' ? { denialReason: reason ?? 'ws_error' } : {}),
      hasSubstantiveData: false,
    }
  }
  return { outcome, hasSubstantiveData: decoded.some(m => m.substantive), dataPayload: frame }
}
