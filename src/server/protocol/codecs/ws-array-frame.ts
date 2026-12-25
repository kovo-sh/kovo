/**
 * Positional JSON-array WebSocket frame codec (C91-W1-IR; R3-05 confirmation kernel).
 *
 * A tuple frame (`[a, b, c, ...]`) names its fields by position, not by key. Every element decodes at its positional
 * slot `$[i]`. No position is assumed to be a topic, an event, a reference, or a body, and no protocol vocabulary is
 * read. Request side: each element becomes the arg `$[i]`. Reply side: every container is checked as a structured error
 * envelope and a record member then reduces through the transport's one per-frame reducer, an identifier-shaped string
 * member that spells a failure token (the transport's type-slot reading) fails the frame `error`, and the worst outcome
 * wins. Data comes only from container members (record / array): positional scalars are routing chatter (refs, topics,
 * names), never payload. A free-text scalar (a broadcast line with whitespace) is never read as a token. Any position
 * may hold a type token, so a scalar failure token fails closed (`error`), but none is an attested type slot, so a
 * scalar never mints a refusal kind (`denied` / `not_found`): only a container member's structured envelope does.
 * Fail closed: an empty tuple is `error`, and one error member never lets a sibling data member read `ok` (the shared
 * fold, {@link foldWsMemberOutcomes}).
 * Pure, synchronous, zero I/O.
 */
import type { ArgSlot, SemanticOutcome } from '../operation-types.ts'
import { isRecord, mergeDenialReasons, worstOutcome } from '../wire-error.ts'
import { envelopeFailureOf } from './rest-envelope.ts'
import { decodeErrorEnvelope, isSubstantive, setArg, valueTypeOf } from './rest.ts'

/** One frame's (or frame member's) semantic outcome: `denialReason` only on a classified `denied` reading. */
export interface WsFrameEnvelope {
  readonly outcome: SemanticOutcome
  readonly denialReason?: string
}

/**
 * One frame's (or frame member's) reduced reading: its envelope outcome and whether an `ok` reading carries data. The
 * single per-frame reducer (`decodeWsFrameOutcome`, `ws.ts`) and {@link foldWsMemberOutcomes} speak it.
 */
export interface WsMemberOutcome {
  readonly envelope: WsFrameEnvelope
  /** Data-bearing: never `true` unless `envelope.outcome` is `ok`. */
  readonly substantive: boolean
}

/** Transport-owned member classifiers: the record-frame reducer and the type-token failure reading. */
export interface WsTupleMemberClassifiers {
  readonly record: (member: Record<string, unknown>) => WsMemberOutcome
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

const CHATTER: WsMemberOutcome = Object.freeze({
  envelope: Object.freeze({ outcome: 'ok' }),
  substantive: false,
})
const TOKEN_FAILURE: WsMemberOutcome = Object.freeze({
  envelope: Object.freeze({ outcome: 'error' }),
  substantive: false,
})

/** The record type slot's token grammar (an identifier, never prose): the only scalar shape read as a type token. */
// @syntactic-regex: lexer `WsTupleMemberClassifiers` — identifier token grammar (character classes + length bound)
const TYPE_TOKEN_SHAPE_RE = /^[A-Za-z_][\w.:/-]{0,127}$/

/**
 * A positional scalar is routing chatter unless it is identifier-shaped AND spells a failure token; then it fails the
 * tuple `error` (fail closed) only. No position is an attested type slot, so a scalar never mints `denied` / `not_found`
 * evidence, and free-text prose (a chat line spelling a denial code) never fails the tuple or drops a public veto.
 */
function scalarMember(v: unknown, members: WsTupleMemberClassifiers): WsMemberOutcome {
  const token = typeof v === 'string' ? v.trim() : ''
  // @syntactic-regex: lexer `TYPE_TOKEN_SHAPE_RE` — identifier-shape gate, no vocabulary
  if (!TYPE_TOKEN_SHAPE_RE.test(token) || members.token(token) === null) return CHATTER
  return TOKEN_FAILURE
}

/** Every container is first read as an error envelope; a record member is then a whole frame (the transport reducer). */
function containerMember(v: object, members: WsTupleMemberClassifiers): WsMemberOutcome {
  const env = envelopeFailureOf(decodeErrorEnvelope(v, 'frame'))
  if (env) return { envelope: env, substantive: false }
  if (isRecord(v)) return members.record(v)
  return { envelope: CHATTER.envelope, substantive: isSubstantive(v) }
}

/**
 * THE fail-closed fold of several reduced frames / members (tuple members, multi-frame conversations, JSON-RPC batch
 * items): the worst outcome wins (no member -> `error`), its denied members' merged reason labels it ({@link mergeDenialReasons}), and the fold is
 * substantive only when it reads `ok` and a member carries data: an undecodable member reads `error`, so it fails the
 * whole fold and no sibling's data is credited. `any_member` substance (JSON-RPC batch items, each an independent reply,
 * like the tRPC / GraphQL batch codecs) reads data served by any member beside a failing sibling as substance for the
 * public-route veto (c60-0a80a4e2f2); the envelope keeps the worst outcome, so it never credits success.
 */
export function foldWsMemberOutcomes(
  decoded: readonly WsMemberOutcome[],
  substance: 'ok_fold' | 'any_member',
): WsMemberOutcome {
  const outcome = worstOutcome(decoded.map(m => m.envelope.outcome))
  const denialReason =
    outcome === 'denied'
      ? mergeDenialReasons(
          decoded.filter(m => m.envelope.outcome === outcome).map(m => m.envelope.denialReason),
        )
      : undefined
  return {
    envelope: denialReason === undefined ? { outcome } : { outcome, denialReason },
    substantive:
      (substance === 'any_member' || outcome === 'ok') && decoded.some(m => m.substantive),
  }
}

/** Classify one tuple reply frame member by member at `$[i]` through {@link foldWsMemberOutcomes}. */
export function decodeWsArrayReplyFrame(
  frame: readonly unknown[],
  members: WsTupleMemberClassifiers,
): WsMemberOutcome {
  return foldWsMemberOutcomes(
    frame.map(v =>
      v !== null && typeof v === 'object' ? containerMember(v, members) : scalarMember(v, members),
    ),
    'ok_fold',
  )
}
