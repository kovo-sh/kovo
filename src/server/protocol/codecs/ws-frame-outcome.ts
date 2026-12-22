/**
 * C107-W0 WebSocket frame outcome (R3-05 confirmation kernel): a frame member read as a structured error envelope under
 * the dedicated `frame` outcome source, never the HTTP-body `envelope` source. The frame source changes only the
 * fallback label of a reason-less classified denial (`ws_error`); the envelope grammar, case folding, and the hit-less
 * `opaque_error` arm are the shared ones in `rest-envelope.ts`. No transport framing (topic / ref / event positions) is
 * unwrapped here: callers hand in the member as decoded. The whole-frame reducer that weighs a frame's data members is
 * `decodeWsFrameOutcome` (`jsonrpc-ws.ts`). Pure, synchronous, zero I/O.
 */
import type { SemanticOutcome } from '../operation-types.ts'
import { envelopeFailureOf, type EnvelopeOutcome } from './rest-envelope.ts'
import { decodeErrorEnvelope } from './rest.ts'

/** A frame member's envelope outcome: always read at the `frame` source. */
export type WsFrameEnvelopeOutcome = EnvelopeOutcome<'frame'>

/** One frame's (or frame member's) semantic outcome: `denialReason` only on a classified `denied` reading. */
export interface WsFrameEnvelope {
  readonly outcome: SemanticOutcome
  readonly denialReason?: string
}

/** Decode one WebSocket frame member as a structured error envelope at the `frame` source. */
export function decodeWsFrameEnvelope(member: unknown): WsFrameEnvelopeOutcome {
  return decodeErrorEnvelope(member, 'frame')
}

/**
 * Failure of a frame member read as an error envelope (`null` when it is not one): `denialReason` only on a classified
 * `denied` hit; an `opaque_error` member is a plain `error` (never a standalone denial).
 */
export function wsFrameEnvelopeFailure(member: unknown): WsFrameEnvelope | null {
  return envelopeFailureOf(decodeWsFrameEnvelope(member))
}
