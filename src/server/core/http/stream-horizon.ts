/**
 * Unified stream horizon (WC-W1-A): the one vocabulary for how far a host capture saw an unbounded response stream
 * (`text/event-stream`, NDJSON). Pure types + total functions, zero I/O, so the bounded gateway reader
 * (`boundary/egress/gateway-sse.ts`), the sealed wire-event log (`host-wire-event-log.ts`, `sse_close.horizon`) and the
 * confirmation kernel (`kernel/wire-event-leaves.ts`) all read the SAME horizon and cut kinds.
 *
 * Rule: a capture saw the whole stream only when the server ended it (`complete_eof`); every other stop is a cut
 * (unread stream bytes remain). Absence ("the stream never carried X") is attested only by a `complete_eof` horizon
 * with no trailing fragment.
 */

declare const hostTickBrand: unique symbol
/** Process-monotonic host observation stamp: strictly increasing in true host order, never wall-clock time. */
export type HostTick = number & { readonly [hostTickBrand]: true }

/**
 * Every non-EOF stop is a capture cut: unread stream bytes remain. `transport_error`: the connection failed or reset
 * before any server end (an errored WebSocket conversation, a reset stream), so the server never ended it either.
 */
export type StreamCutKind =
  | 'idle_window'
  | 'event_budget'
  | 'byte_budget'
  | 'duration_window'
  | 'transport_error'

/** Why a bounded stream capture settled: `eof` is the only complete outcome. */
export type StreamCaptureStop = 'eof' | StreamCutKind

/**
 * How far the capture saw the stream. `complete_eof`: the server ended it (the bytes are the whole stream). Any other
 * kind is a budget cut, so links / identifiers the stream may still carry are unseen (`linksTruncated: true`).
 * `trailingFragment`: the captured bytes end inside an undispatched unit (an SSE event without its closing blank line,
 * an NDJSON record without its closing LF), which never counts as a unit. `settledTick` follows every unit tick.
 */
export type StreamHorizon =
  | {
      readonly kind: 'complete_eof'
      readonly trailingFragment: boolean
      readonly linksTruncated: false
      readonly settledTick: HostTick
    }
  | {
      readonly kind: StreamCutKind
      readonly trailingFragment: boolean
      readonly linksTruncated: true
      readonly settledTick: HostTick
    }

/** The horizon of a capture that stopped on `stop`, stamped with its settle tick. */
export function streamHorizonOf(
  stop: StreamCaptureStop,
  trailingFragment: boolean,
  settledTick: HostTick,
): StreamHorizon {
  if (stop === 'eof')
    return { kind: 'complete_eof', trailingFragment, linksTruncated: false, settledTick }
  return { kind: stop, trailingFragment, linksTruncated: true, settledTick }
}

function unhandled(value: never, what: string): never {
  throw new TypeError(`unhandled ${what}: ${JSON.stringify(value)}`)
}

/**
 * The one allow-list for stream-level absence: only a server-ended stream with no trailing fragment shows every unit
 * it will ever send. Every cut (including `idle_window`) and every trailing fragment declines.
 */
export function streamHorizonAttestsAbsence(horizon: StreamHorizon): boolean {
  switch (horizon.kind) {
    case 'complete_eof':
      return horizon.trailingFragment === false
    case 'event_budget':
    case 'byte_budget':
    case 'idle_window':
    case 'duration_window':
    case 'transport_error':
      return false
    default:
      return unhandled(horizon, 'StreamHorizon')
  }
}

/**
 * The one allow-list for a stream kind a sealed record names (a JSON-borne value: any other string declines): only a
 * server-ended stream (`complete_eof`) can attest absence, every {@link StreamCutKind} declines.
 */
export function streamKindAttestsAbsence(kind: StreamHorizon['kind']): boolean {
  return kind === 'complete_eof'
}

/**
 * NDJSON / JSON Lines media types (lowercased, parameters stripped): the de-facto `application/x-ndjson`, its
 * unprefixed `application/ndjson` spelling and the JSON Lines `application/jsonl` registration.
 */
export function isNdjsonMediaType(mediaType: string): boolean {
  return (
    mediaType === 'application/x-ndjson' ||
    mediaType === 'application/ndjson' ||
    mediaType === 'application/jsonl'
  )
}

/**
 * How much of a stream a recorded body holds, as the kernel reads it from a sealed exchange: the whole stream, or a cut
 * (a gateway budget cut, or the broker's reserved `x-kovo-truncated` mark, which may stand for any of them).
 */
export type StreamCaptureExtent =
  | { readonly kind: 'complete_eof' }
  | { readonly kind: 'cut'; readonly by: StreamCutKind | 'broker_cut_mark' }

/** True when the extent is a cut (unread stream bytes remain). */
export function streamExtentIsCut(extent: StreamCaptureExtent): boolean {
  switch (extent.kind) {
    case 'complete_eof':
      return false
    case 'cut':
      return true
    default:
      return unhandled(extent, 'StreamCaptureExtent')
  }
}

/**
 * The broker's reserved response cut mark: every custody plane (fact log, recorded exchange, vault frame, prove
 * response) stamps it on a capture whose body is not whole, and every reader treats it as a cut (any case, any value).
 */
export const BROKER_CUT_MARK_HEADER = 'x-kovo-truncated'

/** True when a recorded header record names the reserved broker cut mark (RFC 9110 field names: any case; any value). */
export function carriesBrokerCutMark(
  headers: Readonly<Record<string, unknown>> | null | undefined,
): boolean {
  return Object.keys(headers ?? {}).some(k => k.trim().toLowerCase() === BROKER_CUT_MARK_HEADER)
}
