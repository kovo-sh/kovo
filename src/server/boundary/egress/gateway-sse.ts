/**
 * Bounded stream capture for every Layer-1 reader (H1 pinned, proxied H1, pooled H2): a
 * `text/event-stream` or NDJSON body never ends on its own, so {@link readBoundedStreamBody} interprets it
 * incrementally (`core/http/sse-parser.ts` events, or LF-terminated NDJSON records) and settles on the first of `eof`
 * (server ended the stream), a `STREAM_CAPTURE_BUDGETS.sse` cut (`byte_budget` / `idle_window` / `duration_window`) or a
 * wire drop after at least one unit (`transport_error`); every cut marks the exchange `bodyTruncated`, and none holds the
 * read open until the exchange deadline aborts it. The horizon vocabulary is the unified `core/http/stream-horizon.ts`.
 *
 * Dual horizon (C91 M2): each blank-line-dispatched {@link SseEvent} is a complete unit whatever ended the capture, so a
 * cut stream still carries its dispatched events; the {@link StreamHorizon} alone says whether the capture saw the whole
 * stream. Absence ("the stream never sent X") is attested only by {@link streamHorizonAttestsAbsence}: `complete_eof`
 * with no trailing fragment. An idle-window cut never attests absence (the server may still be writing).
 */
import type { IncomingHttpHeaders } from 'node:http'
import { assertNever } from '../../../shared/run-status.ts'
import { STREAM_CAPTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { SseStreamParser } from '../../core/http/sse-parser.ts'
import {
  type HostTick,
  type StreamCaptureStop,
  type StreamHorizon,
  isNdjsonMediaType,
  streamHorizonAttestsAbsence,
  streamHorizonOf,
} from '../../core/http/stream-horizon.ts'
import type { HostTickedSseEvent, SseCaptureSummary } from '../../core/http/wire-contracts.ts'
import { cloneNullProtoHeaders, ContentDecodeError, settledBodyHeaders } from './gateway-headers.ts'
import type { ResponseBodyDecoding } from './gateway-headers.ts'
import type { WireBodyRead } from './wire-body-reader.ts'

export type { SseCaptureSummary } from '../../core/http/wire-contracts.ts'

const SSE_BUDGETS = STREAM_CAPTURE_BUDGETS.sse

let lastHostTick = 0
function mintHostTick(): HostTick {
  lastHostTick += 1
  return lastHostTick as HostTick
}

/** An unbounded streaming body codec: WHATWG `text/event-stream`, or newline-delimited JSON records. */
export type StreamBodyCodec = 'sse' | 'ndjson'

/** The streaming codec the response media type names (parameters and case ignored), or null for a finite body. */
export function streamBodyCodecOf(headers: IncomingHttpHeaders): StreamBodyCodec | null {
  const raw = headers['content-type']
  const value = Array.isArray(raw) ? raw[0] : raw
  if (typeof value !== 'string') return null
  const mediaType = value.split(';', 1)[0]!.trim().toLowerCase()
  if (mediaType === 'text/event-stream') return 'sse'
  if (isNdjsonMediaType(mediaType)) return 'ndjson'
  return null
}

/** NDJSON unit reader: a record is one LF-terminated non-blank line; an unterminated last line is the fragment. */
class NdjsonRecordCounter {
  #partial = ''
  push(text: string): number {
    const lines = (this.#partial + text).split('\n')
    this.#partial = lines.pop()!
    return lines.filter(line => line.trim() !== '').length
  }
  hasTrailingFragment(): boolean {
    return this.#partial.trim() !== ''
  }
}

/** The silence cut is armed only once a unit arrived: until then `durationWindowMs` alone bounds a slow first event. */
type StreamIdlePhase =
  | { readonly kind: 'awaiting_first_unit' }
  | { readonly kind: 'streaming'; readonly timer: NodeJS.Timeout }

/**
 * {@link WireBodyRead} contract for a streaming body: decodes content-encoding, reads units as bytes arrive (SSE
 * events, NDJSON records), keeps at most `min(read.cap, maxBytes)` bytes, and settles one `stream_horizon` capture. An
 * SSE capture carries its {@link SseCaptureSummary}; every codec carries its horizon. A wire drop after a dispatched
 * unit settles `transport_error`; one before any unit, a decode failure and a caller abort fail closed, exactly like the
 * plain capped reader.
 */
export function readBoundedStreamBody(
  read: WireBodyRead,
  codec: StreamBodyCodec,
  decoding: Exclude<ResponseBodyDecoding, { kind: 'unsupported' }>,
): void {
  const { wire, headers, label, isDone } = read
  const byteCap = Math.min(read.cap, SSE_BUDGETS.maxBytes)
  const bodyDecoder = decoding.kind === 'decoded' ? decoding.decoder : undefined
  read.trackDecomp?.(bodyDecoder)
  const source: NodeJS.ReadableStream = bodyDecoder ?? wire
  // `ignoreBOM` keeps U+FEFF so the parser strips exactly the one leading BOM the spec allows.
  const decoder = new TextDecoder('utf-8', { ignoreBOM: true })
  const parser = new SseStreamParser()
  const ndjson = new NdjsonRecordCounter()
  const chunks: Buffer[] = []
  let total = 0
  let units = 0
  const events: HostTickedSseEvent[] = []
  const dispatch = (text: string) => {
    if (codec === 'ndjson') {
      units += ndjson.push(text)
      return
    }
    for (const event of parser.push(text)) events.push({ ...event, tick: mintHostTick() })
    units = events.length
  }
  const trailingFragment = () =>
    codec === 'ndjson' ? ndjson.hasTrailingFragment() : parser.hasTrailingFragment()
  let stopped: StreamCaptureStop | null = null
  let idle: StreamIdlePhase = { kind: 'awaiting_first_unit' }
  let durationTimer: NodeJS.Timeout | undefined
  const clearTimers = () => {
    if (idle.kind === 'streaming') clearTimeout(idle.timer)
    clearTimeout(durationTimer)
  }
  const fail = (err: unknown) => {
    clearTimers()
    if (isDone()) return
    bodyDecoder?.destroy()
    read.fail(err)
  }
  const settle = (stop: StreamCaptureStop) => {
    clearTimers()
    if (isDone() || stopped !== null) return
    stopped = stop
    try {
      const rawBytes = Buffer.concat(chunks)
      const horizon = streamHorizonOf(stop, trailingFragment(), mintHostTick())
      const capture = {
        kind: 'stream_horizon',
        rawBytes,
        utf8Text: rawBytes.toString('utf8'),
        horizon,
        trailers: stop === 'eof' ? cloneNullProtoHeaders(read.trailers()) : {},
      } as const
      const outHeaders = settledBodyHeaders(headers, decoding)
      if (codec === 'sse') {
        const sseCapture = { horizon, events: Object.freeze([...events]), bytes: total }
        read.settle({ ...capture, codec, sseCapture }, outHeaders)
      } else read.settle({ ...capture, codec }, outHeaders)
    } catch (err) {
      fail(err)
      return
    }
    if (stop === 'eof') return
    bodyDecoder?.destroy()
    try {
      read.cancelWire()
    } catch (err) {
      // The bounded capture already settled; a wire refusing cancellation only loses bytes past the budget.
      void err
    }
  }
  const armIdle = () => {
    if (idle.kind === 'streaming') clearTimeout(idle.timer)
    const timer = setTimeout(() => settle('idle_window'), SSE_BUDGETS.idleWindowMs)
    idle = { kind: 'streaming', timer }
  }
  durationTimer = setTimeout(() => settle('duration_window'), SSE_BUDGETS.durationWindowMs)

  if (decoding.kind === 'decoded') {
    decoding.pipeFrom(wire, err => {
      if (!isDone() && stopped === null) fail(err)
    })
  }
  source.on('data', (chunk: Buffer) => {
    if (isDone() || stopped !== null) return
    const room = byteCap - total
    const kept = chunk.length <= room ? chunk : chunk.subarray(0, room)
    chunks.push(kept)
    total += kept.length
    dispatch(decoder.decode(kept, { stream: true }))
    if (kept.length < chunk.length) settle('byte_budget')
    else if (units > 0) armIdle()
  })
  const failUnlessStopped = (err: unknown) => {
    if (stopped === null) fail(err)
  }
  /** The wire dropped: dispatched units stay complete units of a cut stream; without one there is nothing to keep. */
  const onWireDrop = (err: unknown) => {
    // A failed decode layer destroys the wire with its own error: a corrupt body, never a disconnect.
    const cause: unknown = Reflect.get(wire, 'errored')
    if (cause instanceof ContentDecodeError) failUnlessStopped(cause)
    else if (units > 0 && !isDone()) settle('transport_error')
    else failUnlessStopped(err)
  }
  source.once('end', () => {
    if (stopped !== null) return
    if (!read.wireComplete()) return onWireDrop(new Error(`${label} dropped mid-stream.`))
    dispatch(decoder.decode())
    settle('eof')
  })
  if (bodyDecoder) bodyDecoder.once('error', failUnlessStopped)
  wire.once('error', onWireDrop)
  wire.once('aborted', () => onWireDrop(new Error(`${label} aborted mid-stream.`)))
  wire.once('close', () => {
    if (stopped === null && !read.wireComplete()) {
      onWireDrop(new Error(`${label} closed prematurely mid-stream.`))
    }
  })
}

/** Run-event sink (the broker storage's `event`). */
export type SseCaptureEventSink = (
  runId: string | null,
  kind: string,
  message: string,
  detail: Record<string, unknown>,
) => unknown

/**
 * Required SSE telemetry port: an exchange either reports captures to its run-event sink or names why it has none
 * (a broker built without storage), never a silently optional sink.
 */
export type SseTelemetryPort =
  | { readonly kind: 'run_event_sink'; readonly emit: SseCaptureEventSink }
  | { readonly kind: 'no_run_storage'; readonly reason: 'broker_without_storage' }

/**
 * Report one bounded SSE capture as `broker.response.sse_capture` (horizon, trailing fragment, absence attestation,
 * event count, bytes) so a budget cut is never silent. A no-op for non-SSE exchanges and for `no_run_storage`; a
 * failing sink never fails the settled exchange.
 */
export function emitSseCaptureEvent(
  port: SseTelemetryPort,
  runKey: string,
  capture: SseCaptureSummary | undefined,
): void {
  if (!capture) return
  switch (port.kind) {
    case 'no_run_storage':
      return
    case 'run_event_sink':
      break
    default:
      assertNever(port, 'SseTelemetryPort')
  }
  const { horizon } = capture
  try {
    port.emit(
      runKey === 'default' ? null : runKey,
      'broker.response.sse_capture',
      horizon.linksTruncated
        ? `Event stream capture cut at ${horizon.kind}; the exchange body is marked truncated.`
        : 'Event stream ended by the server; capture complete.',
      {
        runId: runKey,
        horizon: horizon.kind,
        trailingFragment: horizon.trailingFragment,
        linksTruncated: horizon.linksTruncated,
        absenceAttested: streamHorizonAttestsAbsence(horizon),
        events: capture.events.length,
        bytes: capture.bytes,
      },
    )
  } catch (err) {
    // Telemetry sink failures (closed storage) must never fail the already-settled exchange.
    void err
  }
}
