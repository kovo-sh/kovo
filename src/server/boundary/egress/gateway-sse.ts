/**
 * Bounded stream capture for every Layer-1 reader (H1 pinned, proxied H1, pooled H2, native pinned H2): a
 * `text/event-stream` or NDJSON body never ends on its own, so {@link readBoundedStreamBody} interprets it
 * incrementally (`core/http/sse-parser.ts` events, or LF-terminated NDJSON records) and settles on the first of `eof`
 * (server ended the stream) or a `STREAM_CAPTURE_BUDGETS.sse` cut (`event_budget` / `byte_budget` / `idle_window` /
 * `duration_window`, the exchange `bodyTruncated`) instead of holding the read open until the exchange deadline aborts
 * it. The horizon vocabulary is the unified `core/http/stream-horizon.ts`.
 *
 * Dual horizon (C91 M2): each blank-line-dispatched {@link SseEvent} is a complete unit whatever ended the capture, so a
 * cut stream still carries its dispatched events; the {@link StreamHorizon} alone says whether the capture saw the whole
 * stream. Absence ("the stream never sent X") is attested only by {@link streamHorizonAttestsAbsence}: `complete_eof`
 * with no trailing fragment. An idle-window cut never attests absence (the server may still be writing).
 */
import type { IncomingHttpHeaders } from 'node:http'
import { pipeline } from 'node:stream'
import { assertNever } from '../../../shared/run-status.ts'
import { STREAM_CAPTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { type SseEvent, SseStreamParser } from '../../core/http/sse-parser.ts'
import {
  type HostTick,
  type StreamCaptureStop,
  type StreamHorizon,
  streamHorizonAttestsAbsence,
  streamHorizonOf,
} from '../../core/http/stream-horizon.ts'
import { cloneNullProtoHeaders, createResponseDecompressor } from './gateway-headers.ts'
import type { CappedBodyRead } from './gateway-http1.ts'

const SSE_BUDGETS = STREAM_CAPTURE_BUDGETS.sse

let lastHostTick = 0
function mintHostTick(): HostTick {
  lastHostTick += 1
  return lastHostTick as HostTick
}

/** One blank-line-dispatched event (a complete unit) stamped with the host tick of its dispatch. */
export interface HostTickedSseEvent extends SseEvent {
  readonly tick: HostTick
}

/** Honest outcome of one bounded SSE capture (carried on the settled body as `sseCapture`). */
export interface SseCaptureSummary {
  readonly horizon: StreamHorizon
  /** Dispatched events in stream order (ticks strictly increasing); a trailing fragment is never among them. */
  readonly events: readonly HostTickedSseEvent[]
  /** Captured decoded bytes. */
  readonly bytes: number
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
  // NDJSON / JSON Lines: the de-facto `application/x-ndjson` and the JSON Lines `application/jsonl` registrations.
  if (mediaType === 'application/x-ndjson' || mediaType === 'application/jsonl') return 'ndjson'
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

/**
 * {@link CappedBodyRead} contract for a streaming body: decodes content-encoding, reads units as bytes arrive (SSE
 * events, NDJSON records), keeps at most `min(read.cap, maxBytes)` bytes, and settles exactly once. An SSE capture
 * carries its {@link SseCaptureSummary}; every codec carries the horizon cut as `bodyTruncated`. Abort and premature
 * close before any budget cut still fail closed, exactly like the plain capped reader.
 */
export function readBoundedStreamBody(read: CappedBodyRead, codec: StreamBodyCodec): void {
  const { wire, headers, label, isDone } = read
  const byteCap = Math.min(read.cap, SSE_BUDGETS.maxBytes)
  const decomp = createResponseDecompressor(headers['content-encoding'])
  read.trackDecomp?.(decomp?.decoder)
  const source: NodeJS.ReadableStream = decomp?.decoder ?? wire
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
  let idleTimer: NodeJS.Timeout | undefined
  let durationTimer: NodeJS.Timeout | undefined
  const clearTimers = () => {
    clearTimeout(idleTimer)
    clearTimeout(durationTimer)
  }
  const fail = (err: unknown) => {
    clearTimers()
    if (isDone()) return
    decomp?.decoder.destroy()
    read.fail(err)
  }
  const settle = (stop: StreamCaptureStop) => {
    clearTimers()
    if (isDone() || stopped !== null) return
    stopped = stop
    try {
      const outHeaders = cloneNullProtoHeaders(headers)
      if (decomp) {
        delete outHeaders['content-encoding']
        delete outHeaders['content-length']
      }
      const rawBytes = Buffer.concat(chunks)
      const horizon = streamHorizonOf(stop, trailingFragment(), mintHostTick())
      read.settle({
        body: rawBytes.toString('utf8'),
        rawBytes,
        bodyBytes: total,
        bodyTruncated: horizon.linksTruncated,
        headers: outHeaders,
        trailers: stop === 'eof' ? cloneNullProtoHeaders(read.trailers()) : {},
        ...(codec === 'sse'
          ? { sseCapture: { horizon, events: Object.freeze([...events]), bytes: total } }
          : {}),
      })
    } catch (err) {
      fail(err)
      return
    }
    if (stop === 'eof') return
    decomp?.decoder.destroy()
    try {
      read.cancelWire()
    } catch (err) {
      // The bounded capture already settled; a wire refusing cancellation only loses bytes past the budget.
      void err
    }
  }
  const armIdle = () => {
    clearTimeout(idleTimer)
    idleTimer = setTimeout(() => settle('idle_window'), SSE_BUDGETS.idleWindowMs)
  }
  durationTimer = setTimeout(() => settle('duration_window'), SSE_BUDGETS.durationWindowMs)
  armIdle()

  if (decomp) {
    pipeline(wire, decomp.decoder, err => {
      if (err && !isDone() && stopped === null) fail(err)
    })
  }
  source.on('data', (chunk: Buffer) => {
    if (isDone() || stopped !== null) return
    armIdle()
    const room = byteCap - total
    const kept = chunk.length <= room ? chunk : chunk.subarray(0, room)
    chunks.push(kept)
    total += kept.length
    dispatch(decoder.decode(kept, { stream: true }))
    if (kept.length < chunk.length) settle('byte_budget')
    else if (units >= SSE_BUDGETS.maxEvents) settle('event_budget')
  })
  source.once('end', () => {
    if (stopped !== null) return
    dispatch(decoder.decode())
    settle('eof')
  })
  const failUnlessStopped = (err: unknown) => {
    if (stopped === null) fail(err)
  }
  source.once('error', failUnlessStopped)
  if (source !== wire) wire.once('error', failUnlessStopped)
  wire.once('aborted', () => failUnlessStopped(new Error(`${label} aborted mid-stream.`)))
  wire.once('close', () => {
    if (stopped === null && !read.wireComplete()) {
      failUnlessStopped(new Error(`${label} closed prematurely mid-stream.`))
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
