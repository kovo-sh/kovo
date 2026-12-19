/**
 * Bounded `text/event-stream` capture for every Layer-1 reader (H1 pinned, proxied H1, H2): an SSE body never ends on
 * its own, so {@link readBoundedSseBody} interprets it incrementally (`core/http/sse-parser.ts`) and settles on the
 * first of `eof` (server ended the stream) or a `STREAM_CAPTURE_BUDGETS.sse` cut (`event_budget` / `byte_budget` /
 * `idle_window` / `duration_window`, the exchange `bodyTruncated`) instead of holding the read open until the exchange
 * deadline aborts it.
 *
 * Dual horizon (C91 M2): each blank-line-dispatched {@link SseEvent} is a complete unit whatever ended the capture, so a
 * cut stream still carries its dispatched events; the {@link StreamHorizon} alone says whether the capture saw the whole
 * stream. Absence ("the stream never sent X") is attested only by {@link sseHorizonAttestsAbsence}: `complete_eof`
 * with no trailing fragment. An idle-window cut never attests absence (the server may still be writing).
 */
import type { IncomingHttpHeaders } from 'node:http'
import { pipeline } from 'node:stream'
import { assertNever } from '../../../shared/run-status.ts'
import { STREAM_CAPTURE_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { type SseEvent, SseStreamParser } from '../../core/http/sse-parser.ts'
import { cloneNullProtoHeaders, createResponseDecompressor } from './gateway-headers.ts'
import type { CappedBodyRead } from './gateway-http1.ts'

const SSE_BUDGETS = STREAM_CAPTURE_BUDGETS.sse

/** Why a bounded SSE capture settled: `eof` is the only complete outcome. */
export type SseCaptureStop =
  | 'eof'
  | 'event_budget'
  | 'byte_budget'
  | 'idle_window'
  | 'duration_window'

declare const hostTickBrand: unique symbol
/** Process-monotonic host observation stamp: strictly increasing in true host order, never wall-clock time. */
export type HostTick = number & { readonly [hostTickBrand]: true }

let lastHostTick = 0
function mintHostTick(): HostTick {
  lastHostTick += 1
  return lastHostTick as HostTick
}

/**
 * How far the capture saw the stream. `complete_eof`: the server ended it (the bytes are the whole stream). Any other
 * kind is a budget cut: unread stream bytes remain, so links / identifiers the stream may still carry are unseen
 * (`linksTruncated: true`). `trailingFragment`: the captured bytes end inside an undispatched event (a partial line or
 * fields with no closing blank line), which never counts as an event. `settledTick` is stamped after every event tick.
 */
export type StreamHorizon =
  | {
      readonly kind: 'complete_eof'
      readonly trailingFragment: boolean
      readonly linksTruncated: false
      readonly settledTick: HostTick
    }
  | {
      readonly kind: Exclude<SseCaptureStop, 'eof'>
      readonly trailingFragment: boolean
      readonly linksTruncated: true
      readonly settledTick: HostTick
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

/**
 * The one allow-list for stream-level absence: only a server-ended stream with no trailing fragment shows every event
 * it will ever send. Every cut (including `idle_window`) and every trailing fragment declines.
 */
export function sseHorizonAttestsAbsence(horizon: StreamHorizon): boolean {
  switch (horizon.kind) {
    case 'complete_eof':
      return !horizon.trailingFragment
    case 'event_budget':
    case 'byte_budget':
    case 'idle_window':
    case 'duration_window':
      return false
    default:
      return assertNever(horizon, 'StreamHorizon')
  }
}

function streamHorizon(stop: SseCaptureStop, trailingFragment: boolean): StreamHorizon {
  const settledTick = mintHostTick()
  if (stop === 'eof')
    return { kind: 'complete_eof', trailingFragment, linksTruncated: false, settledTick }
  return { kind: stop, trailingFragment, linksTruncated: true, settledTick }
}

/** True when the response media type is `text/event-stream` (parameters and case ignored). */
export function isEventStreamResponse(headers: IncomingHttpHeaders): boolean {
  const raw = headers['content-type']
  const value = Array.isArray(raw) ? raw[0] : raw
  if (typeof value !== 'string') return false
  return value.split(';', 1)[0]!.trim().toLowerCase() === 'text/event-stream'
}

/**
 * {@link CappedBodyRead} contract for an event stream: decodes content-encoding, parses events as bytes arrive, keeps
 * at most `min(read.cap, maxBytes)` bytes, and settles exactly once with an {@link SseCaptureSummary}. Abort and
 * premature close before any budget cut still fail closed, exactly like the plain capped reader.
 */
export function readBoundedSseBody(read: CappedBodyRead): void {
  const { wire, headers, label, isDone } = read
  const byteCap = Math.min(read.cap, SSE_BUDGETS.maxBytes)
  const decomp = createResponseDecompressor(headers['content-encoding'])
  read.trackDecomp?.(decomp?.decoder)
  const source: NodeJS.ReadableStream = decomp?.decoder ?? wire
  // `ignoreBOM` keeps U+FEFF so the parser strips exactly the one leading BOM the spec allows.
  const decoder = new TextDecoder('utf-8', { ignoreBOM: true })
  const parser = new SseStreamParser()
  const chunks: Buffer[] = []
  let total = 0
  const events: HostTickedSseEvent[] = []
  const dispatch = (text: string) => {
    for (const event of parser.push(text)) events.push({ ...event, tick: mintHostTick() })
  }
  let stopped: SseCaptureStop | null = null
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
  const settle = (stop: SseCaptureStop) => {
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
      const horizon = streamHorizon(stop, parser.hasTrailingFragment())
      read.settle({
        body: rawBytes.toString('utf8'),
        rawBytes,
        bodyBytes: total,
        bodyTruncated: horizon.linksTruncated,
        headers: outHeaders,
        sseCapture: { horizon, events: Object.freeze([...events]), bytes: total },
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
    else if (events.length >= SSE_BUDGETS.maxEvents) settle('event_budget')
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
        absenceAttested: sseHorizonAttestsAbsence(horizon),
        events: capture.events.length,
        bytes: capture.bytes,
      },
    )
  } catch (err) {
    // Telemetry sink failures (closed storage) must never fail the already-settled exchange.
    void err
  }
}
